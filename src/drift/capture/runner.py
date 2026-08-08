"""Invoke ICSpector only for operator-enumerated, allowlisted targets.

This module has no PLC write path, discovery scan, protocol implementation, or shell execution.
The operator supplies the exact ICSpector executable and argument list for their reviewed version.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import queue
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Dict, List, Optional, Tuple
from uuid import UUID, uuid4

import yaml
from pydantic import Field

from drift.adapters import CodesysAdapter, RockwellAdapter, S7CommAdapter, SnapshotAdapter
from drift.capture.integrity import hash_raw_bundle
from drift.models import Protocol, SourceProvenance, StrictModel, Target


class CaptureConfig(StrictModel):
    icspector_path: Path
    ips_csv: Path
    allowlist: List[str]
    protocol: Protocol
    arguments: List[str]
    captured_by: str
    plugin_name: Optional[str] = None
    analyzer_names: List[str] = Field(default_factory=list)
    tool_version: Optional[str] = None
    timeout_seconds: int = Field(default=300, gt=0)
    raw_output_root: Optional[Path] = None
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    vendor: Optional[str] = None
    model: Optional[str] = None
    firmware_version: Optional[str] = None
    rack: Optional[int] = Field(default=None, ge=0)
    slot: Optional[int] = Field(default=None, ge=0)


class FailedCapture(StrictModel):
    attempt_id: UUID
    failed_at: datetime
    target_ips: List[str]
    source: SourceProvenance
    reason: str
    stderr: str


class CaptureError(RuntimeError):
    """An operational capture failure that has already been recorded."""


def capture_from_config(config_path: Path, case_dir: Path) -> Path:
    """Load reviewed YAML config, perform one capture, and return the snapshot path."""
    try:
        payload = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise ValueError(f"could not read capture config: {exc}") from exc
    config = CaptureConfig.model_validate(payload)
    return run_capture(config, case_dir)


def run_capture(config: CaptureConfig, case_dir: Path) -> Path:
    """Enforce all local safeguards before starting the external read-only tool."""
    _validate_config(config, case_dir)
    targets = read_target_ips(config.ips_csv)
    validate_allowlist(targets, config.allowlist)
    attempt_id = uuid4()
    raw_root = config.raw_output_root or (case_dir / "raw")
    raw_dir = raw_root / str(attempt_id)
    raw_dir.mkdir(parents=True, exist_ok=False)
    log_path = case_dir / "logs" / f"capture-{attempt_id}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    command = [
        str(config.icspector_path),
        *[
            value.replace("{ips_csv}", str(config.ips_csv)).replace("{raw_output}", str(raw_dir))
            for value in config.arguments
        ],
    ]
    provenance = SourceProvenance(
        tool="icspector",
        tool_version=config.tool_version,
        plugin_name=config.plugin_name or config.protocol.value,
        analyzer_names=config.analyzer_names,
        raw_output_path=str(raw_dir.resolve()),
        command_line=command,
    )
    started = time.monotonic()
    try:
        return_code, stderr = _run_streamed(command, log_path, config.timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        duration = time.monotonic() - started
        provenance.capture_duration_seconds = duration
        _record_failure(case_dir, attempt_id, targets, provenance, "ICSpector timed out", str(exc))
        raise CaptureError(f"ICSpector timed out after {config.timeout_seconds}s") from exc
    duration = time.monotonic() - started
    provenance.capture_duration_seconds = duration
    if return_code != 0:
        reason = f"ICSpector exited with status {return_code}"
        _record_failure(case_dir, attempt_id, targets, provenance, reason, stderr)
        raise CaptureError(reason)
    adapter = _adapter_for(config.protocol)
    target = Target(
        ip_address=targets[0],
        protocol=config.protocol,
        port=config.port,
        vendor=config.vendor,
        model=config.model,
        firmware_version=config.firmware_version,
        rack=config.rack,
        slot=config.slot,
    )
    snapshot = adapter.parse(raw_dir, target, provenance)
    if (
        not snapshot.program_organization_units
        and not snapshot.tasks
        and not snapshot.metadata.project_name
    ):
        reason = "ICSpector produced no parseable output"
        _record_failure(case_dir, attempt_id, targets, provenance, reason, stderr)
        raise CaptureError(reason)
    snapshot.captured_by = config.captured_by
    snapshot.case_id = case_dir.name
    snapshot.integrity.raw_bundle_sha256 = hash_raw_bundle(raw_dir)
    snapshot = snapshot.seal()
    output = case_dir / "snapshots" / f"{snapshot.snapshot_id}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(snapshot.to_canonical_json(), encoding="utf-8")
    return output


def read_target_ips(path: Path) -> List[str]:
    """Read only the explicit ip column and reject silent target ambiguity."""
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or "ip" not in reader.fieldnames:
            raise ValueError("ips.csv must contain an 'ip' column")
        targets = [str(ipaddress.ip_address(row["ip"].strip())) for row in reader if row.get("ip")]
    if not targets:
        raise ValueError("ips.csv contains no target IPs")
    return targets


def validate_allowlist(targets: List[str], cidrs: List[str]) -> None:
    """Refuse execution if even one enumerated target falls outside declared lab ranges."""
    try:
        networks = [ipaddress.ip_network(value, strict=True) for value in cidrs]
    except ValueError as exc:
        raise ValueError(f"invalid allowlist CIDR: {exc}") from exc
    if not networks:
        raise ValueError("allowlist must contain at least one CIDR")
    for target in targets:
        address = ipaddress.ip_address(target)
        if not any(
            address.version == network.version and address in network for network in networks
        ):
            raise ValueError(f"target {target} is outside the declared allowlist")


def _validate_config(config: CaptureConfig, case_dir: Path) -> None:
    if not config.icspector_path.is_file():
        raise ValueError(f"ICSpector path does not exist: {config.icspector_path}")
    if not config.ips_csv.is_file():
        raise ValueError(f"ips.csv does not exist: {config.ips_csv}")
    for directory in (case_dir, case_dir / "snapshots", case_dir / "logs", case_dir / "failed"):
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / f".write-probe-{uuid4()}"
        try:
            probe.write_text("probe", encoding="utf-8")
            probe.unlink()
        except OSError as exc:
            raise ValueError(f"output directory is not writable: {directory}") from exc


def _run_streamed(command: List[str], log_path: Path, timeout: int) -> Tuple[int, str]:
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
    )
    messages: queue.Queue[Tuple[str, str]] = queue.Queue()
    stderr_lines: List[str] = []
    threads = [
        threading.Thread(target=_pump, args=(process.stdout, "stdout", messages), daemon=True),
        threading.Thread(target=_pump, args=(process.stderr, "stderr", messages), daemon=True),
    ]
    for thread in threads:
        thread.start()
    try:
        return_code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise
    finally:
        for thread in threads:
            thread.join(timeout=2)
    with log_path.open("w", encoding="utf-8", newline="\n") as log:
        while not messages.empty():
            stream_name, line = messages.get_nowait()
            rendered = f"[{stream_name}] {line.rstrip()}"
            print(rendered, file=sys.stderr if stream_name == "stderr" else sys.stdout)
            log.write(rendered + "\n")
            if stream_name == "stderr":
                stderr_lines.append(line)
        log.write("command=" + json.dumps(command) + "\n")
    return return_code, "".join(stderr_lines)


def _pump(stream: Optional[IO[str]], name: str, messages: queue.Queue[Tuple[str, str]]) -> None:
    if stream is None:
        return
    with stream:
        for line in stream:
            messages.put((name, line))


def _adapter_for(protocol: Protocol) -> SnapshotAdapter:
    adapters: Dict[Protocol, SnapshotAdapter] = {
        Protocol.CODESYS_V3: CodesysAdapter(),
        Protocol.S7COMM: S7CommAdapter(),
        Protocol.ROCKWELL_CIP: RockwellAdapter(),
    }
    return adapters[protocol]


def _record_failure(
    case_dir: Path,
    attempt_id: UUID,
    targets: List[str],
    provenance: SourceProvenance,
    reason: str,
    stderr: str,
) -> Path:
    record = FailedCapture(
        attempt_id=attempt_id,
        failed_at=datetime.now(timezone.utc),
        target_ips=targets,
        source=provenance,
        reason=reason,
        stderr=stderr,
    )
    output = case_dir / "failed" / f"{attempt_id}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(record.model_dump(mode="json"), sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    return output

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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import IO, Dict, List, Optional, Set, Tuple
from uuid import UUID, uuid4

import yaml
from pydantic import Field

from drift.adapters import CodesysAdapter, RockwellAdapter, S7CommAdapter, SnapshotAdapter
from drift.capture.integrity import hash_raw_bundle
from drift.models import Protocol, SourceProvenance, StrictModel, Target


class CaptureConfig(StrictModel):
    icspector_path: Path
    icspector_driver_path: Path
    ips_csv: Path
    allowlist: List[str]
    protocol: Protocol
    captured_by: str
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
    stage: Optional[str] = None
    reason: str
    stderr: str
    raw_bundle_sha256: Optional[str] = None


@dataclass(frozen=True)
class CaptureStage:
    name: str
    command: List[str]


_PROFILES: Dict[Protocol, Tuple[str, Tuple[Tuple[str, str, Tuple[str, ...]], ...]]] = {
    Protocol.CODESYS_V3: (
        "CodeSysV3",
        (
            ("raw-parser", "CS3RawFileParser", ()),
            ("block-logic", "CS3BlockLogic", ("--logic_all",)),
        ),
    ),
    Protocol.S7COMM: (
        "S7",
        (
            ("raw-parser", "S7RawFileParser", ()),
            ("block-logic", "S7BlockLogic", ("--logic_all",)),
        ),
    ),
    Protocol.ROCKWELL_CIP: (
        "RockwellRslogix",
        (
            ("raw-parser", "RockwellRslogixRawFileParser", ()),
            ("block-logic", "RockwellRslogixBlockLogic", ("--logic_all",)),
        ),
    ),
}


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
    targets, secrets = read_capture_inputs(config.ips_csv, config.protocol)
    validate_allowlist(targets, config.allowlist)
    attempt_id = uuid4()
    raw_root = config.raw_output_root or (case_dir / "raw")
    raw_dir = raw_root / str(attempt_id)
    raw_dir.mkdir(parents=True, exist_ok=False)
    stages = build_icspector_commands(config, raw_dir)
    commands = [stage.command for stage in stages]
    plugin_name, analyzer_profile = _PROFILES[config.protocol]
    analyzer_names = [item[1] for item in analyzer_profile]
    provenance = SourceProvenance(
        tool="icspector",
        tool_version=config.tool_version,
        plugin_name=plugin_name,
        analyzer_names=analyzer_names,
        raw_output_path=str(raw_dir.resolve()),
        command_line=commands[0],
        command_lines=commands,
    )
    started = time.monotonic()
    for stage in stages:
        log_path = case_dir / "logs" / f"capture-{attempt_id}-{stage.name}.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            return_code, stderr = _run_streamed(
                stage.command, log_path, config.timeout_seconds, raw_dir, secrets
            )
        except subprocess.TimeoutExpired as exc:
            duration = time.monotonic() - started
            provenance.capture_duration_seconds = duration
            reason = f"ICSpector stage {stage.name} timed out"
            _record_failure(
                case_dir, attempt_id, targets, provenance, reason, str(exc), stage.name, raw_dir
            )
            raise CaptureError(
                f"ICSpector stage {stage.name} timed out after {config.timeout_seconds}s"
            ) from exc
        if return_code != 0:
            duration = time.monotonic() - started
            provenance.capture_duration_seconds = duration
            reason = f"ICSpector stage {stage.name} exited with status {return_code}"
            _record_failure(
                case_dir, attempt_id, targets, provenance, reason, stderr, stage.name, raw_dir
            )
            raise CaptureError(reason)
    duration = time.monotonic() - started
    provenance.capture_duration_seconds = duration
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
        _record_failure(
            case_dir, attempt_id, targets, provenance, reason, "", "normalization", raw_dir
        )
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


def read_capture_inputs(path: Path, protocol: Protocol) -> Tuple[List[str], Set[str]]:
    """Validate explicit targets and retain credential values only for output redaction."""
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        fieldnames = reader.fieldnames or []
        if "ip" not in fieldnames:
            raise ValueError("ips.csv must contain an 'ip' column")
        if protocol == Protocol.CODESYS_V3:
            missing = {"username", "password"} - set(fieldnames)
            if missing:
                raise ValueError("CODESYS ips.csv must contain username and password columns")
        rows = list(reader)
    targets = [
        str(ipaddress.ip_address(row["ip"].strip())) for row in rows if row.get("ip", "").strip()
    ]
    if not targets:
        raise ValueError("ips.csv contains no target IPs")
    secret_columns = {
        name
        for name in fieldnames
        if any(token in name.lower() for token in ("password", "username", "secret", "token"))
    }
    secrets = {row.get(name, "") for row in rows for name in secret_columns if row.get(name, "")}
    return targets, secrets


def build_icspector_commands(config: CaptureConfig, raw_dir: Path) -> List[CaptureStage]:
    """Build the reviewed Microsoft plugin -> parser -> analyzer sequence."""
    plugin_name, analyzers = _PROFILES[config.protocol]
    common = [
        str(config.icspector_path.resolve()),
        str(config.icspector_driver_path.resolve()),
        "-v",
        "-o",
        str(raw_dir.resolve()),
        plugin_name,
        "--ip",
        str(config.ips_csv.resolve()),
    ]
    if config.port is not None:
        common.extend(["--port", str(config.port)])
    stages = [CaptureStage("extract", list(common))]
    for stage_name, analyzer_name, extra_arguments in analyzers:
        stages.append(
            CaptureStage(
                stage_name,
                [*common, "--analyzer", analyzer_name, *extra_arguments],
            )
        )
    return stages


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
    if not config.icspector_driver_path.is_file():
        raise ValueError(f"ICSpector driver path does not exist: {config.icspector_driver_path}")
    for directory in (case_dir, case_dir / "snapshots", case_dir / "logs", case_dir / "failed"):
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / f".write-probe-{uuid4()}"
        try:
            probe.write_text("probe", encoding="utf-8")
            probe.unlink()
        except OSError as exc:
            raise ValueError(f"output directory is not writable: {directory}") from exc


def _run_streamed(
    command: List[str],
    log_path: Path,
    timeout: int,
    working_dir: Path,
    secrets: Set[str],
) -> Tuple[int, str]:
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        cwd=working_dir,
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
            safe_line = _redact(line, secrets)
            rendered = f"[{stream_name}] {safe_line.rstrip()}"
            print(rendered, file=sys.stderr if stream_name == "stderr" else sys.stdout)
            log.write(rendered + "\n")
            if stream_name == "stderr":
                stderr_lines.append(safe_line)
        log.write("command=" + json.dumps(command) + "\n")
    return return_code, "".join(stderr_lines)


def _redact(value: str, secrets: Set[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        value = value.replace(secret, "[REDACTED]")
    return value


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
    stage: Optional[str] = None,
    raw_dir: Optional[Path] = None,
) -> Path:
    raw_hash = hash_raw_bundle(raw_dir) if raw_dir is not None and raw_dir.is_dir() else None
    record = FailedCapture(
        attempt_id=attempt_id,
        failed_at=datetime.now(timezone.utc),
        target_ips=targets,
        source=provenance,
        stage=stage,
        reason=reason,
        stderr=stderr,
        raw_bundle_sha256=raw_hash,
    )
    output = case_dir / "failed" / f"{attempt_id}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(record.model_dump(mode="json"), sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    return output

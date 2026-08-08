"""Local command workflow for auditable, defensive PLC drift investigations."""

from __future__ import annotations

import importlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, NoReturn, cast

import typer

from drift.analysis.differ import ControllerMismatchError, DriftReport, compare_snapshots
from drift.analysis.heuristics import apply_heuristics
from drift.analysis.scoring import score_report
from drift.attack.mapping import (
    UnverifiedMappingError,
    apply_attack_mappings,
    unverified_mappings,
)
from drift.config import AnalysisConfig
from drift.models import Snapshot
from drift.report.builder import render_report

app = typer.Typer(help="Read-only PLC logic drift forensics.", no_args_is_help=True)
fixtures_app = typer.Typer(help="Generate synthetic offline evidence.")
attack_app = typer.Typer(help="Review ATT&CK for ICS hypothesis data.")
app.add_typer(fixtures_app, name="fixtures")
app.add_typer(attack_app, name="attack")


class OutputOptions:
    def __init__(self, *, verbose: bool, quiet: bool, json_output: bool, no_color: bool) -> None:
        self.verbose = verbose
        self.quiet = quiet
        self.json_output = json_output
        self.no_color = no_color


@app.callback()
def main(
    ctx: typer.Context,
    verbose: bool = typer.Option(False, "--verbose"),
    quiet: bool = typer.Option(False, "--quiet"),
    json_output: bool = typer.Option(False, "--json"),
    no_color: bool = typer.Option(False, "--no-color"),
) -> None:
    """Carry presentation preferences without changing forensic results."""
    if verbose and quiet:
        raise typer.BadParameter("--verbose and --quiet cannot be used together")
    ctx.obj = OutputOptions(
        verbose=verbose, quiet=quiet, json_output=json_output, no_color=no_color
    )


@app.command("init")
def init_case(ctx: typer.Context, case_id: str) -> None:
    """Scaffold a local evidence case with explicit lifecycle directories."""
    case_dir = _case_dir(case_id)
    if case_dir.exists():
        _fail(f"case already exists: {case_id}", 2)
    written = []
    for name in ("snapshots", "diffs", "reports", "raw", "logs", "failed"):
        path = case_dir / name
        path.mkdir(parents=True, exist_ok=True)
        written.append(str(path.resolve()))
    manifest = case_dir / "case.json"
    manifest.write_text(json.dumps({"case_id": case_id}, indent=2) + "\n", encoding="utf-8")
    written.append(str(manifest.resolve()))
    _emit(
        ctx, {"case_id": case_id, "written": written}, f"Wrote case {case_id}: {case_dir.resolve()}"
    )


@fixtures_app.command("generate")
def generate_fixtures(
    ctx: typer.Context,
    scenario: str = typer.Option(..., "--scenario"),
    case_id: str = typer.Option("demo", "--case"),
    seed: int = typer.Option(2411, "--seed"),
) -> None:
    """Emit synthetic A/B snapshots that exercise the same downstream path as captures."""
    from drift.fixtures.generator import SCENARIOS, write_pair

    if scenario not in SCENARIOS:
        _fail(f"unknown fixture scenario: {scenario}", 2)
    case_dir = _ensure_case(case_id)
    paths = write_pair(scenario, case_dir / "snapshots", seed)
    payload = {
        "case_id": case_id,
        "scenario": scenario,
        "written": [str(p.resolve()) for p in paths],
    }
    _emit(ctx, payload, "Wrote " + ", ".join(str(path.resolve()) for path in paths))


@app.command("list")
def list_snapshots(ctx: typer.Context, case_id: str = typer.Option(..., "--case")) -> None:
    """List capture identifiers, times, and integrity state for one case."""
    snapshots = []
    for path in sorted((_case_dir(case_id) / "snapshots").glob("*.json")):
        snapshot = Snapshot.model_validate_json(path.read_text(encoding="utf-8"))
        snapshots.append(
            {
                "name": path.stem,
                "snapshot_id": str(snapshot.snapshot_id),
                "captured_at": snapshot.captured_at.isoformat(),
                "integrity": "PASS" if snapshot.verify_integrity() else "FAIL",
                "path": str(path.resolve()),
            }
        )
    _emit(
        ctx,
        {"case_id": case_id, "snapshots": snapshots},
        "\n".join(item["name"] for item in snapshots) or "No snapshots.",
    )


@app.command("diff")
def diff_command(
    ctx: typer.Context,
    case_id: str = typer.Option(..., "--case"),
    from_id: str = typer.Option(..., "--from"),
    to_id: str = typer.Option(..., "--to"),
    force: bool = typer.Option(False, "--force"),
    auto_swap: bool = typer.Option(False, "--auto-swap"),
    strict_attack: bool = typer.Option(False, "--strict-attack"),
) -> None:
    """Compare, explain, score, and map two normalized evidence snapshots."""
    case_dir = _case_dir(case_id)
    before = _load_snapshot(case_dir, from_id)
    after = _load_snapshot(case_dir, to_id)
    try:
        report = compare_snapshots(before, after, force=force, auto_swap=auto_swap)
        report = apply_heuristics(report, AnalysisConfig())
        report = score_report(report)
        report = apply_attack_mappings(report, strict=strict_attack)
    except (ControllerMismatchError, UnverifiedMappingError) as exc:
        _fail(str(exc), 2)
    output = case_dir / "diffs" / f"{report.diff_id}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(report.to_canonical_json(), encoding="utf-8")
    payload = {
        "diff_id": report.diff_id,
        "finding_count": len(report.findings),
        "written": str(output.resolve()),
    }
    _emit(ctx, payload, f"Wrote diff {report.diff_id}: {output.resolve()}")


@app.command("report")
def report_command(
    ctx: typer.Context,
    case_id: str = typer.Option(..., "--case"),
    diff_id: str = typer.Option(..., "--diff"),
) -> None:
    """Render standalone HTML and Markdown from a persisted semantic diff."""
    case_dir = _case_dir(case_id)
    path = case_dir / "diffs" / f"{diff_id}.json"
    if not path.is_file():
        _fail(f"diff not found: {diff_id}", 2)
    report = DriftReport.model_validate_json(path.read_text(encoding="utf-8"))
    paths = render_report(report, case_dir / "reports")
    payload = {"diff_id": diff_id, "written": [str(item.resolve()) for item in paths]}
    _emit(ctx, payload, "Wrote " + ", ".join(str(item.resolve()) for item in paths))


@app.command("verify")
def verify_case(ctx: typer.Context, case_id: str = typer.Option(..., "--case")) -> None:
    """Recompute all normalized evidence hashes and fail distinctly on mismatch."""
    from drift.capture.integrity import verify_snapshot

    results: Dict[str, str] = {}
    for path in sorted((_case_dir(case_id) / "snapshots").glob("*.json")):
        snapshot = Snapshot.model_validate_json(path.read_text(encoding="utf-8"))
        normalized, raw = verify_snapshot(snapshot)
        passed = normalized and raw is not False
        results[path.stem] = "PASS" if passed else "FAIL"
    _emit(
        ctx,
        {"case_id": case_id, "integrity": results},
        "\n".join(f"{key}: {value}" for key, value in results.items()),
    )
    if any(value == "FAIL" for value in results.values()):
        raise typer.Exit(3)


@attack_app.command("verify")
def verify_attack(ctx: typer.Context) -> None:
    """Print every mapping that still needs an operator's explicit review."""
    mappings = [item.model_dump(mode="json") for item in unverified_mappings()]
    text = "\n".join(
        f"{item['technique_id']}: {item['technique_name']} (UNVERIFIED)" for item in mappings
    )
    _emit(ctx, {"unverified": mappings}, text or "All mappings are verified.")


@app.command("capture")
def capture_command(
    ctx: typer.Context,
    config: Path = typer.Option(..., "--config", exists=True, dir_okay=False),
    case_id: str = typer.Option(..., "--case"),
) -> None:
    """Delegate read-only acquisition to the safety-gated capture layer."""
    try:
        module = importlib.import_module("drift.capture.runner")
    except ImportError:
        _fail("capture support is not installed", 1)
    capture_from_config = cast(Callable[[Path, Path], Path], module.capture_from_config)
    try:
        output = capture_from_config(config, _ensure_case(case_id))
    except ValueError as exc:
        _fail(str(exc), 2)
    except RuntimeError as exc:
        _fail(str(exc), 1)
    _emit(ctx, {"written": str(output.resolve())}, f"Wrote snapshot: {output.resolve()}")


def _case_dir(case_id: str) -> Path:
    root = Path(os.environ.get("DRIFT_CASES_DIR", "cases"))
    return root / case_id


def _ensure_case(case_id: str) -> Path:
    case_dir = _case_dir(case_id)
    for name in ("snapshots", "diffs", "reports", "raw", "logs", "failed"):
        (case_dir / name).mkdir(parents=True, exist_ok=True)
    manifest = case_dir / "case.json"
    if not manifest.exists():
        manifest.write_text(json.dumps({"case_id": case_id}, indent=2) + "\n", encoding="utf-8")
    return case_dir


def _load_snapshot(case_dir: Path, identifier: str) -> Snapshot:
    direct = case_dir / "snapshots" / f"{identifier}.json"
    if direct.is_file():
        return Snapshot.model_validate_json(direct.read_text(encoding="utf-8"))
    for path in (case_dir / "snapshots").glob("*.json"):
        snapshot = Snapshot.model_validate_json(path.read_text(encoding="utf-8"))
        if str(snapshot.snapshot_id) == identifier:
            return snapshot
    _fail(f"snapshot not found: {identifier}", 2)


def _emit(ctx: typer.Context, payload: Dict[str, Any], human: str) -> None:
    options = _options(ctx)
    if options.quiet:
        return
    typer.echo(json.dumps(payload, sort_keys=True, default=str) if options.json_output else human)


def _options(ctx: typer.Context) -> OutputOptions:
    value = ctx.find_root().obj
    if isinstance(value, OutputOptions):
        return value
    return OutputOptions(verbose=False, quiet=False, json_output=False, no_color=False)


def _fail(message: str, code: int) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(code)

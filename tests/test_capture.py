import sys
from pathlib import Path

import pytest

from drift.capture.integrity import hash_raw_bundle, verify_snapshot
from drift.capture.runner import (
    CaptureConfig,
    CaptureError,
    read_target_ips,
    run_capture,
    validate_allowlist,
)
from drift.models import Protocol, Snapshot


def test_allowlist_refuses_and_names_out_of_range_address() -> None:
    with pytest.raises(ValueError, match="192.0.2.20"):
        validate_allowlist(["192.0.2.10", "192.0.2.20"], ["192.0.2.0/28"])


def test_ips_csv_requires_ip_column(tmp_path: Path) -> None:
    path = tmp_path / "ips.csv"
    path.write_text("address\n192.0.2.10\n", encoding="utf-8")
    with pytest.raises(ValueError, match="ip.*column"):
        read_target_ips(path)


def test_raw_bundle_hash_is_path_sensitive_and_deterministic(tmp_path: Path) -> None:
    (tmp_path / "a").write_text("same", encoding="utf-8")
    first = hash_raw_bundle(tmp_path)
    assert first == hash_raw_bundle(tmp_path)
    (tmp_path / "a").rename(tmp_path / "b")
    assert hash_raw_bundle(tmp_path) != first


def test_successful_read_only_capture_and_raw_verification(tmp_path: Path) -> None:
    case_dir = tmp_path / "cases" / "CASE-1"
    ips = tmp_path / "ips.csv"
    ips.write_text("ip\n192.0.2.10\n", encoding="utf-8")
    script = (
        "from pathlib import Path; p=Path(__import__('sys').argv[1]); "
        "(p/'project.yaml').write_text('metadata:\\n  project_name: Lab\\n'); "
        "(p/'pous.yaml').write_text(\"pous:\\n  - name: Main\\n"
        "    source_text: 'PROGRAM Main END_PROGRAM'\\n\"); "
        "(p/'tasks.yaml').write_text('tasks: []\\n'); print('captured')"
    )
    config = CaptureConfig(
        icspector_path=Path(sys.executable),
        ips_csv=ips,
        allowlist=["192.0.2.0/24"],
        protocol=Protocol.CODESYS_V3,
        arguments=["-c", script, "{raw_output}"],
        captured_by="operator.one",
        raw_output_root=tmp_path / "raw",
    )
    output = run_capture(config, case_dir)
    snapshot = Snapshot.model_validate_json(output.read_text(encoding="utf-8"))
    assert snapshot.captured_by == "operator.one"
    assert verify_snapshot(snapshot) == (True, True)


def test_failed_capture_is_recorded(tmp_path: Path) -> None:
    case_dir = tmp_path / "cases" / "CASE-2"
    ips = tmp_path / "ips.csv"
    ips.write_text("ip\n192.0.2.10\n", encoding="utf-8")
    config = CaptureConfig(
        icspector_path=Path(sys.executable),
        ips_csv=ips,
        allowlist=["192.0.2.0/24"],
        protocol=Protocol.CODESYS_V3,
        arguments=["-c", "import sys; print('failed', file=sys.stderr); sys.exit(7)"],
        captured_by="operator.one",
    )
    with pytest.raises(CaptureError, match="status 7"):
        run_capture(config, case_dir)
    records = list((case_dir / "failed").glob("*.json"))
    assert len(records) == 1
    assert "failed" in records[0].read_text(encoding="utf-8")

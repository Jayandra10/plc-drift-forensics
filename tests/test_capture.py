import sys
from pathlib import Path

import pytest

from drift.capture.integrity import hash_raw_bundle, verify_snapshot
from drift.capture.runner import (
    CaptureConfig,
    CaptureError,
    build_icspector_commands,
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
    ips.write_text(
        "ip,username,password\n192.0.2.10,lab.operator,correct-horse\n", encoding="utf-8"
    )
    driver = tmp_path / "driver.py"
    driver.write_text(
        "from pathlib import Path\n"
        "import json\n"
        "import sys\n"
        "out = Path(sys.argv[sys.argv.index('-o') + 1])\n"
        "app = out / 'CodeSysV3' / 'CS3RawFileParser' / '192_0_2_10' / 'Lab'\n"
        "app.mkdir(parents=True, exist_ok=True)\n"
        "(app / 'project_info.json').write_text(json.dumps({'name': 'Lab'}))\n"
        "print('captured')\n",
        encoding="utf-8",
    )
    config = CaptureConfig(
        icspector_path=Path(sys.executable),
        icspector_driver_path=driver,
        ips_csv=ips,
        allowlist=["192.0.2.0/24"],
        protocol=Protocol.CODESYS_V3,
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
    ips.write_text(
        "ip,username,password\n192.0.2.10,secret-user,secret-password\n",
        encoding="utf-8",
    )
    driver = tmp_path / "driver.py"
    driver.write_text(
        "import sys\n"
        "print('failed secret-user secret-password', file=sys.stderr)\n"
        "raise SystemExit(7)\n",
        encoding="utf-8",
    )
    config = CaptureConfig(
        icspector_path=Path(sys.executable),
        icspector_driver_path=driver,
        ips_csv=ips,
        allowlist=["192.0.2.0/24"],
        protocol=Protocol.CODESYS_V3,
        captured_by="operator.one",
    )
    with pytest.raises(CaptureError, match="extract.*status 7"):
        run_capture(config, case_dir)
    records = list((case_dir / "failed").glob("*.json"))
    assert len(records) == 1
    record = records[0].read_text(encoding="utf-8")
    assert "failed" in record
    assert "secret-user" not in record
    assert "secret-password" not in record
    assert "[REDACTED]" in record
    assert '"stage":"extract"' in record
    assert '"raw_bundle_sha256":' in record
    log = next((case_dir / "logs").glob("*.log")).read_text(encoding="utf-8")
    assert "secret-user" not in log
    assert "secret-password" not in log


def test_live_s7_capture_remains_disabled(tmp_path: Path) -> None:
    config = CaptureConfig(
        icspector_path=tmp_path / "python.exe",
        icspector_driver_path=tmp_path / "driver.py",
        ips_csv=tmp_path / "ips.csv",
        allowlist=["192.0.2.0/24"],
        protocol=Protocol.S7COMM,
        captured_by="operator.one",
    )
    with pytest.raises(ValueError, match="live s7comm capture is disabled"):
        run_capture(config, tmp_path / "case")


def test_codesys_capture_requires_credential_columns(tmp_path: Path) -> None:
    ips = tmp_path / "ips.csv"
    ips.write_text("ip\n192.0.2.10\n", encoding="utf-8")
    config = CaptureConfig(
        icspector_path=Path(sys.executable),
        icspector_driver_path=tmp_path / "driver.py",
        ips_csv=ips,
        allowlist=["192.0.2.0/24"],
        protocol=Protocol.CODESYS_V3,
        captured_by="operator.one",
    )
    (tmp_path / "driver.py").write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="username and password"):
        run_capture(config, tmp_path / "case")


def test_real_codesys_command_sequence(tmp_path: Path) -> None:
    python = tmp_path / "python.exe"
    driver = tmp_path / "driver.py"
    ips = tmp_path / "ips.csv"
    for path in (python, driver, ips):
        path.write_text("", encoding="utf-8")
    config = CaptureConfig(
        icspector_path=python,
        icspector_driver_path=driver,
        ips_csv=ips,
        allowlist=["192.0.2.0/24"],
        protocol=Protocol.CODESYS_V3,
        captured_by="operator.one",
        port=11740,
    )
    stages = build_icspector_commands(config, tmp_path / "raw")
    assert [stage.name for stage in stages] == ["extract", "raw-parser", "block-logic"]
    assert [stage.command[-1] for stage in stages] == [
        "11740",
        "CS3RawFileParser",
        "--logic_all",
    ]
    assert stages[0].command[2:6] == ["-v", "-o", str((tmp_path / "raw").resolve()), "CodeSysV3"]

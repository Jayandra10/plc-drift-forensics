import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from drift.cli import app

runner = CliRunner()


def test_complete_offline_cli_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DRIFT_CASES_DIR", str(tmp_path))
    assert runner.invoke(app, ["init", "demo"]).exit_code == 0
    generated = runner.invoke(
        app, ["--json", "fixtures", "generate", "--scenario", "logic_injection"]
    )
    assert generated.exit_code == 0, generated.output
    assert len(json.loads(generated.stdout)["written"]) == 2
    listed = runner.invoke(app, ["list", "--case", "demo"])
    assert listed.exit_code == 0 and "A" in listed.stdout and "B" in listed.stdout
    compared = runner.invoke(app, ["--json", "diff", "--case", "demo", "--from", "A", "--to", "B"])
    assert compared.exit_code == 0, compared.output
    diff_id = json.loads(compared.stdout)["diff_id"]
    rendered = runner.invoke(app, ["report", "--case", "demo", "--diff", diff_id])
    assert rendered.exit_code == 0, rendered.output
    assert runner.invoke(app, ["verify", "--case", "demo"]).exit_code == 0
    attack = runner.invoke(app, ["attack", "verify"])
    assert attack.exit_code == 0 and "UNVERIFIED" in attack.stdout


def test_cli_invalid_inputs_have_exit_code_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DRIFT_CASES_DIR", str(tmp_path))
    result = runner.invoke(app, ["fixtures", "generate", "--scenario", "not-real"])
    assert result.exit_code == 2
    capture = runner.invoke(
        app, ["capture", "--config", str(tmp_path / "missing.yaml"), "--case", "demo"]
    )
    assert capture.exit_code == 2


def test_conflicting_global_flags_are_invalid() -> None:
    result = runner.invoke(app, ["--verbose", "--quiet", "attack", "verify"])
    assert result.exit_code == 2

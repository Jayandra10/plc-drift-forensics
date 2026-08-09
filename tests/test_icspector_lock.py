import json
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_icspector_source_and_moving_dependencies_are_pinned() -> None:
    lock = json.loads((ROOT / "integrations" / "icspector" / "lock.json").read_text())
    assert re.fullmatch(r"[0-9a-f]{40}", lock["commit"])
    assert re.fullmatch(r"[0-9a-f]{40}", lock["pycomm3_commit"])
    requirements = (ROOT / "integrations" / "icspector" / "requirements.txt").read_text()
    assert "@dev" not in requirements
    assert lock["pycomm3_commit"] in requirements
    assert "netifaces2==0.0.22" in requirements


def test_icspector_requirements_use_exact_versions() -> None:
    lines = (
        ROOT.joinpath("integrations", "icspector", "requirements.txt")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert lines
    assert all("==" in line or " @ git+https://" in line for line in lines if line.strip())

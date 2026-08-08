from pathlib import Path

import pytest

from drift.adapters import CodesysAdapter, RockwellAdapter, S7CommAdapter, SnapshotAdapter
from drift.models import Protocol, SourceProvenance, Target

ADAPTERS = [
    (CodesysAdapter, Protocol.CODESYS_V3),
    (S7CommAdapter, Protocol.S7COMM),
    (RockwellAdapter, Protocol.ROCKWELL_CIP),
]


@pytest.mark.parametrize(("adapter_type", "protocol"), ADAPTERS)
@pytest.mark.parametrize("condition", ["empty", "truncated", "malformed"])
def test_adapter_degrades_without_exception(
    tmp_path: Path,
    adapter_type: type[SnapshotAdapter],
    protocol: Protocol,
    condition: str,
) -> None:
    if condition == "truncated":
        (tmp_path / "project.yaml").write_text("metadata: {}", encoding="utf-8")
    elif condition == "malformed":
        (tmp_path / "project.yaml").write_text("metadata: [", encoding="utf-8")
        (tmp_path / "pous.yaml").write_text("pous: not-a-list", encoding="utf-8")
    adapter = adapter_type()
    snapshot = adapter.parse(
        tmp_path,
        Target(ip_address="192.0.2.10", protocol=protocol),
        SourceProvenance(plugin_name=protocol.value),
    )
    assert snapshot.adapter_warnings
    assert snapshot.verify_integrity()


def test_codesys_configured_extraction(tmp_path: Path) -> None:
    (tmp_path / "project.yaml").write_text(
        "metadata:\n  project_name: Demo\n  custom: retained\n", encoding="utf-8"
    )
    (tmp_path / "pous.yaml").write_text(
        "pous:\n  - name: Main\n    pou_type: program\n    language: st\n"
        "    source_text: 'PROGRAM Main END_PROGRAM'\n",
        encoding="utf-8",
    )
    (tmp_path / "tasks.yaml").write_text(
        "tasks:\n  - name: MainCycle\n    task_type: cyclic\n    interval_ms: 100\n"
        "    assigned_pous: [Main]\n",
        encoding="utf-8",
    )
    adapter = CodesysAdapter()
    assert adapter.can_handle(tmp_path)
    snapshot = adapter.parse(
        tmp_path,
        Target(ip_address="192.0.2.10", protocol=Protocol.CODESYS_V3),
        SourceProvenance(plugin_name="codesys"),
    )
    assert snapshot.metadata.project_name == "Demo"
    assert snapshot.metadata.raw_attributes == {"custom": "retained"}
    assert snapshot.program_organization_units[0].name == "Main"
    assert snapshot.tasks[0].assigned_pous == ["Main"]

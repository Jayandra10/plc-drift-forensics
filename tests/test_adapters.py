from datetime import datetime, timezone
from pathlib import Path

import pytest

from drift.adapters import CodesysAdapter, RockwellAdapter, S7CommAdapter, SnapshotAdapter
from drift.models import NetworkReferenceKind, Protocol, SourceProvenance, Target, TaskType

FIXTURES = Path(__file__).parent / "fixtures" / "icspector"
ADAPTERS = [
    (CodesysAdapter, Protocol.CODESYS_V3),
    (S7CommAdapter, Protocol.S7COMM),
    (RockwellAdapter, Protocol.ROCKWELL_CIP),
]


@pytest.mark.parametrize(("adapter_type", "protocol"), ADAPTERS)
@pytest.mark.parametrize("condition", ["empty", "malformed"])
def test_adapter_degrades_without_exception(
    tmp_path: Path,
    adapter_type: type[SnapshotAdapter],
    protocol: Protocol,
    condition: str,
) -> None:
    if condition == "malformed":
        marker = {
            Protocol.CODESYS_V3: tmp_path
            / "CodeSysV3"
            / "CS3RawFileParser"
            / "192_0_2_10"
            / "App"
            / "project_info.json",
            Protocol.S7COMM: tmp_path / "S7" / "S7RawFileParser" / "192_0_2_10.json",
            Protocol.ROCKWELL_CIP: tmp_path
            / "RockwellRslogix"
            / "RockwellRslogixRawFileParser"
            / "192_0_2_10"
            / "192_0_2_10.json",
        }[protocol]
        marker.parent.mkdir(parents=True)
        marker.write_text("{", encoding="utf-8")
    adapter = adapter_type()
    snapshot = adapter.parse(
        tmp_path,
        Target(ip_address="192.0.2.10", protocol=protocol),
        SourceProvenance(plugin_name=protocol.value),
    )
    assert snapshot.adapter_warnings
    assert snapshot.verify_integrity()


def test_codesys_source_defined_contract() -> None:
    adapter = CodesysAdapter()
    raw_dir = FIXTURES / "codesys"
    assert adapter.can_handle(raw_dir)
    snapshot = adapter.parse(
        raw_dir,
        Target(ip_address="192.0.2.10", protocol=Protocol.CODESYS_V3),
        SourceProvenance(plugin_name="CodeSysV3"),
    )
    assert snapshot.metadata.project_name == "TankPumpLab"
    assert snapshot.metadata.project_version == "1.2.0"
    assert snapshot.metadata.last_download_at == datetime(2026, 8, 9, 18, 0, tzinfo=timezone.utc)
    pous = {item.name: item for item in snapshot.program_organization_units}
    assert "TankPumpLab/MainControl" in pous
    assert pous["TankPumpLab/MainControl"].called_pous == ["TankPumpLab/PumpLogic"]
    assert pous["TankPumpLab/SysSocketOpen"].network_references[0].kind == (
        NetworkReferenceKind.LIBRARY
    )
    assert snapshot.tasks[0].name == "TankPumpLab/MainCycle"
    assert snapshot.tasks[0].task_type == TaskType.CYCLIC
    assert snapshot.tasks[0].assigned_pous == ["TankPumpLab/MainControl"]
    assert snapshot.tasks[0].raw_attributes["configuration"]["dwInterval"] == 100000
    assert snapshot.verify_integrity()


def test_s7_source_defined_contract() -> None:
    adapter = S7CommAdapter()
    raw_dir = FIXTURES / "s7"
    assert adapter.can_handle(raw_dir)
    snapshot = adapter.parse(
        raw_dir,
        Target(ip_address="192.0.2.20", protocol=Protocol.S7COMM),
        SourceProvenance(plugin_name="S7"),
    )
    pous = {item.name: item for item in snapshot.program_organization_units}
    assert pous["MainCycle"].source_text == "UC FC 10\nBE\n"
    assert pous["MainCycle"].author == "LAB"
    assert pous["TCON_PAR"].network_references[0].value == "192.0.2.50"
    assert snapshot.metadata.raw_attributes["rack_slots"][0]["rack"] == 0


def test_rockwell_source_defined_contract() -> None:
    adapter = RockwellAdapter()
    raw_dir = FIXTURES / "rockwell"
    assert adapter.can_handle(raw_dir)
    snapshot = adapter.parse(
        raw_dir,
        Target(ip_address="192.0.2.30", protocol=Protocol.ROCKWELL_CIP),
        SourceProvenance(plugin_name="RockwellRslogix"),
    )
    assert snapshot.metadata.project_name == "TankPumpLogix"
    assert snapshot.program_organization_units[0].name == "PumpProgram/MainRoutine"
    assert snapshot.program_organization_units[0].source_text is None
    assert snapshot.tasks[0].assigned_pous == ["PumpProgram/MainRoutine"]
    assert snapshot.tasks[0].task_type == TaskType.CYCLIC

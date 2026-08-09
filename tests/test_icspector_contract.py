import json
import shutil
from pathlib import Path

from drift.adapters import CodesysAdapter
from drift.analysis.differ import DriftCategory, compare_snapshots
from drift.models import Protocol, SourceProvenance, Target

FIXTURE = Path(__file__).parent / "fixtures" / "icspector" / "codesys"


def test_retained_codesys_contract_detects_graph_and_task_drift(tmp_path: Path) -> None:
    before_dir = tmp_path / "before"
    after_dir = tmp_path / "after"
    shutil.copytree(FIXTURE, before_dir)
    shutil.copytree(FIXTURE, after_dir)
    app_dir = after_dir / "CodeSysV3" / "CS3RawFileParser" / "192_0_2_10" / "TankPumpLab"
    graph_path = app_dir / "call_graph" / "MainCycle.gexf"
    graph_path.write_text(
        graph_path.read_text(encoding="utf-8").replace(
            '<edge id="1" source="1" target="2" />',
            '<edge id="1" source="1" target="3" />',
        ),
        encoding="utf-8",
    )
    task_path = app_dir / "taskinfo.json"
    tasks = json.loads(task_path.read_text(encoding="utf-8"))
    tasks[0]["taskinfo"]["dwInterval"] = 200000
    task_path.write_text(json.dumps(tasks, indent=2) + "\n", encoding="utf-8")

    adapter = CodesysAdapter()
    target = Target(ip_address="192.0.2.10", protocol=Protocol.CODESYS_V3)
    provenance = SourceProvenance(plugin_name="CodeSysV3")
    before = adapter.parse(before_dir, target, provenance)
    after = adapter.parse(after_dir, target, provenance)
    report = compare_snapshots(before, after)
    categories = {finding.category for finding in report.findings}
    assert DriftCategory.POU_LOGIC_MODIFIED in categories
    assert DriftCategory.TASK_CONFIGURATION_CHANGED in categories
    assert report.call_graph_delta.added_edges == [
        ("TankPumpLab/MainControl", "TankPumpLab/SysSocketOpen")
    ]

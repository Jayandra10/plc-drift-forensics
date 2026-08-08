from datetime import timedelta

import pytest

from drift.analysis.differ import (
    ControllerMismatchError,
    DriftCategory,
    DriftReport,
    compare_snapshots,
)
from fixtures.generator import generate_pair


def categories(report: DriftReport) -> set[DriftCategory]:
    return {finding.category for finding in report.findings}


def test_identical_semantics_produce_zero_findings() -> None:
    before, after = generate_pair("no_change")
    report = compare_snapshots(before, after)
    assert report.findings == []
    assert len(report.unchanged_inventory) == 10


def test_logic_diff_has_stable_id_and_line_summary() -> None:
    before, after = generate_pair("no_change")
    old = after.program_organization_units[0]
    source = (old.source_text or "") + "Injected := FALSE;\n"
    changed = old.model_copy(
        update={
            "source_text": source,
            "source_sha256": __import__("hashlib").sha256(source.encode()).hexdigest(),
        }
    )
    after.program_organization_units[0] = changed
    report = compare_snapshots(before, after)
    finding = next(
        item for item in report.findings if item.category == DriftCategory.POU_LOGIC_MODIFIED
    )
    assert finding.line_summary and finding.line_summary.added == 1
    assert finding.finding_id == compare_snapshots(before, after).findings[0].finding_id


def test_different_controller_refused_unless_forced() -> None:
    before, after = generate_pair("no_change")
    after.target = after.target.model_copy(update={"ip_address": "192.0.2.11"})
    with pytest.raises(ControllerMismatchError, match="different controllers"):
        compare_snapshots(before, after)
    assert compare_snapshots(before, after, force=True)


def test_reverse_chronology_warns_and_can_swap() -> None:
    before, after = generate_pair("no_change")
    report = compare_snapshots(after, before, auto_swap=True)
    assert len(report.warnings) == 2
    assert report.before_snapshot.captured_at < report.after_snapshot.captured_at


def test_completely_disjoint_snapshots() -> None:
    before, after = generate_pair("no_change")
    after.program_organization_units = []
    after.tasks = []
    result = categories(compare_snapshots(before, after))
    assert DriftCategory.POU_REMOVED in result
    assert DriftCategory.TASK_REMOVED in result
    assert DriftCategory.CALL_GRAPH_CHANGED in result


def test_firmware_and_timestamp_anomaly() -> None:
    before, after = generate_pair("no_change")
    after.target = after.target.model_copy(update={"firmware_version": "3.5.20"})
    pou = after.program_organization_units[0]
    assert pou.created_at is not None
    after.program_organization_units[0] = pou.model_copy(
        update={"modified_at": pou.created_at - timedelta(days=1)}
    )
    result = categories(compare_snapshots(before, after))
    assert {DriftCategory.FIRMWARE_CHANGED, DriftCategory.TIMESTAMP_ANOMALY} <= result

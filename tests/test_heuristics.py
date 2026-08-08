from datetime import timedelta

import pytest

from drift.analysis.differ import DriftCategory, compare_snapshots
from drift.analysis.heuristics import (
    RULES,
    apply_heuristics,
    author_anomaly,
    timestamp_outlier,
)
from drift.config import AnalysisConfig
from fixtures.generator import generate_pair


def hit_ids(scenario: str) -> set[str]:
    report = apply_heuristics(
        compare_snapshots(*generate_pair(scenario)),
        AnalysisConfig(expected_authors={"lab.operator"}),
    )
    return {str(hit["rule_id"]) for finding in report.findings for hit in finding.heuristic_hits}


@pytest.mark.parametrize(
    ("scenario", "rule_id"),
    [
        ("task_manipulation", "cyclic_task_manipulation"),
        ("logic_injection", "newly_reachable_logic"),
        ("network_capability", "network_capability_introduction"),
        ("stealth_edit", "logic_without_metadata"),
        ("noisy_recompile", "metadata_without_logic"),
        ("logic_injection", "main_block_modification"),
    ],
)
def test_rule_positive_scenarios(scenario: str, rule_id: str) -> None:
    assert rule_id in hit_ids(scenario)


def test_every_rule_has_a_negative_case() -> None:
    report = compare_snapshots(*generate_pair("benign_maintenance"))
    finding = report.findings[0]
    config = AnalysisConfig(expected_authors={"lab.operator"}, silent_growth_percent=999)
    for rule in RULES:
        assert rule(finding, report.before_snapshot, report.after_snapshot, config) == []


def test_timestamp_and_author_positive_and_negative() -> None:
    before, after = generate_pair("stealth_edit")
    pou = after.program_organization_units[4]
    assert pou.created_at is not None
    after.program_organization_units[4] = pou.model_copy(
        update={"author": "", "modified_at": pou.created_at - timedelta(hours=1)}
    )
    finding = next(
        item
        for item in compare_snapshots(before, after).findings
        if item.category == DriftCategory.POU_LOGIC_MODIFIED
    )
    config = AnalysisConfig(expected_authors={"lab.operator"})
    assert timestamp_outlier(finding, before, after, config)
    assert author_anomaly(finding, before, after, config)


def test_silent_growth_positive() -> None:
    before, after = generate_pair("stealth_edit")
    report = apply_heuristics(
        compare_snapshots(before, after), AnalysisConfig(silent_growth_percent=1)
    )
    assert any(
        hit["rule_id"] == "silent_growth"
        for finding in report.findings
        for hit in finding.heuristic_hits
    )

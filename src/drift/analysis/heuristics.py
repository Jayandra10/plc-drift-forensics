"""Small explainable rules that elevate forensic observations, never attribution."""

from __future__ import annotations

from typing import Callable, List, Optional

from drift.analysis.differ import DriftCategory, DriftFinding, DriftReport
from drift.config import AnalysisConfig
from drift.models import POU, Snapshot, StrictModel, TaskType


class HeuristicHit(StrictModel):
    rule_id: str
    severity_contribution: int
    rationale: str


Rule = Callable[[DriftFinding, Snapshot, Snapshot, AnalysisConfig], List[HeuristicHit]]


def timestamp_outlier(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Surface temporally implausible edits for human maintenance-log review."""
    pou = _after_pou(finding, after)
    if pou is None or pou.modified_at is None:
        return []
    invalid_order = pou.created_at is not None and pou.modified_at < pou.created_at
    in_window = any(
        window.start <= pou.modified_at <= window.end for window in config.maintenance_windows
    )
    outside_hours = not (
        config.working_hour_start <= pou.modified_at.hour < config.working_hour_end
    )
    if invalid_order or (not in_window and outside_hours):
        return [
            HeuristicHit(
                rule_id="timestamp_outlier",
                severity_contribution=1,
                rationale=(
                    "The modification time is out of order or outside declared operating windows."
                ),
            )
        ]
    return []


def author_anomaly(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Flag missing or unexpected authorship on blocks involved in drift."""
    pou = _after_pou(finding, after)
    if pou is None:
        return []
    if not pou.author or (config.expected_authors and pou.author not in config.expected_authors):
        return [
            HeuristicHit(
                rule_id="author_anomaly",
                severity_contribution=1,
                rationale="The affected block has missing or unexpected author attribution.",
            )
        ]
    return []


def cyclic_task_manipulation(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Elevate scheduling changes that alter deterministic control execution."""
    del before, config
    if finding.category not in {
        DriftCategory.TASK_INTERVAL_CHANGED,
        DriftCategory.TASK_ASSIGNMENT_CHANGED,
        DriftCategory.TASK_CONFIGURATION_CHANGED,
    }:
        return []
    name = _path_name(finding, "tasks")
    task = next((item for item in after.tasks if item.name == name), None)
    if task and task.task_type == TaskType.CYCLIC:
        return [
            HeuristicHit(
                rule_id="cyclic_task_manipulation",
                severity_contribution=1,
                rationale="A cyclic task's timing, priority, watchdog, or assignment changed.",
            )
        ]
    return []


def newly_reachable_logic(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Distinguish executable additions from isolated dormant code."""
    del before, after, config
    if finding.newly_reachable:
        names = ", ".join(finding.newly_reachable)
        return [
            HeuristicHit(
                rule_id="newly_reachable_logic",
                severity_contribution=1,
                rationale=f"New logic became reachable from a task entry point: {names}.",
            )
        ]
    return []


def network_capability_introduction(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Highlight new communications primitives for destination validation."""
    del before, after, config
    if finding.category == DriftCategory.NETWORK_REFERENCE_ADDED:
        return [
            HeuristicHit(
                rule_id="network_capability_introduction",
                severity_contribution=1,
                rationale="A new IP, port, library, or socket primitive appears in control logic.",
            )
        ]
    return []


def logic_without_metadata(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Detect logic changes whose modification metadata remained static."""
    del config
    if finding.category != DriftCategory.POU_LOGIC_MODIFIED:
        return []
    old, new = _paired_pous(finding, before, after)
    if old and new and old.modified_at == new.modified_at and old.version == new.version:
        return [
            HeuristicHit(
                rule_id="logic_without_metadata",
                severity_contribution=1,
                rationale="Logic changed without a corresponding timestamp or version update.",
            )
        ]
    return []


def metadata_without_logic(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Retain recompile evidence at deliberately low significance."""
    del before, after, config
    if finding.category == DriftCategory.POU_METADATA_ONLY:
        return [
            HeuristicHit(
                rule_id="metadata_without_logic",
                severity_contribution=1,
                rationale="Metadata changed while the normalized logic hash remained identical.",
            )
        ]
    return []


def silent_growth(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Flag material code growth that was not accompanied by a version increment."""
    if finding.category != DriftCategory.POU_LOGIC_MODIFIED:
        return []
    old, new = _paired_pous(finding, before, after)
    if old and new and old.size_bytes > 0:
        growth = ((new.size_bytes - old.size_bytes) / old.size_bytes) * 100
        if growth >= config.silent_growth_percent and old.version == new.version:
            return [
                HeuristicHit(
                    rule_id="silent_growth",
                    severity_contribution=1,
                    rationale=f"The block grew {growth:.1f}% without a version increment.",
                )
            ]
    return []


def main_block_modification(
    finding: DriftFinding, before: Snapshot, after: Snapshot, config: AnalysisConfig
) -> List[HeuristicHit]:
    """Elevate edits to primary cyclic entry points with broad process influence."""
    del before, config
    if finding.category != DriftCategory.POU_LOGIC_MODIFIED:
        return []
    name = _path_name(finding, "program_organization_units")
    entry_points = {
        name
        for task in after.tasks
        if task.task_type == TaskType.CYCLIC
        for name in task.assigned_pous
    }
    if name in entry_points or name.casefold() in {"main", "maincontrol", "ob1"}:
        return [
            HeuristicHit(
                rule_id="main_block_modification",
                severity_contribution=1,
                rationale="Logic changed in a primary cyclic program entry point.",
            )
        ]
    return []


RULES: List[Rule] = [
    timestamp_outlier,
    author_anomaly,
    cyclic_task_manipulation,
    newly_reachable_logic,
    network_capability_introduction,
    logic_without_metadata,
    metadata_without_logic,
    silent_growth,
    main_block_modification,
]


def apply_heuristics(report: DriftReport, config: AnalysisConfig) -> DriftReport:
    """Return a deep copy with deterministic rule explanations on every finding."""
    result = report.model_copy(deep=True)
    for finding in result.findings:
        hits = [
            hit.model_dump(mode="json")
            for rule in RULES
            for hit in rule(finding, result.before_snapshot, result.after_snapshot, config)
        ]
        finding.heuristic_hits = hits
    return result


def _path_name(finding: DriftFinding, prefix: str) -> str:
    parts = finding.object_path.split("/")
    return parts[1] if len(parts) > 1 and parts[0] == prefix else ""


def _after_pou(finding: DriftFinding, snapshot: Snapshot) -> Optional[POU]:
    name = _path_name(finding, "program_organization_units")
    return next((pou for pou in snapshot.program_organization_units if pou.name == name), None)


def _paired_pous(
    finding: DriftFinding, before: Snapshot, after: Snapshot
) -> tuple[Optional[POU], Optional[POU]]:
    name = _path_name(finding, "program_organization_units")
    old = next((pou for pou in before.program_organization_units if pou.name == name), None)
    new = next((pou for pou in after.program_organization_units if pou.name == name), None)
    return old, new

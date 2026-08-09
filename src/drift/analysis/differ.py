"""Semantic comparison that describes evidence changes without touching a controller."""

from __future__ import annotations

import difflib
import hashlib
import json
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import Field

from drift.models import POU, Snapshot, StrictModel, Task


class DriftCategory(str, Enum):
    POU_ADDED = "POU_ADDED"
    POU_REMOVED = "POU_REMOVED"
    POU_LOGIC_MODIFIED = "POU_LOGIC_MODIFIED"
    POU_METADATA_ONLY = "POU_METADATA_ONLY"
    TASK_ADDED = "TASK_ADDED"
    TASK_REMOVED = "TASK_REMOVED"
    TASK_INTERVAL_CHANGED = "TASK_INTERVAL_CHANGED"
    TASK_ASSIGNMENT_CHANGED = "TASK_ASSIGNMENT_CHANGED"
    TASK_CONFIGURATION_CHANGED = "TASK_CONFIGURATION_CHANGED"
    CALL_GRAPH_CHANGED = "CALL_GRAPH_CHANGED"
    NETWORK_REFERENCE_ADDED = "NETWORK_REFERENCE_ADDED"
    AUTHOR_CHANGED = "AUTHOR_CHANGED"
    TIMESTAMP_ANOMALY = "TIMESTAMP_ANOMALY"
    FIRMWARE_CHANGED = "FIRMWARE_CHANGED"


class LineSummary(StrictModel):
    added: int = 0
    removed: int = 0
    changed: int = 0


class DriftFinding(StrictModel):
    finding_id: str
    category: DriftCategory
    object_path: str
    before: Any = None
    after: Any = None
    unified_diff: Optional[str] = None
    line_summary: Optional[LineSummary] = None
    newly_reachable: List[str] = Field(default_factory=list)
    heuristic_hits: List[Dict[str, Any]] = Field(default_factory=list)
    score: Optional[int] = None
    band: Optional[str] = None
    score_breakdown: List[Dict[str, Any]] = Field(default_factory=list)
    attack_mappings: List[Dict[str, Any]] = Field(default_factory=list)


class CallGraphDelta(StrictModel):
    added_edges: List[Tuple[str, str]] = Field(default_factory=list)
    removed_edges: List[Tuple[str, str]] = Field(default_factory=list)
    newly_reachable: List[str] = Field(default_factory=list)


class DriftReport(StrictModel):
    diff_id: str
    before_snapshot: Snapshot
    after_snapshot: Snapshot
    findings: List[DriftFinding]
    warnings: List[str] = Field(default_factory=list)
    unchanged_inventory: List[str] = Field(default_factory=list)
    call_graph_delta: CallGraphDelta = Field(default_factory=CallGraphDelta)

    def to_canonical_json(self) -> str:
        """Persist a stable investigation result suitable for later rendering."""
        return (
            json.dumps(
                self.model_dump(mode="json"),
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            )
            + "\n"
        )


class ControllerMismatchError(ValueError):
    """Raised when evidence from different controller identities is compared."""


def compare_snapshots(
    before: Snapshot,
    after: Snapshot,
    *,
    force: bool = False,
    auto_swap: bool = False,
    max_diff_lines: int = 500,
) -> DriftReport:
    """Compare normalized evidence semantically and preserve chronology warnings."""
    warnings: List[str] = []
    if _controller_identity(before) != _controller_identity(after) and not force:
        raise ControllerMismatchError(
            "snapshots identify different controllers; pass force=True only after review"
        )
    if before.captured_at > after.captured_at:
        warnings.append("Snapshots are in reverse chronological order.")
        if auto_swap:
            before, after = after, before
            warnings.append("Snapshots were automatically swapped into chronological order.")

    findings: List[DriftFinding] = []
    unchanged: List[str] = []
    before_pous = {p.name: p for p in before.program_organization_units}
    after_pous = {p.name: p for p in after.program_organization_units}
    for name in sorted(before_pous.keys() | after_pous.keys()):
        old, new = before_pous.get(name), after_pous.get(name)
        path = f"program_organization_units/{name}"
        if old is None:
            findings.append(_finding(DriftCategory.POU_ADDED, path, None, new))
            continue
        if new is None:
            findings.append(_finding(DriftCategory.POU_REMOVED, path, old, None))
            continue
        findings.extend(_compare_pou(old, new, path, max_diff_lines))
        if not any(item.object_path.startswith(path) for item in findings):
            unchanged.append(path)

    before_tasks = {task.name: task for task in before.tasks}
    after_tasks = {task.name: task for task in after.tasks}
    for name in sorted(before_tasks.keys() | after_tasks.keys()):
        old_task, new_task = before_tasks.get(name), after_tasks.get(name)
        path = f"tasks/{name}"
        if old_task is None:
            findings.append(_finding(DriftCategory.TASK_ADDED, path, None, new_task))
        elif new_task is None:
            findings.append(_finding(DriftCategory.TASK_REMOVED, path, old_task, None))
        else:
            task_findings = _compare_task(old_task, new_task, path)
            findings.extend(task_findings)
            if not task_findings:
                unchanged.append(path)

    if before.target.firmware_version != after.target.firmware_version:
        findings.append(
            _finding(
                DriftCategory.FIRMWARE_CHANGED,
                "target/firmware_version",
                before.target.firmware_version,
                after.target.firmware_version,
            )
        )
    else:
        unchanged.append("target/firmware_version")

    graph_delta = _call_graph_delta(before, after)
    if graph_delta.added_edges or graph_delta.removed_edges:
        findings.append(
            _finding(
                DriftCategory.CALL_GRAPH_CHANGED,
                "call_graph",
                graph_delta.removed_edges,
                graph_delta.added_edges,
                newly_reachable=graph_delta.newly_reachable,
            )
        )

    findings.sort(key=lambda item: (item.category.value, item.object_path, item.finding_id))
    diff_seed = f"{before.snapshot_id}:{after.snapshot_id}"
    diff_id = "diff-" + hashlib.sha256(diff_seed.encode()).hexdigest()[:16]
    return DriftReport(
        diff_id=diff_id,
        before_snapshot=before,
        after_snapshot=after,
        findings=findings,
        warnings=warnings,
        unchanged_inventory=unchanged,
        call_graph_delta=graph_delta,
    )


def _compare_pou(old: POU, new: POU, path: str, max_diff_lines: int) -> List[DriftFinding]:
    findings: List[DriftFinding] = []
    if old.source_sha256 != new.source_sha256:
        diff_text, summary = _source_diff(old, new, max_diff_lines)
        findings.append(
            _finding(
                DriftCategory.POU_LOGIC_MODIFIED,
                f"{path}/source_sha256",
                old.source_sha256,
                new.source_sha256,
                unified_diff=diff_text,
                line_summary=summary,
            )
        )
    metadata_before = (old.author, old.created_at, old.modified_at, old.version)
    metadata_after = (new.author, new.created_at, new.modified_at, new.version)
    if old.source_sha256 == new.source_sha256 and metadata_before != metadata_after:
        findings.append(
            _finding(
                DriftCategory.POU_METADATA_ONLY, f"{path}/metadata", metadata_before, metadata_after
            )
        )
    if old.author != new.author:
        findings.append(
            _finding(DriftCategory.AUTHOR_CHANGED, f"{path}/author", old.author, new.author)
        )
    if new.created_at and new.modified_at and new.modified_at < new.created_at:
        findings.append(
            _finding(
                DriftCategory.TIMESTAMP_ANOMALY,
                f"{path}/modified_at",
                new.created_at,
                new.modified_at,
            )
        )
    old_refs = {(ref.kind.value, ref.value, ref.context) for ref in old.network_references}
    new_refs = {(ref.kind.value, ref.value, ref.context) for ref in new.network_references}
    for ref in sorted(new_refs - old_refs):
        findings.append(
            _finding(DriftCategory.NETWORK_REFERENCE_ADDED, f"{path}/network_references", None, ref)
        )
    return findings


def _compare_task(old: Task, new: Task, path: str) -> List[DriftFinding]:
    findings: List[DriftFinding] = []
    if old.interval_ms != new.interval_ms:
        findings.append(
            _finding(
                DriftCategory.TASK_INTERVAL_CHANGED,
                f"{path}/interval_ms",
                old.interval_ms,
                new.interval_ms,
            )
        )
    if set(old.assigned_pous) != set(new.assigned_pous):
        findings.append(
            _finding(
                DriftCategory.TASK_ASSIGNMENT_CHANGED,
                f"{path}/assigned_pous",
                sorted(old.assigned_pous),
                sorted(new.assigned_pous),
            )
        )
    old_raw_config = old.raw_attributes.get("configuration")
    new_raw_config = new.raw_attributes.get("configuration")
    if (old.priority, old.watchdog_ms, old.task_type, old_raw_config) != (
        new.priority,
        new.watchdog_ms,
        new.task_type,
        new_raw_config,
    ):
        findings.append(
            _finding(
                DriftCategory.TASK_CONFIGURATION_CHANGED,
                f"{path}/configuration",
                (old.priority, old.watchdog_ms, old.task_type, old_raw_config),
                (new.priority, new.watchdog_ms, new.task_type, new_raw_config),
            )
        )
    return findings


def _source_diff(old: POU, new: POU, maximum: int) -> Tuple[Optional[str], Optional[LineSummary]]:
    if old.source_text is None or new.source_text is None:
        return None, None
    lines = list(
        difflib.unified_diff(
            old.source_text.splitlines(),
            new.source_text.splitlines(),
            fromfile=f"before/{old.name}",
            tofile=f"after/{new.name}",
            n=3,
            lineterm="",
        )
    )
    added = sum(line.startswith("+") and not line.startswith("+++") for line in lines)
    removed = sum(line.startswith("-") and not line.startswith("---") for line in lines)
    truncated = len(lines) > maximum
    visible = lines[:maximum]
    if truncated:
        visible.append(f"... DIFF TRUNCATED AT {maximum} LINES ...")
    return "\n".join(visible), LineSummary(
        added=added, removed=removed, changed=min(added, removed)
    )


def _call_graph_delta(before: Snapshot, after: Snapshot) -> CallGraphDelta:
    old_edges = _edges(before)
    new_edges = _edges(after)
    old_reachable = _reachable(before, old_edges)
    new_reachable = _reachable(after, new_edges)
    return CallGraphDelta(
        added_edges=sorted(new_edges - old_edges),
        removed_edges=sorted(old_edges - new_edges),
        newly_reachable=sorted(new_reachable - old_reachable),
    )


def _edges(snapshot: Snapshot) -> Set[Tuple[str, str]]:
    return {
        (pou.name, called)
        for pou in snapshot.program_organization_units
        for called in pou.called_pous
    }


def _reachable(snapshot: Snapshot, edges: Set[Tuple[str, str]]) -> Set[str]:
    graph: Dict[str, Set[str]] = {}
    for source, destination in edges:
        graph.setdefault(source, set()).add(destination)
    pending = [name for task in snapshot.tasks for name in task.assigned_pous]
    reached: Set[str] = set()
    while pending:
        current = pending.pop()
        if current in reached:
            continue
        reached.add(current)
        pending.extend(graph.get(current, set()) - reached)
    return reached


def _controller_identity(snapshot: Snapshot) -> Tuple[str, str, Optional[int], Optional[int]]:
    target = snapshot.target
    return target.ip_address, target.protocol.value, target.rack, target.slot


def _finding(
    category: DriftCategory,
    path: str,
    before: Any,
    after: Any,
    *,
    unified_diff: Optional[str] = None,
    line_summary: Optional[LineSummary] = None,
    newly_reachable: Optional[List[str]] = None,
) -> DriftFinding:
    old = before.model_dump(mode="json") if isinstance(before, StrictModel) else before
    new = after.model_dump(mode="json") if isinstance(after, StrictModel) else after
    identity = json.dumps([category.value, path, old, new], sort_keys=True, default=str)
    finding_id = "finding-" + hashlib.sha256(identity.encode()).hexdigest()[:16]
    return DriftFinding(
        finding_id=finding_id,
        category=category,
        object_path=path,
        before=old,
        after=new,
        unified_diff=unified_diff,
        line_summary=line_summary,
        newly_reachable=newly_reachable or [],
    )

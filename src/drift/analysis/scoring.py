"""Deterministic, monotonic scoring whose complete explanation travels with evidence."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

import yaml

from drift.analysis.differ import DriftReport


def load_weights(path: Optional[Path] = None) -> Dict[str, int]:
    """Load operator-tunable rule weights without embedding policy in Python."""
    source = path or Path(__file__).parent.parent / "config" / "scoring.yaml"
    payload = yaml.safe_load(source.read_text(encoding="utf-8"))
    weights = payload.get("weights", {})
    if not isinstance(weights, dict) or not all(
        isinstance(key, str) and isinstance(value, int) and value >= 0
        for key, value in weights.items()
    ):
        raise ValueError("scoring weights must be a mapping of rule IDs to non-negative integers")
    return dict(weights)


def score_hits(
    hits: Sequence[Mapping[str, object]], weights: Mapping[str, int]
) -> Tuple[int, str, List[Dict[str, object]]]:
    """Cap additive weights at 100 while retaining every contributing rule."""
    breakdown: List[Dict[str, object]] = []
    total = 0
    for hit in sorted(hits, key=lambda item: str(item["rule_id"])):
        rule_id = str(hit["rule_id"])
        weight = weights.get(rule_id, 0)
        total += weight
        breakdown.append({"rule_id": rule_id, "weight": weight})
    score = min(100, total)
    return score, score_band(score), breakdown


def score_band(score: int) -> str:
    """Translate an explainable point total into a restrained ordinal band."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    if score >= 10:
        return "low"
    return "informational"


def score_report(report: DriftReport, weights: Optional[Mapping[str, int]] = None) -> DriftReport:
    """Return scored findings without producing a misleading investigation aggregate."""
    configured = dict(weights) if weights is not None else load_weights()
    result = report.model_copy(deep=True)
    for finding in result.findings:
        score, band, breakdown = score_hits(finding.heuristic_hits, configured)
        finding.score = score
        finding.band = band
        finding.score_breakdown = breakdown
    return result

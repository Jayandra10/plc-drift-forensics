"""Data-driven ATT&CK hypotheses with an explicit operator verification gate."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

import yaml

from drift.analysis.differ import DriftReport
from drift.models import StrictModel


class TechniqueMapping(StrictModel):
    technique_id: str
    technique_name: str
    tactic: str
    justification: str
    verified: bool
    source: str


class UnverifiedMappingError(ValueError):
    """Raised when strict reporting would publish an unreviewed hypothesis."""


def load_mapping(path: Optional[Path] = None) -> Dict[str, Any]:
    """Load mapping data so ATT&CK revisions never require Python changes."""
    source = path or Path(__file__).with_name("techniques.yaml")
    payload = yaml.safe_load(source.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("ATT&CK mapping must be a YAML mapping")
    return payload


def unverified_mappings(path: Optional[Path] = None) -> List[TechniqueMapping]:
    """List every unreviewed technique for the operator verification command."""
    data = load_mapping(path)
    results: List[TechniqueMapping] = []
    for technique_id, details in sorted(data["techniques"].items()):
        if not details["verified"]:
            results.append(_technique(technique_id, details, "Operator review is required."))
    return results


def apply_attack_mappings(
    report: DriftReport, *, strict: bool = False, path: Optional[Path] = None
) -> DriftReport:
    """Attach hypotheses to findings and optionally reject all unverified output."""
    data = load_mapping(path)
    result = report.model_copy(deep=True)
    for finding in result.findings:
        category_entries = data["category_mappings"].get(finding.category.value, [])
        justifications = {
            entry["technique_id"]: entry["justification"] for entry in category_entries
        }
        technique_ids = set(justifications)
        for hit in finding.heuristic_hits:
            technique_ids.update(data["rule_mappings"].get(hit["rule_id"], []))
        mappings = [
            _technique(
                technique_id,
                data["techniques"][technique_id],
                justifications.get(
                    technique_id,
                    "This heuristic could be consistent with the technique; it is not attribution.",
                ),
            )
            for technique_id in sorted(technique_ids)
        ]
        if strict and any(not mapping.verified for mapping in mappings):
            ids = ", ".join(mapping.technique_id for mapping in mappings if not mapping.verified)
            raise UnverifiedMappingError(f"strict ATT&CK mode rejected unverified mappings: {ids}")
        finding.attack_mappings = [mapping.model_dump(mode="json") for mapping in mappings]
    return result


def _technique(
    technique_id: str, details: Mapping[str, object], justification: str
) -> TechniqueMapping:
    return TechniqueMapping(
        technique_id=technique_id,
        technique_name=str(details["name"]),
        tactic=str(details["tactic"]),
        justification=justification,
        verified=bool(details["verified"]),
        source=str(details["source"]),
    )

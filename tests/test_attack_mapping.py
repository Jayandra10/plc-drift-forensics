from pathlib import Path

import pytest
import yaml

from drift.analysis.differ import compare_snapshots
from drift.analysis.heuristics import apply_heuristics
from drift.attack.mapping import (
    UnverifiedMappingError,
    apply_attack_mappings,
    unverified_mappings,
)
from drift.config import AnalysisConfig
from fixtures.generator import generate_pair


def test_mapping_is_hypothetical_and_unverified_by_default() -> None:
    report = apply_heuristics(
        compare_snapshots(*generate_pair("logic_injection")), AnalysisConfig()
    )
    mapped = apply_attack_mappings(report)
    assert all(finding.attack_mappings for finding in mapped.findings)
    assert all(
        "could" in str(mapping["justification"]).casefold()
        for finding in mapped.findings
        for mapping in finding.attack_mappings
    )
    assert unverified_mappings()


def test_strict_mode_rejects_unverified_output() -> None:
    report = compare_snapshots(*generate_pair("firmware_change"))
    with pytest.raises(UnverifiedMappingError, match="T1693.001"):
        apply_attack_mappings(report, strict=True)


def test_strict_mode_accepts_operator_verified_mapping(tmp_path: Path) -> None:
    source = Path("src/drift/attack/techniques.yaml")
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    for details in data["techniques"].values():
        details["verified"] = True
    configured = tmp_path / "verified.yaml"
    configured.write_text(yaml.safe_dump(data), encoding="utf-8")
    report = compare_snapshots(*generate_pair("firmware_change"))
    mapped = apply_attack_mappings(report, strict=True, path=configured)
    assert mapped.findings[0].attack_mappings[0]["verified"] is True

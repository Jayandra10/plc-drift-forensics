from pathlib import Path

import pytest

from drift.models import Snapshot
from fixtures.generator import SOURCES, generate_pair, write_pair


@pytest.mark.parametrize("scenario", ["clean_baseline", "no_change"])
def test_pair_is_deterministic_and_coherent(scenario: str) -> None:
    first = generate_pair(scenario)
    second = generate_pair(scenario)
    assert [item.to_canonical_json() for item in first] == [
        item.to_canonical_json() for item in second
    ]
    assert len(first[0].program_organization_units) == 7
    assert len(first[0].tasks) == 2
    assert all(snapshot.verify_integrity() for snapshot in first)


def test_sources_are_plausible_structured_text() -> None:
    assert all("END_" in source for source in SOURCES.values())
    assert "PumpController" in SOURCES["MainControl"]


def test_write_pair_emits_lossless_canonical_json(tmp_path: Path) -> None:
    paths = write_pair("no_change", tmp_path)
    assert [path.name for path in paths] == ["A.json", "B.json"]
    assert all(Snapshot.model_validate_json(path.read_text()) for path in paths)


def test_unknown_scenario_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown fixture scenario"):
        generate_pair("dangerous_guess")

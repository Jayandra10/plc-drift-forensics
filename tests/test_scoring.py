from hypothesis import given
from hypothesis import strategies as st

from drift.analysis.differ import compare_snapshots
from drift.analysis.heuristics import apply_heuristics
from drift.analysis.scoring import load_weights, score_hits, score_report
from drift.config import AnalysisConfig
from fixtures.generator import generate_pair


@given(st.lists(st.sampled_from(sorted(load_weights())), unique=True))
def test_scoring_is_monotonic(rule_ids: list[str]) -> None:
    weights = load_weights()
    hits = [{"rule_id": rule_id} for rule_id in rule_ids]
    base = score_hits(hits, weights)[0]
    extended = score_hits(hits + [{"rule_id": "newly_reachable_logic"}], weights)[0]
    assert extended >= base


def test_score_is_explained_and_capped() -> None:
    score, band, breakdown = score_hits([{"rule_id": "a"}, {"rule_id": "b"}], {"a": 70, "b": 70})
    assert (score, band) == (100, "critical")
    assert breakdown == [{"rule_id": "a", "weight": 70}, {"rule_id": "b", "weight": 70}]


def test_noisy_recompile_stays_informational() -> None:
    report = compare_snapshots(*generate_pair("noisy_recompile"))
    scored = score_report(apply_heuristics(report, AnalysisConfig()))
    assert {finding.band for finding in scored.findings} == {"informational"}
    assert all(finding.score_breakdown for finding in scored.findings)

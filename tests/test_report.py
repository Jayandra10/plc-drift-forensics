from pathlib import Path

from drift.analysis.differ import DriftReport, compare_snapshots
from drift.analysis.heuristics import apply_heuristics
from drift.analysis.scoring import score_report
from drift.attack.mapping import apply_attack_mappings
from drift.config import AnalysisConfig
from drift.report.builder import build_mermaid, executive_summary, render_report
from fixtures.generator import generate_pair


def prepared_report() -> DriftReport:
    report = compare_snapshots(*generate_pair("logic_injection"))
    return apply_attack_mappings(score_report(apply_heuristics(report, AnalysisConfig())))


def test_both_standalone_reports_are_written(tmp_path: Path) -> None:
    report = prepared_report()
    html_path, md_path = render_report(report, tmp_path)
    html = html_path.read_text(encoding="utf-8")
    markdown = md_path.read_text(encoding="utf-8")
    assert "<!doctype html>" in html
    assert "http" not in html.lower()
    assert "```mermaid" in markdown
    assert "finding" in executive_summary(report).lower()


def test_report_escapes_untrusted_snapshot_content(tmp_path: Path) -> None:
    report = prepared_report()
    report.findings[0].object_path = 'program_organization_units/<script>alert("x")</script>'
    html_path, _ = render_report(report, tmp_path)
    html = html_path.read_text(encoding="utf-8")
    assert "<script>alert" not in html
    assert "&lt;script&gt;" in html


def test_mermaid_marks_added_edges_and_new_nodes() -> None:
    diagram = build_mermaid(prepared_report())
    assert "AuditRoutine" in diagram
    assert "==>" in diagram
    assert ":::new" in diagram

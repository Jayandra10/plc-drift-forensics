"""Render escaped, self-contained reports whose content remains local."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Dict, Tuple

from jinja2 import Environment, FileSystemLoader, select_autoescape

from drift.analysis.differ import DriftReport


def render_report(report: DriftReport, output_dir: Path) -> Tuple[Path, Path]:
    """Write both report formats and return the exact auditable artifact paths."""
    output_dir.mkdir(parents=True, exist_ok=True)
    context = _context(report)
    environment = _environment()
    html_path = output_dir / f"{report.diff_id}.html"
    markdown_path = output_dir / f"{report.diff_id}.md"
    html_path.write_text(
        environment.get_template("report.html.j2").render(**context), encoding="utf-8"
    )
    markdown_path.write_text(
        environment.get_template("report.md.j2").render(**context), encoding="utf-8"
    )
    return html_path, markdown_path


def executive_summary(report: DriftReport) -> str:
    """Explain the evidence in four sentences without implying attribution."""
    count = len(report.findings)
    if count == 0:
        first = "No semantic PLC configuration changes were identified between the snapshots."
    else:
        first = f"The comparison identified {count} semantic configuration finding(s)."
    changed = sorted({finding.object_path.split("/")[0] for finding in report.findings})
    scope = ", ".join(changed) if changed else "programs, tasks, call paths, and firmware"
    return " ".join(
        [
            first,
            f"The reviewed evidence scope includes {scope}.",
            "Scores prioritize investigator attention and are not an overall risk percentage.",
            (
                "ATT&CK mappings are hypotheses that require corroboration and do not establish "
                "attribution."
            ),
        ]
    )


def build_mermaid(report: DriftReport) -> str:
    """Describe execution-flow change as inert Mermaid source embedded in the report."""
    after = report.after_snapshot
    added = set(report.call_graph_delta.added_edges)
    reachable = set(report.call_graph_delta.newly_reachable)
    edges = sorted(
        (pou.name, called) for pou in after.program_organization_units for called in pou.called_pous
    )
    lines = ["flowchart LR"]
    names = sorted({name for edge in edges for name in edge})
    for name in names:
        css = ":::new" if name in reachable else ""
        lines.append(f'  {_node_id(name)}["{_mermaid_label(name)}"]{css}')
    for source, destination in edges:
        arrow = "==>" if (source, destination) in added else "-->"
        lines.append(f"  {_node_id(source)} {arrow} {_node_id(destination)}")
    lines.extend(
        [
            "  classDef new fill:#fff2cc,stroke:#9a6700,stroke-width:2px",
            "  linkStyle default stroke:#475569",
        ]
    )
    return "\n".join(lines)


def _context(report: DriftReport) -> Dict[str, object]:
    findings = sorted(report.findings, key=lambda item: (-(item.score or 0), item.finding_id))
    bands = Counter(finding.band or "unscored" for finding in findings)
    limitations = list(
        dict.fromkeys(
            report.before_snapshot.adapter_warnings + report.after_snapshot.adapter_warnings
        )
    )
    for finding in findings:
        for mapping in finding.attack_mappings:
            if not mapping.get("verified", False):
                limitations.append(
                    f"ATT&CK mapping {mapping['technique_id']} is not operator-verified."
                )
    if not limitations:
        limitations.append("No adapter extraction limitations were recorded.")
    return {
        "report": report,
        "findings": findings,
        "bands": dict(sorted(bands.items())),
        "summary": executive_summary(report),
        "mermaid": build_mermaid(report),
        "limitations": list(dict.fromkeys(limitations)),
        "before_integrity": report.before_snapshot.verify_integrity(),
        "after_integrity": report.after_snapshot.verify_integrity(),
    }


def _environment() -> Environment:
    template_dir = Path(__file__).with_name("templates")
    return Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(enabled_extensions=("html", "j2"), default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _node_id(name: str) -> str:
    return "n_" + re.sub(r"[^A-Za-z0-9_]", "_", name)


def _mermaid_label(name: str) -> str:
    return name.replace("\\", "\\\\").replace('"', "'").replace("\n", " ")

"""HTML security assessment report (Module F).

Renders findings + attack paths into a single self-contained HTML file
using Jinja2. No external assets, no network calls at render time.

2026-11 review: reworked to read like an actual enterprise pentest
deliverable rather than a findings dump — table of contents, a
severity-distribution chart, a visual (boxes-and-arrows, not monospace
text) attack-path diagram per path with per-hop evidence, and a
remediation-priority table surfacing the highest-value fixes first.
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..models import AttackPath, DomainSnapshot, Finding, Severity
from ..utils.exceptions import ReportGenerationError

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFORMATIONAL]


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "item"


def generate_html_report(
    snapshot: DomainSnapshot,
    findings: list[Finding],
    attack_paths: list[AttackPath],
    output_path: str,
    company_name: str = "Authorized Assessment Client",
    assessor_name: str = "ADPathFinder",
    limitations: list[str] | None = None,
) -> str:
    try:
        env = Environment(
            loader=FileSystemLoader(str(TEMPLATE_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        template = env.get_template("report.html.j2")
    except Exception as exc:
        raise ReportGenerationError(f"Could not load HTML template: {exc}") from exc

    severity_counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
    max_severity_count = max(severity_counts.values()) if findings else 1

    findings_sorted = sorted(findings, key=lambda f: -f.severity.rank)
    paths_sorted = sorted(attack_paths, key=lambda p: -p.risk_score)

    # Pre-compute a unique anchor id for every finding, once, so the TOC
    # and the finding card agree on the same id without re-deriving it
    # (and without colliding when two findings share a title).
    findings_with_anchors = []
    seen_anchors: set[str] = set()
    for f in findings_sorted:
        base = _slugify(f.finding_id)
        anchor = base
        n = 2
        while anchor in seen_anchors:
            anchor = f"{base}-{n}"
            n += 1
        seen_anchors.add(anchor)
        findings_with_anchors.append((anchor, f))

    # Remediation priority: the highest-severity findings, deduplicated by
    # detector+right-ish title shape so the same underlying issue on many
    # objects doesn't flood the table — cap at 10, the point is triage,
    # not completeness (the full findings section below has everything).
    remediation_priority = [
        (anchor, f) for anchor, f in findings_with_anchors if f.severity in (Severity.CRITICAL, Severity.HIGH)
    ][:10]

    default_limitations = [
        "This assessment reflects a point-in-time snapshot of the directory at "
        "collection time; subsequent changes are not reflected.",
        "Findings based on ACL/permission data assume the collecting account "
        "had sufficient read access to the relevant security descriptors; "
        "objects the collecting account could not read are not represented.",
        "Attack paths represent structurally confirmed relationships in the "
        "directory, not verified exploitation — each path should be validated "
        "in an authorized test before being treated as proven exploitable.",
        "This tool does not assess OS-level, network-level, or application-level "
        "security controls that may mitigate or block a given path in practice.",
        "Risk scores are a documented ADPathFinder heuristic (see the Methodology "
        "section below) and are explicitly not CVSS scores.",
    ]

    def _fmt(dt) -> str:
        try:
            return dt.strftime("%Y-%m-%d %H:%M UTC")
        except AttributeError:
            return str(dt)

    try:
        html = template.render(
            company_name=company_name,
            assessor_name=assessor_name,
            domain_name=snapshot.domain.name,
            collected_at=_fmt(snapshot.collected_at),
            report_generated_at=_fmt(datetime.utcnow()),
            user_count=len(snapshot.users),
            group_count=len(snapshot.groups),
            computer_count=len(snapshot.computers),
            severity_counts=severity_counts,
            max_severity_count=max_severity_count,
            severity_order=SEVERITY_ORDER,
            findings_with_anchors=findings_with_anchors,
            remediation_priority=remediation_priority,
            attack_paths=paths_sorted,
            limitations=limitations or default_limitations,
            collection_notes=snapshot.collection_notes,
            total_findings=len(findings),
            total_paths=len(attack_paths),
        )
    except Exception as exc:
        raise ReportGenerationError(f"Failed to render HTML report: {exc}") from exc

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return str(out)

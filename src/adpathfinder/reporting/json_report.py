"""JSON and Markdown report generation (Module F)."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from ..models import AttackPath, DomainSnapshot, Finding
from ..utils.exceptions import ReportGenerationError


def generate_json_report(
    snapshot: DomainSnapshot,
    findings: list[Finding],
    attack_paths: list[AttackPath],
    output_path: str,
) -> str:
    try:
        payload = {
            "generated_at": datetime.utcnow().isoformat(),
            "domain": snapshot.domain.model_dump(mode="json"),
            "summary": {
                "user_count": len(snapshot.users),
                "group_count": len(snapshot.groups),
                "computer_count": len(snapshot.computers),
                "finding_count": len(findings),
                "attack_path_count": len(attack_paths),
            },
            "findings": [f.model_dump(mode="json") for f in findings],
            "attack_paths": [p.model_dump(mode="json") for p in attack_paths],
            "collection_notes": snapshot.collection_notes,
        }
    except Exception as exc:
        raise ReportGenerationError(f"Failed to serialize JSON report: {exc}") from exc

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return str(out)


def generate_markdown_report(
    snapshot: DomainSnapshot,
    findings: list[Finding],
    attack_paths: list[AttackPath],
    output_path: str,
) -> str:
    lines: list[str] = []
    lines.append(f"# Active Directory Security Assessment — {snapshot.domain.name}")
    lines.append("")
    lines.append(f"- Collected: {snapshot.collected_at}")
    lines.append(f"- Users: {len(snapshot.users)} | Groups: {len(snapshot.groups)} | Computers: {len(snapshot.computers)}")
    lines.append(f"- Findings: {len(findings)} | Attack paths: {len(attack_paths)}")
    lines.append("")

    lines.append("## Attack Paths")
    if attack_paths:
        for path in sorted(attack_paths, key=lambda p: -p.risk_score):
            chain = " -> ".join([path.hops[0].source_name] + [h.target_name for h in path.hops]) if path.hops else path.source_name
            lines.append(f"- **[{path.severity.value} / {path.risk_score}]** {chain}")
            lines.append(f"  - {path.explanation}")
    else:
        lines.append("_No attack paths computed in this run._")
    lines.append("")

    lines.append("## Findings")
    for finding in sorted(findings, key=lambda f: -f.severity.rank):
        lines.append(f"### [{finding.severity.value}] {finding.title}")
        lines.append(f"- Affected object: `{finding.affected_object_name}` (`{finding.affected_object}`)")
        lines.append(f"- Confidence: {finding.confidence.value}")
        if finding.cwe_reference:
            lines.append(f"- Reference: {finding.cwe_reference}")
        lines.append(f"- Detection logic: {finding.detection_logic}")
        lines.append(f"- Security impact: {finding.security_impact}")
        if finding.evidence:
            lines.append("- Evidence:")
            for e in finding.evidence:
                lines.append(f"  - {e}")
        lines.append(f"- Remediation: {finding.remediation}")
        lines.append("")

    if snapshot.collection_notes:
        lines.append("## Collection Notes")
        for note in snapshot.collection_notes:
            lines.append(f"- {note}")

    try:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(lines), encoding="utf-8")
    except Exception as exc:
        raise ReportGenerationError(f"Failed to write Markdown report: {exc}") from exc
    return str(out)

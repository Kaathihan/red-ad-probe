"""Markdown and JSON report rendering for red-ad-probe."""

from __future__ import annotations

import json
from pathlib import Path

from red_ad_probe.models import AssessmentReport


def _md_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_json(report: AssessmentReport) -> str:
    """Render an assessment report as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_markdown(report: AssessmentReport) -> str:
    """Render an assessment report as GitHub-flavored Markdown."""
    counts = report.summary_counts()
    sorted_findings = report.sorted_findings()

    lines: list[str] = [
        f"# red-ad-probe Report: `{report.target}`",
        "",
        f"- **Mode:** `{report.mode}`",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Total Findings:** `{len(sorted_findings)}`",
        "",
        "## Severity Summary",
        "",
        "| Critical | High | Medium | Low | Info |",
        "| --- | --- | --- | --- | --- |",
        (
            f"| {counts['critical']} | {counts['high']} | "
            f"{counts['medium']} | {counts['low']} | {counts['info']} |"
        ),
        "",
    ]

    if sorted_findings:
        lines.extend(
            [
                "## Findings",
                "",
                "| ID | Severity | Title | MITRE ATT&CK | OWASP |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for finding in sorted_findings:
            lines.append(
                f"| `{_md_cell(finding.id)}` | **{finding.severity.value.upper()}** | "
                f"{_md_cell(finding.title)} | {_md_cell(finding.mitre_attack)} | "
                f"{_md_cell(finding.owasp)} |"
            )
        lines.append("")

        lines.append("### Finding Details")
        lines.append("")
        for finding in sorted_findings:
            lines.extend(
                [
                    f"#### [{finding.severity.value.upper()}] {finding.id}: {finding.title}",
                    "",
                    f"- **Category:** {finding.category}",
                    f"- **MITRE ATT&CK:** {finding.mitre_attack}",
                    f"- **OWASP:** {finding.owasp}",
                    f"- **Description:** {finding.description}",
                    f"- **Evidence:** `{finding.evidence}`",
                    f"- **Remediation:** {finding.remediation}",
                    "",
                ]
            )
    else:
        lines.extend(["## Findings", "", "No findings detected.", ""])

    if report.errors:
        lines.extend(["## Non-Fatal Errors", ""])
        for err in report.errors:
            lines.append(f"- {err}")
        lines.append("")

    return "\n".join(lines)


def write_outputs(
    report: AssessmentReport,
    md_path: str | Path | None = None,
    json_path: str | Path | None = None,
) -> None:
    """Write Markdown and/or JSON report files to disk."""
    if md_path:
        target_md = Path(md_path)
        target_md.parent.mkdir(parents=True, exist_ok=True)
        target_md.write_text(render_markdown(report), encoding="utf-8")

    if json_path:
        target_json = Path(json_path)
        target_json.parent.mkdir(parents=True, exist_ok=True)
        target_json.write_text(render_json(report), encoding="utf-8")

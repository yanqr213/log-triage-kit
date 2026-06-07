"""Report rendering for JSON and Markdown."""

from __future__ import annotations

import json
from typing import Any


def render_report(report: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(report, indent=2, ensure_ascii=False)
    if output_format == "markdown":
        return render_markdown(report)
    raise ValueError(f"Unsupported output format: {output_format}")


def render_markdown(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    findings = report.get("findings", [])
    windows = report.get("windows", [])
    lines = [
        "# Log Triage Report",
        "",
        "## Summary",
        "",
        f"- Records: {summary.get('record_count', 0)}",
        f"- Findings: {summary.get('finding_count', 0)}",
        f"- Levels: {_format_mapping(summary.get('levels', {}))}",
        f"- Status Codes: {_format_mapping(summary.get('status_codes', {}))}",
        f"- Sources: {_format_mapping(summary.get('sources', {}))}",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings detected.")
        lines.append("")
    for index, finding in enumerate(findings, start=1):
        lines.append(f"### {index}. [{finding.get('severity', 'unknown').upper()}] {finding.get('title', finding.get('rule', 'finding'))}")
        lines.append("")
        lines.append(finding.get("summary", ""))
        lines.append("")
        metrics = finding.get("metrics", {})
        if metrics:
            lines.append(f"- Metrics: {_format_mapping(metrics)}")
        recommendations = finding.get("recommendations", [])
        if recommendations:
            lines.append(f"- Recommendations: {'; '.join(recommendations)}")
        evidence = finding.get("evidence", [])
        if evidence:
            lines.append("- Evidence:")
            for item in evidence:
                lines.append(f"  - {json.dumps(item, ensure_ascii=False)}")
        lines.append("")
    lines.extend(["## Time Windows", ""])
    if not windows:
        lines.append("No windowed summary available.")
        lines.append("")
    else:
        for window in windows:
            lines.append(
                f"- {window['start']} to {window['end']}: total={window['total']}, errors={window['errors']}, "
                f"warnings={window['warnings']}, slow={window['slow_requests']}, 4xx={window['status_4xx']}, 5xx={window['status_5xx']}"
            )
    return "\n".join(lines).strip() + "\n"


def explain_report(report: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        explanations = []
        for finding in report.get("findings", []):
            explanations.append(
                {
                    "rule": finding.get("rule"),
                    "severity": finding.get("severity"),
                    "explanation": _explanation_text(finding),
                }
            )
        return json.dumps({"explanations": explanations}, indent=2, ensure_ascii=False)
    lines = ["# Log Triage Explanation", ""]
    findings = report.get("findings", [])
    if not findings:
        lines.append("没有发现需要解释的问题，日志整体看起来比较稳定。")
        return "\n".join(lines) + "\n"
    for index, finding in enumerate(findings, start=1):
        lines.append(f"## {index}. {finding.get('title', finding.get('rule', 'finding'))}")
        lines.append("")
        lines.append(_explanation_text(finding))
        lines.append("")
    return "\n".join(lines).strip() + "\n"


def _explanation_text(finding: dict[str, Any]) -> str:
    severity = finding.get("severity", "unknown")
    title = finding.get("title", finding.get("rule", "finding"))
    summary = finding.get("summary", "")
    recommendations = finding.get("recommendations", [])
    recommendation_text = "；".join(recommendations) if recommendations else "建议先结合上下文进一步确认。"
    return f"{title} 的严重度为 {severity}。{summary} {recommendation_text}"


def _format_mapping(mapping: dict[str, Any]) -> str:
    if not mapping:
        return "none"
    return ", ".join(f"{key}={value}" for key, value in mapping.items())

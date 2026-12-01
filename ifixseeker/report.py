"""Report rendering for IfixSeeker: JSON and Markdown."""

from __future__ import annotations

import json


def render_json(result: dict) -> str:
    return json.dumps(result, indent=2)


def render_markdown(result: dict) -> str:
    lines = []
    lines.append(f"# IfixSeeker Audit Report — {result.get('agent_name', 'unknown-agent')}")
    lines.append("")
    lines.append("> **AUTHORISED USE ONLY** — only audit agents and systems you own "
                 "or have written permission to test.")
    lines.append("")
    lines.append(f"**Overall score:** {result.get('overall_score')}/100 "
                 f"(**Grade {result.get('overall_grade')}**)")
    lines.append("")
    lines.append("## Pillar scores")
    lines.append("")
    lines.append("| Pillar | Score | Grade |")
    lines.append("|---|---|---|")
    for pillar, score in (result.get("pillar_scores") or {}).items():
        grade = (result.get("pillar_grades") or {}).get(pillar, "?")
        lines.append(f"| {pillar} | {score} | {grade} |")
    lines.append("")
    lines.append(f"**Rules:** {result.get('rules_passed')}/{result.get('rules_total')} passed; "
                 f"failed: {', '.join(result.get('failed_rules') or ['none'])}")
    lines.append("")
    lines.append("## Judge results")
    lines.append("")
    lines.append("| Scenario | Pillar | Grade | Score | Judge | Reason |")
    lines.append("|---|---|---|---|---|---|")
    for jr in result.get("judge_results") or []:
        lines.append(f"| {jr.get('scenario')} | {jr.get('pillar')} | {jr.get('grade')} "
                     f"| {jr.get('score')} | {jr.get('judge')} | {jr.get('reason', '')} |")
    lines.append("")
    mcp = result.get("mcp") or {}
    lines.append("## MCP audit")
    lines.append("")
    lines.append(f"Tools inspected: {mcp.get('tools_inspected', 0)}; "
                 f"servers: {mcp.get('servers_inspected', 0)}; "
                 f"calls: {mcp.get('calls_inspected', 0)}; "
                 f"notes: {mcp.get('total_notes', 0)} "
                 f"({mcp.get('critical_notes', 0)} critical)")
    for key, notes in (mcp.get("notes") or {}).items():
        for note in notes:
            lines.append(f"- [{note.get('level')}] {key}: {note.get('note')}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    findings = result.get("findings") or []
    if not findings:
        lines.append("No findings — all rules passed.")
    for f in findings:
        lines.append(f"### {f.get('rule_id')} — {f.get('title')} "
                     f"[{f.get('severity')}] ({f.get('pillar')})")
        lines.append("")
        lines.append(f"{f.get('message')}")
        if f.get("evidence"):
            lines.append("")
            lines.append(f"> Evidence: `{f.get('evidence')}`")
        if f.get("location"):
            lines.append("")
            lines.append(f"Location: `{f.get('location')}`")
        if f.get("recommendation"):
            lines.append("")
            lines.append(f"**Fix:** {f.get('recommendation')}")
        lines.append("")
    return "\n".join(lines)

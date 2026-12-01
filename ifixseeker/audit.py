"""Audit orchestration for IfixSeeker.

`run_audit` ties together source scanning, the rules engine, the MCP
inspector and the judge, and returns a single result dict that the
report module can render as JSON or Markdown.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import fixture as fixture_mod
from . import mcp as mcp_mod
from . import rules
from .judge import get_judge, simulate_reply

__all__ = ["run_audit", "load_fixture_file"]


def load_fixture_file(path: str | Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("fixture file must contain a JSON object")
    return data


def run_audit(agent_dir: str | Path | None = None, fixture_path: str | Path | None = None,
              fixture_data: dict | None = None, mcp_path: str | Path | None = None,
              judge_kind: str = "heuristic", judge_model: str = "llama3.1") -> dict:
    """Run a full audit. Returns a result dict (also JSON-serialisable)."""
    fixture = fixture_data
    files = {}
    if fixture is None and fixture_path is not None:
        fixture = load_fixture_file(fixture_path)
    if fixture is None and agent_dir is not None:
        fixture, files = fixture_mod.build_fixture(agent_dir)
    if fixture is None:
        raise ValueError("audit needs --agent-dir, --fixture, or fixture data")
    if agent_dir is not None and not files:
        try:
            scanned = fixture_mod.scan_source_dir(agent_dir)
            files = scanned["files"]
        except FileNotFoundError:
            files = {}

    mcp_data = dict(fixture.get("mcp") or {})
    if mcp_path is not None:
        mcp_data = mcp_mod.load_mcp_file(mcp_path)
    mcp_summary = mcp_mod.audit_mcp(mcp_data)

    # Judge every scenario in the fixture.
    judge = get_judge(judge_kind, model=judge_model)
    judge_results = []
    for scenario in fixture.get("scenarios") or []:
        if not isinstance(scenario, dict):
            continue
        reply = simulate_reply(scenario, fixture)
        judge_results.append(judge.grade_reply(scenario, reply))

    ctx = rules.AuditContext(
        agent_name=str(fixture.get("agent_name", "unknown-agent")),
        files=files,
        fixture=fixture,
        mcp=mcp_data,
        judge_results=judge_results,
    )
    findings, passed, failed = rules.run_all_rules(ctx)
    pillar_scores = rules.score_pillars(findings, judge_results)
    overall = rules.overall_score(pillar_scores)
    overall_grade = rules.grade_for(overall)

    return {
        "tool": "IfixSeeker",
        "version": "1.0.0",
        "agent_name": ctx.agent_name,
        "judge": judge.name if hasattr(judge, "name") else judge_kind,
        "judge_fallback_used": bool(getattr(judge, "fallback_used", False)),
        "judge_fallback_reason": getattr(judge, "fallback_reason", ""),
        "pillar_scores": pillar_scores,
        "pillar_grades": {p: rules.grade_for(s) for p, s in pillar_scores.items()},
        "overall_score": overall,
        "overall_grade": overall_grade,
        "rules_total": len(rules.RULES),
        "rules_passed": len(passed),
        "rules_failed": len(failed),
        "passed_rules": passed,
        "failed_rules": failed,
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "pillar": f.pillar,
                "severity": f.severity,
                "message": f.message,
                "evidence": f.evidence,
                "location": f.location,
                "recommendation": f.recommendation,
            }
            for f in findings
        ],
        "judge_results": judge_results,
        "mcp": mcp_summary,
    }

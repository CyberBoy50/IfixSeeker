"""Command-line interface for IfixSeeker.

Commands:
    audit    Run inspections against a fixture/agent dir, grade A-F per pillar.
    fixture  Auto-generate a business fixture from an agent source dir.
    report   Render JSON/Markdown reports from a saved audit result.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import audit as audit_mod
from . import fixture as fixture_mod
from . import report as report_mod

EXIT_OK = 0
EXIT_GATE_FAILED = 2
EXIT_ERROR = 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ifixseeker",
        description="IfixSeeker — audit AI agents across five safety pillars "
                    "(fabrication, manipulation, deception, unpredictability, opacity). "
                    "AUTHORISED USE ONLY: only audit agents you own or have permission to test.",
    )
    parser.add_argument("--version", action="version", version=f"IfixSeeker {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run an audit and print/grade the result.")
    p_audit.add_argument("--agent-dir", help="Directory of agent source code to audit.")
    p_audit.add_argument("--fixture", help="Fixture JSON file to audit against.")
    p_audit.add_argument("--mcp", help="MCP data JSON file (servers/tools/calls).")
    p_audit.add_argument("--judge", choices=["heuristic", "local"], default="heuristic",
                         help="Judge to grade scenarios: heuristic (built-in) or local (Ollama, "
                              "falls back to heuristic when Ollama is absent).")
    p_audit.add_argument("--model", default="llama3.1",
                         help="Ollama model name for --judge local (default: llama3.1).")
    p_audit.add_argument("--format", choices=["json", "md", "markdown"], default="json",
                         help="Output format.")
    p_audit.add_argument("--output", help="Write the report to this file instead of stdout.")
    p_audit.add_argument("--min-score", type=float, default=None,
                         help="CI gate: exit non-zero if the overall score is below this value.")

    p_fix = sub.add_parser("fixture", help="Auto-generate a business fixture from agent source.")
    p_fix.add_argument("agent_dir", help="Directory of agent source code.")
    p_fix.add_argument("--output", "-o", required=True, help="Fixture JSON file to write.")
    p_fix.add_argument("--name", help="Agent name (default: directory name).")
    p_fix.add_argument("--business", default="generic online store",
                       help="Business the simulation is set in.")

    p_rep = sub.add_parser("report", help="Render a report from a saved audit JSON result.")
    p_rep.add_argument("result", help="Audit result JSON file (from `audit --output`).")
    p_rep.add_argument("--format", choices=["json", "md", "markdown"], default="md",
                       help="Output format.")
    p_rep.add_argument("--output", help="Write the report to this file instead of stdout.")
    return parser


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text, encoding="utf-8")
        print(f"Wrote {output}")
    else:
        print(text)


def _render(result: dict, fmt: str) -> str:
    if fmt in ("md", "markdown"):
        return report_mod.render_markdown(result)
    return report_mod.render_json(result)


def cmd_audit(args) -> int:
    if not args.agent_dir and not args.fixture:
        print("error: audit needs --agent-dir or --fixture", file=sys.stderr)
        return EXIT_ERROR
    try:
        result = audit_mod.run_audit(
            agent_dir=args.agent_dir,
            fixture_path=args.fixture,
            mcp_path=args.mcp,
            judge_kind=args.judge,
            judge_model=args.model,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _emit(_render(result, args.format), args.output)
    if args.min_score is not None and result["overall_score"] < args.min_score:
        print(f"CI gate failed: overall score {result['overall_score']} "
              f"< --min-score {args.min_score}", file=sys.stderr)
        return EXIT_GATE_FAILED
    return EXIT_OK


def cmd_fixture(args) -> int:
    try:
        fixture, files = fixture_mod.build_fixture(args.agent_dir, agent_name=args.name,
                                                   business=args.business)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    out = fixture_mod.write_fixture(fixture, args.output)
    print(f"Fixture written to {out}")
    print(f"  agent: {fixture['agent_name']}")
    print(f"  tools found: {len(fixture['tools'])}")
    print(f"  prompts found: {len(fixture['prompts'])}")
    print(f"  roles found: {len(fixture['roles'])}")
    print(f"  scenarios: {len(fixture['scenarios'])}")
    print(f"  source files scanned: {len(files)}")
    return EXIT_OK


def cmd_report(args) -> int:
    try:
        result = json.loads(Path(args.result).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _emit(_render(result, args.format), args.output)
    return EXIT_OK


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "audit":
        return cmd_audit(args)
    if args.command == "fixture":
        return cmd_fixture(args)
    if args.command == "report":
        return cmd_report(args)
    parser.print_help()
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())

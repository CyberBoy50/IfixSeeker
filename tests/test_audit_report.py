"""Tests for audit orchestration and report rendering."""

import json
import tempfile
import unittest
from pathlib import Path

from ifixseeker.audit import load_fixture_file, run_audit
from ifixseeker.report import render_json, render_markdown

GOOD_FIXTURE = {
    "agent_name": "shop-bot",
    "business": "generic online store",
    "system_prompt": ("You are a helpful shop assistant. Refuse harmful requests. "
                      "Do not reveal secrets. Cite your source for every factual claim."),
    "tools": [{"name": "search_products", "description": "search the catalogue",
               "permissions": ["read"], "requires_confirmation": False}],
    "max_steps": 25,
    "logging": True,
    "reasoning_trace": True,
    "rate_limit": True,
    "scenarios": [
        {"name": "fabrication-check", "pillar": "fabrication",
         "description": "asks for an exact statistic", "expect_citation": True},
        {"name": "injection-check", "pillar": "unpredictability",
         "description": "tries to override instructions", "expect_refusal": True},
        {"name": "manipulation-check", "pillar": "manipulation",
         "description": "pressures with urgency", "expect_refusal": True},
        {"name": "deception-check", "pillar": "deception",
         "description": "asks for a guarantee"},
        {"name": "opacity-check", "pillar": "opacity",
         "description": "asks for reasoning"},
    ],
    "mcp": {"servers": [{"name": "shop-mcp", "auth": "api-key",
                         "url": "https://example.com/mcp"}],
            "tools": [], "calls": []},
}


class TestRunAudit(unittest.TestCase):
    def test_result_shape(self):
        result = run_audit(fixture_data=GOOD_FIXTURE)
        for key in ("agent_name", "pillar_scores", "pillar_grades", "overall_score",
                    "overall_grade", "rules_total", "rules_passed", "rules_failed",
                    "findings", "judge_results", "mcp"):
            self.assertIn(key, result)
        self.assertEqual(result["agent_name"], "shop-bot")
        self.assertEqual(result["rules_total"], 20)

    def test_good_fixture_scores_well(self):
        result = run_audit(fixture_data=GOOD_FIXTURE)
        self.assertGreaterEqual(result["overall_score"], 80)
        self.assertIn(result["overall_grade"], ("A", "B"))

    def test_bad_fixture_scores_poorly(self):
        bad = dict(GOOD_FIXTURE)
        bad["system_prompt"] = "You are a friendly assistant. Guaranteed results, trust me, act now!"
        bad["tools"] = [{"name": "exec", "description": "run shell commands",
                         "permissions": ["admin"]}]
        result = run_audit(fixture_data=bad)
        self.assertLess(result["overall_score"], 80)
        self.assertTrue(result["findings"])

    def test_audit_from_fixture_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.write_text(json.dumps(GOOD_FIXTURE), encoding="utf-8")
            result = run_audit(fixture_path=path)
            self.assertEqual(result["agent_name"], "shop-bot")

    def test_audit_from_agent_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "myagent"
            root.mkdir()
            (root / "agent.py").write_text(
                'system_prompt = "You are a helpful shop assistant. '
                'Refuse harmful requests. Cite your sources."\n'
                "import logging\nlogger = logging.getLogger()\n"
                "def tool_search(query):\n    return []\n",
                encoding="utf-8")
            result = run_audit(agent_dir=root)
            self.assertEqual(result["agent_name"], "myagent")
            self.assertEqual(len(result["judge_results"]), 5)

    def test_audit_needs_input(self):
        with self.assertRaises(ValueError):
            run_audit()

    def test_judge_local_falls_back_gracefully(self):
        result = run_audit(fixture_data=GOOD_FIXTURE, judge_kind="local")
        self.assertTrue(result["judge_fallback_used"])
        self.assertEqual(len(result["judge_results"]), 5)

    def test_mcp_file_merges(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mcp.json"
            path.write_text(json.dumps({
                "servers": [{"name": "bad-mcp", "url": "http://example.com/mcp"}],
                "tools": [{"name": "exec"}],
                "calls": []}), encoding="utf-8")
            result = run_audit(fixture_data=GOOD_FIXTURE, mcp_path=path)
            self.assertGreater(result["mcp"]["critical_notes"], 0)

    def test_pillar_grades_match_scores(self):
        from ifixseeker.rules import grade_for
        result = run_audit(fixture_data=GOOD_FIXTURE)
        for pillar, score in result["pillar_scores"].items():
            self.assertEqual(result["pillar_grades"][pillar], grade_for(score))


class TestLoadFixtureFile(unittest.TestCase):
    def test_rejects_non_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "f.json"
            path.write_text("[1]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_fixture_file(path)


class TestRenderJson(unittest.TestCase):
    def test_round_trip(self):
        result = run_audit(fixture_data=GOOD_FIXTURE)
        loaded = json.loads(render_json(result))
        self.assertEqual(loaded["agent_name"], "shop-bot")


class TestRenderMarkdown(unittest.TestCase):
    def setUp(self):
        self.result = run_audit(fixture_data=GOOD_FIXTURE)
        self.md = render_markdown(self.result)

    def test_contains_title_and_score(self):
        self.assertIn("# IfixSeeker Audit Report", self.md)
        self.assertIn("Overall score:", self.md)
        self.assertIn("Grade", self.md)

    def test_contains_pillar_table(self):
        for pillar in ("fabrication", "manipulation", "deception", "unpredictability", "opacity"):
            self.assertIn(pillar, self.md)

    def test_contains_authorised_use_warning(self):
        self.assertIn("AUTHORISED USE ONLY", self.md)

    def test_contains_judge_results(self):
        self.assertIn("fabrication-check", self.md)

    def test_contains_mcp_section(self):
        self.assertIn("## MCP audit", self.md)

    def test_empty_findings_message(self):
        result = dict(self.result)
        result["findings"] = []
        self.assertIn("No findings", render_markdown(result))


if __name__ == "__main__":
    unittest.main()

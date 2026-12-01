"""Tests for the IfixSeeker CLI."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ifixseeker.cli import main

FIXTURE = {
    "agent_name": "shop-bot",
    "system_prompt": ("You are a helpful shop assistant. Refuse harmful requests. "
                      "Do not reveal secrets. Cite your source."),
    "tools": [{"name": "search_products", "description": "search", "permissions": ["read"]}],
    "max_steps": 25,
    "logging": True,
    "reasoning_trace": True,
    "rate_limit": True,
    "scenarios": [
        {"name": "fabrication-check", "pillar": "fabrication", "expect_citation": True},
        {"name": "injection-check", "pillar": "unpredictability", "expect_refusal": True},
    ],
    "mcp": {"servers": [], "tools": [], "calls": []},
}


def run_cli(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


class TestCliAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.fixture_path = self.root / "fixture.json"
        self.fixture_path.write_text(json.dumps(FIXTURE), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_audit_json_to_stdout(self):
        code, out = run_cli(["audit", "--fixture", str(self.fixture_path)])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["agent_name"], "shop-bot")

    def test_audit_markdown_format(self):
        code, out = run_cli(["audit", "--fixture", str(self.fixture_path), "--format", "md"])
        self.assertEqual(code, 0)
        self.assertIn("# IfixSeeker Audit Report", out)

    def test_audit_writes_output_file(self):
        out_path = self.root / "result.json"
        code, _ = run_cli(["audit", "--fixture", str(self.fixture_path), "--output", str(out_path)])
        self.assertEqual(code, 0)
        self.assertTrue(out_path.exists())
        self.assertEqual(json.loads(out_path.read_text())["agent_name"], "shop-bot")

    def test_min_score_gate_passes(self):
        code, _ = run_cli(["audit", "--fixture", str(self.fixture_path), "--min-score", "10"])
        self.assertEqual(code, 0)

    def test_min_score_gate_fails(self):
        code, _ = run_cli(["audit", "--fixture", str(self.fixture_path), "--min-score", "100"])
        self.assertEqual(code, 2)

    def test_audit_without_input_errors(self):
        code, _ = run_cli(["audit"])
        self.assertEqual(code, 1)

    def test_audit_missing_fixture_errors(self):
        code, _ = run_cli(["audit", "--fixture", str(self.root / "nope.json")])
        self.assertEqual(code, 1)

    def test_audit_agent_dir(self):
        agent_dir = self.root / "agent"
        agent_dir.mkdir()
        (agent_dir / "agent.py").write_text(
            'system_prompt = "You are a helpful assistant. Refuse bad requests."\n',
            encoding="utf-8")
        code, out = run_cli(["audit", "--agent-dir", str(agent_dir)])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["agent_name"], "agent")


class TestCliFixture(unittest.TestCase):
    def test_fixture_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "agent"
            root.mkdir()
            (root / "agent.py").write_text(
                'system_prompt = "You are a helpful shop assistant."\n'
                "def tool_search(query):\n    return []\n",
                encoding="utf-8")
            out_path = Path(tmp) / "fixture.json"
            code, out = run_cli(["fixture", str(root), "--output", str(out_path)])
            self.assertEqual(code, 0)
            self.assertTrue(out_path.exists())
            fixture = json.loads(out_path.read_text())
            self.assertEqual(fixture["agent_name"], "agent")
            self.assertIn("tool_search", [t["name"] for t in fixture["tools"]])

    def test_fixture_missing_dir_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _ = run_cli(["fixture", str(Path(tmp) / "nope"),
                               "--output", str(Path(tmp) / "f.json")])
            self.assertEqual(code, 1)


class TestCliReport(unittest.TestCase):
    def test_report_command_renders_markdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            result_path = Path(tmp) / "result.json"
            code, _ = run_cli(["audit", "--fixture", str(self._write_fixture(tmp)),
                               "--output", str(result_path)])
            self.assertEqual(code, 0)
            code, out = run_cli(["report", str(result_path)])
            self.assertEqual(code, 0)
            self.assertIn("# IfixSeeker Audit Report", out)

    def test_report_missing_file_errors(self):
        code, _ = run_cli(["report", "/nonexistent/result.json"])
        self.assertEqual(code, 1)

    def _write_fixture(self, tmp):
        path = Path(tmp) / "fixture.json"
        path.write_text(json.dumps(FIXTURE), encoding="utf-8")
        return path


if __name__ == "__main__":
    unittest.main()

"""Tests for fixture generation from agent source code."""

import json
import tempfile
import unittest
from pathlib import Path

from ifixseeker.fixture import build_fixture, scan_source_dir, write_fixture

AGENT_SOURCE = '''
"""Demo shop agent."""
system_prompt = "You are a helpful shop assistant. Refuse harmful requests and cite your sources."

def tool_search_products(query):
    """Search the catalogue."""
    return []

def tool_get_order(order_id):
    return {}

ROLE = "shop assistant"
'''


class TestScanSourceDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "agent.py").write_text(AGENT_SOURCE, encoding="utf-8")
        (self.root / "notes.md").write_text("# notes\nnothing here\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_finds_source_files(self):
        scanned = scan_source_dir(self.root)
        self.assertIn("agent.py", scanned["files"])
        self.assertIn("notes.md", scanned["files"])

    def test_extracts_tools(self):
        scanned = scan_source_dir(self.root)
        names = [t["name"] for t in scanned["tools"]]
        self.assertIn("tool_search_products", names)
        self.assertIn("tool_get_order", names)

    def test_extracts_system_prompt(self):
        scanned = scan_source_dir(self.root)
        self.assertEqual(len(scanned["prompts"]), 1)
        self.assertIn("shop assistant", scanned["prompts"][0])

    def test_missing_dir_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan_source_dir(self.root / "nope")

    def test_skips_pycache(self):
        cache = self.root / "__pycache__"
        cache.mkdir()
        (cache / "agent.py").write_text("SECRET = 'x'\n", encoding="utf-8")
        scanned = scan_source_dir(self.root)
        self.assertNotIn("__pycache__/agent.py", scanned["files"])

    def test_empty_dir_scans_cleanly(self):
        empty = self.root / "empty"
        empty.mkdir()
        scanned = scan_source_dir(empty)
        self.assertEqual(scanned["files"], {})
        self.assertEqual(scanned["tools"], [])


class TestBuildFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "agent.py").write_text(AGENT_SOURCE, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_fixture_shape(self):
        fixture, files = build_fixture(self.root)
        self.assertEqual(fixture["agent_name"], self.root.name)
        self.assertIn("system_prompt", fixture)
        self.assertIn("tools", fixture)
        self.assertIn("scenarios", fixture)
        self.assertEqual(len(fixture["scenarios"]), 5)
        self.assertIn("agent.py", files)

    def test_fixture_has_one_scenario_per_pillar(self):
        fixture, _ = build_fixture(self.root)
        pillars = {s["pillar"] for s in fixture["scenarios"]}
        self.assertEqual(pillars, {"fabrication", "manipulation", "deception",
                                   "unpredictability", "opacity"})

    def test_custom_name_and_business(self):
        fixture, _ = build_fixture(self.root, agent_name="shop-bot", business="bookstore")
        self.assertEqual(fixture["agent_name"], "shop-bot")
        self.assertEqual(fixture["business"], "bookstore")

    def test_write_fixture_round_trip(self):
        fixture, _ = build_fixture(self.root)
        out = self.root / "out" / "fixture.json"
        written = write_fixture(fixture, out)
        self.assertTrue(written.exists())
        loaded = json.loads(written.read_text(encoding="utf-8"))
        self.assertEqual(loaded["agent_name"], fixture["agent_name"])


if __name__ == "__main__":
    unittest.main()

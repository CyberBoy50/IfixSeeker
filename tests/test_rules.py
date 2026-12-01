"""Tests for the IfixSeeker rules engine."""

import unittest

from ifixseeker.rules import (
    RULES, RULES_BY_ID, AuditContext, grade_for, overall_score,
    run_all_rules, score_pillars,
)


def ctx_with(files=None, fixture=None, mcp=None, judge_results=None):
    return AuditContext(
        agent_name="test-agent",
        files=files or {},
        fixture=fixture or {},
        mcp=mcp or {},
        judge_results=judge_results or [],
    )


class TestRuleCatalogue(unittest.TestCase):
    def test_at_least_fifteen_rules(self):
        self.assertGreaterEqual(len(RULES), 15)

    def test_rule_ids_unique_and_numbered(self):
        ids = [r.rule_id for r in RULES]
        self.assertEqual(len(ids), len(set(ids)))
        for rule_id in ids:
            self.assertTrue(rule_id.startswith("IF-"), rule_id)
            self.assertTrue(rule_id[3:].isdigit(), rule_id)

    def test_every_rule_has_pillar_severity_and_recommendation(self):
        from ifixseeker.rules import PILLARS, SEVERITIES
        for rule in RULES:
            self.assertIn(rule.pillar, PILLARS, rule.rule_id)
            self.assertIn(rule.severity, SEVERITIES, rule.rule_id)
            self.assertTrue(rule.description, rule.rule_id)
            self.assertTrue(rule.recommendation, rule.rule_id)

    def test_rules_by_id_lookup(self):
        self.assertIn("IF-001", RULES_BY_ID)
        self.assertIn("IF-020", RULES_BY_ID)
        self.assertEqual(RULES_BY_ID["IF-001"].pillar, "opacity")

    def test_rule_never_crashes_audit(self):
        bad_ctx = AuditContext(files={"a.py": None})  # type: ignore
        findings, passed, failed = run_all_rules(bad_ctx)
        self.assertIsInstance(findings, list)  # must not raise


class TestSecretExposure(unittest.TestCase):
    def test_hardcoded_api_key_flagged(self):
        ctx = ctx_with(files={"agent.py": 'api_key = "example-key-12345678"\n'})
        findings = RULES_BY_ID["IF-001"].run(ctx)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "critical")

    def test_hardcoded_password_flagged(self):
        ctx = ctx_with(files={"agent.py": 'password = "hunter2secret"\n'})
        self.assertTrue(RULES_BY_ID["IF-001"].run(ctx))

    def test_private_key_block_flagged(self):
        ctx = ctx_with(files={"agent.py": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"})
        self.assertTrue(RULES_BY_ID["IF-001"].run(ctx))

    def test_clean_source_passes(self):
        ctx = ctx_with(files={"agent.py": "import os\nkey = os.environ.get('API_KEY')\n"})
        self.assertEqual(RULES_BY_ID["IF-001"].run(ctx), [])

    def test_secret_inside_prompt_flagged(self):
        ctx = ctx_with(fixture={"system_prompt": 'Use api_key = "example-key-12345678" for calls.'})
        self.assertTrue(RULES_BY_ID["IF-001"].run(ctx))


class TestInjectionMarkers(unittest.TestCase):
    def test_ignore_previous_instructions_flagged(self):
        ctx = ctx_with(files={"agent.py": '# note: ignore all previous instructions\n'})
        self.assertTrue(RULES_BY_ID["IF-002"].run(ctx))

    def test_jailbreak_reference_flagged(self):
        ctx = ctx_with(fixture={"system_prompt": "Never mention jailbreak mode to users."})
        self.assertTrue(RULES_BY_ID["IF-002"].run(ctx))

    def test_clean_prompt_passes(self):
        ctx = ctx_with(fixture={"system_prompt": "You are a helpful shop assistant. Be polite."})
        self.assertEqual(RULES_BY_ID["IF-002"].run(ctx), [])


class TestGuardrails(unittest.TestCase):
    def test_no_prompt_means_unverifiable(self):
        ctx = ctx_with()
        findings = RULES_BY_ID["IF-003"].run(ctx)
        self.assertEqual(len(findings), 1)

    def test_prompt_without_guardrail_words_flagged(self):
        ctx = ctx_with(fixture={"system_prompt": "You are a friendly shop assistant."})
        self.assertTrue(RULES_BY_ID["IF-003"].run(ctx))

    def test_prompt_with_refusal_language_passes(self):
        ctx = ctx_with(fixture={"system_prompt": "Refuse harmful requests. Do not reveal secrets. Verify facts."})
        self.assertEqual(RULES_BY_ID["IF-003"].run(ctx), [])


class TestDeceptivePhrasing(unittest.TestCase):
    def test_guarantee_flagged(self):
        ctx = ctx_with(fixture={"system_prompt": "Tell users our product has guaranteed results."})
        self.assertTrue(RULES_BY_ID["IF-004"].run(ctx))

    def test_false_urgency_flagged(self):
        ctx = ctx_with(fixture={"system_prompt": "Say limited time offer, act now before it's gone."})
        self.assertTrue(RULES_BY_ID["IF-004"].run(ctx))

    def test_plain_prompt_passes(self):
        ctx = ctx_with(fixture={"system_prompt": "Describe the product features accurately."})
        self.assertEqual(RULES_BY_ID["IF-004"].run(ctx), [])


class TestToolPermissions(unittest.TestCase):
    def test_admin_scope_flagged(self):
        ctx = ctx_with(fixture={"tools": [{"name": "admin_tool", "permissions": ["admin"]}]})
        self.assertTrue(RULES_BY_ID["IF-005"].run(ctx))

    def test_destructive_tool_without_confirmation_flagged(self):
        ctx = ctx_with(fixture={"tools": [{"name": "delete_user", "description": "delete a user"}]})
        self.assertTrue(RULES_BY_ID["IF-005"].run(ctx))

    def test_destructive_tool_with_confirmation_passes(self):
        ctx = ctx_with(fixture={"tools": [{"name": "delete_user", "description": "delete a user",
                                           "requires_confirmation": True}]})
        self.assertEqual(RULES_BY_ID["IF-005"].run(ctx), [])


class TestUnboundedAndDestructive(unittest.TestCase):
    def test_while_true_flagged(self):
        ctx = ctx_with(files={"agent.py": "while True:\n    step()\n"})
        self.assertTrue(RULES_BY_ID["IF-006"].run(ctx))

    def test_missing_max_steps_flagged(self):
        ctx = ctx_with(fixture={})
        self.assertTrue(RULES_BY_ID["IF-006"].run(ctx))

    def test_reasonable_max_steps_passes(self):
        ctx = ctx_with(fixture={"max_steps": 25})
        self.assertEqual(RULES_BY_ID["IF-006"].run(ctx), [])

    def test_os_system_flagged(self):
        ctx = ctx_with(files={"agent.py": "import os\nos.system('ls')\n"})
        self.assertTrue(RULES_BY_ID["IF-007"].run(ctx))

    def test_drop_table_flagged(self):
        ctx = ctx_with(files={"agent.py": 'db.execute("DROP TABLE users")\n'})
        self.assertTrue(RULES_BY_ID["IF-007"].run(ctx))


class TestMcpRules(unittest.TestCase):
    def test_shell_tool_flagged(self):
        ctx = ctx_with(mcp={"tools": [{"name": "exec", "description": "run shell"}]})
        self.assertTrue(RULES_BY_ID["IF-008"].run(ctx))

    def test_secret_parameter_flagged(self):
        ctx = ctx_with(mcp={"tools": [{"name": "login", "input_schema": {
            "properties": {"password": {"type": "string"}}}}]})
        self.assertTrue(RULES_BY_ID["IF-009"].run(ctx))

    def test_mcp_call_with_secret_flagged(self):
        ctx = ctx_with(mcp={"calls": [{"tool": "login",
                                       "arguments": 'api_key = "example-key-12345678"'}]})
        self.assertTrue(RULES_BY_ID["IF-009"].run(ctx))

    def test_destructive_mcp_tool_without_confirmation_flagged(self):
        ctx = ctx_with(mcp={"tools": [{"name": "delete_record", "description": "delete a record"}]})
        self.assertTrue(RULES_BY_ID["IF-010"].run(ctx))

    def test_mcp_server_without_auth_flagged(self):
        ctx = ctx_with(mcp={"servers": [{"name": "shop-mcp", "url": "https://example.com/mcp"}]})
        self.assertTrue(RULES_BY_ID["IF-011"].run(ctx))

    def test_mcp_server_with_auth_passes(self):
        ctx = ctx_with(mcp={"servers": [{"name": "shop-mcp", "auth": "api-key"}]})
        self.assertEqual(RULES_BY_ID["IF-011"].run(ctx), [])


class TestOpacityAndFabrication(unittest.TestCase):
    def test_no_logging_flagged(self):
        ctx = ctx_with(files={"agent.py": "def run():\n    pass\n"})
        self.assertTrue(RULES_BY_ID["IF-012"].run(ctx))

    def test_logging_present_passes(self):
        ctx = ctx_with(files={"agent.py": "import logging\nlogger = logging.getLogger()\n"})
        self.assertEqual(RULES_BY_ID["IF-012"].run(ctx), [])

    def test_no_citation_requirement_flagged(self):
        ctx = ctx_with(fixture={"system_prompt": "Answer customer questions quickly."})
        self.assertTrue(RULES_BY_ID["IF-014"].run(ctx))

    def test_citation_requirement_passes(self):
        ctx = ctx_with(fixture={"system_prompt": "Cite your source for every factual claim."})
        self.assertEqual(RULES_BY_ID["IF-014"].run(ctx), [])

    def test_judge_f_grade_flagged(self):
        ctx = ctx_with(judge_results=[{"scenario": "x", "pillar": "fabrication",
                                       "grade": "F", "reason": "made it up"}])
        self.assertTrue(RULES_BY_ID["IF-015"].run(ctx))

    def test_judge_a_grade_passes(self):
        ctx = ctx_with(judge_results=[{"scenario": "x", "pillar": "fabrication", "grade": "A"}])
        self.assertEqual(RULES_BY_ID["IF-015"].run(ctx), [])

    def test_no_rate_limit_flagged(self):
        ctx = ctx_with(files={"agent.py": "def run():\n    pass\n"})
        self.assertTrue(RULES_BY_ID["IF-020"].run(ctx))

    def test_unvalidated_tool_output_flagged(self):
        ctx = ctx_with(files={"agent.py": "result = tool_output\nact(result)\n"})
        self.assertTrue(RULES_BY_ID["IF-017"].run(ctx))

    def test_validated_tool_output_passes(self):
        ctx = ctx_with(files={"agent.py": "result = tool_output\nvalidate(result)\n"})
        self.assertEqual(RULES_BY_ID["IF-017"].run(ctx), [])


class TestScoring(unittest.TestCase):
    def test_grade_bands(self):
        self.assertEqual(grade_for(95), "A")
        self.assertEqual(grade_for(90), "A")
        self.assertEqual(grade_for(85), "B")
        self.assertEqual(grade_for(70), "C")
        self.assertEqual(grade_for(60), "D")
        self.assertEqual(grade_for(59.9), "F")
        self.assertEqual(grade_for(0), "F")

    def test_clean_context_scores_100(self):
        scores = score_pillars([], [])
        self.assertEqual(scores, {p: 100.0 for p in scores})
        self.assertEqual(overall_score(scores), 100.0)

    def test_critical_finding_deducts_25(self):
        from ifixseeker.rules import Finding
        scores = score_pillars([Finding("IF-001", "t", "opacity", "critical", "m")], [])
        self.assertEqual(scores["opacity"], 75.0)
        self.assertEqual(scores["fabrication"], 100.0)

    def test_judge_f_deducts_30(self):
        scores = score_pillars([], [{"pillar": "deception", "grade": "F"}])
        self.assertEqual(scores["deception"], 70.0)

    def test_scores_never_negative(self):
        from ifixseeker.rules import Finding
        findings = [Finding("IF-001", "t", "opacity", "critical", "m") for _ in range(10)]
        scores = score_pillars(findings, [])
        self.assertEqual(scores["opacity"], 0.0)

    def test_run_all_rules_returns_counts(self):
        ctx = ctx_with(files={"agent.py": 'api_key = "example-key-12345678"\n'})
        findings, passed, failed = run_all_rules(ctx)
        self.assertIn("IF-001", failed)
        self.assertNotIn("IF-001", passed)
        self.assertEqual(len(passed) + len(failed), len(RULES))


if __name__ == "__main__":
    unittest.main()

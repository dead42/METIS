"""
Tests for Phase 5A (Detection Engineering: rule simulation, FP tracking, AI tuning):

D2 - POST /api/rules/test-simulation: deterministic YARA/Suricata matching, AI-simulated
     fallback for other rule types / unparseable conditions, honest method labeling.
D3 - POST /api/rules/{rule_id}/feedback + GET /api/rules/{rule_id}/fp-stats: feedback
     recording and computed fp-rate/trend correctness.
D4 - POST /api/ai/rules/{rule_id}/tune: gathers feedback context into the prompt, validates
     suggested rule syntax, and skips the LLM entirely when there is no feedback yet.
"""

import pathlib
import sys
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _fake_user():
    return SimpleNamespace(analyst_id=1, analyst_name="Analyst", email="analyst@example.com", is_admin=False)


def _health():
    return {
        "status": "connected",
        "models": [{"name": "test-model"}],
        "provider_config": {"default_model": "test-model"},
    }


class FakeProvider:
    """Records every prompt sent and returns a canned response."""

    def __init__(self, content):
        self.content = content
        self.calls = []

    async def chat(self, model, messages, tools=None, temperature=0.0, **kwargs):
        self.calls.append(messages)
        return {"message": {"content": self.content}}


# ---------------------------------------------------------------------------
# D2 - deterministic YARA / Suricata simulation + AI fallback
# ---------------------------------------------------------------------------

class YaraDeterministicSimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    def test_any_of_them_condition_matches_and_labels_deterministic(self):
        rule = (
            "rule EvilExec\n{\n"
            "    strings:\n"
            "        $s1 = \"evil.exe\"\n"
            "        $s2 = \"cmd.exe /c\" nocase\n"
            "    condition:\n"
            "        any of them\n}\n"
        )
        logs = ["process spawned evil.exe", "benign process notepad.exe", "ran CMD.EXE /C whoami"]
        results = self.app_main._deterministic_yara_simulation(rule, logs)
        self.assertIsNotNone(results)
        self.assertEqual(len(results), 3)
        self.assertTrue(results[0]["matched"])
        self.assertFalse(results[1]["matched"])
        self.assertTrue(results[2]["matched"])  # nocase should match differently-cased content

    def test_boolean_and_condition_requires_both_strings(self):
        rule = (
            "rule Combo\n{\n"
            "    strings:\n"
            "        $s1 = \"powershell\"\n"
            "        $s2 = \"-enc\"\n"
            "    condition:\n"
            "        $s1 and $s2\n}\n"
        )
        logs = ["powershell -enc AAAA", "powershell -NoProfile", "cmd -enc AAAA"]
        results = self.app_main._deterministic_yara_simulation(rule, logs)
        self.assertIsNotNone(results)
        self.assertTrue(results[0]["matched"])
        self.assertFalse(results[1]["matched"])
        self.assertFalse(results[2]["matched"])

    def test_unparseable_condition_returns_none(self):
        rule = (
            "rule Weird\n{\n"
            "    strings:\n"
            "        $s1 = \"x\"\n"
            "        $s2 = \"y\"\n"
            "    condition:\n"
            "        2 of them\n}\n"
        )
        result = self.app_main._deterministic_yara_simulation(rule, ["x y"])
        self.assertIsNone(result)


class SuricataDeterministicSimulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    def test_all_content_terms_required(self):
        rule = 'alert tcp any any -> any any (msg:"Test"; content:"GET /admin"; content:"User-Agent: curl"; sid:1000001;)'
        logs = [
            "GET /admin HTTP/1.1\\nUser-Agent: curl/7.0",
            "GET /admin HTTP/1.1\\nUser-Agent: Mozilla",
        ]
        results = self.app_main._deterministic_suricata_simulation(rule, logs)
        self.assertIsNotNone(results)
        self.assertTrue(results[0]["matched"])
        self.assertFalse(results[1]["matched"])

    def test_no_content_terms_returns_none(self):
        rule = 'alert tcp any any -> any any (msg:"No content"; sid:1000002;)'
        result = self.app_main._deterministic_suricata_simulation(rule, ["anything"])
        self.assertIsNone(result)

    def test_nocase_option_applies_to_preceding_content_only(self):
        rule = 'alert tcp any any -> any any (msg:"T"; content:"Admin"; nocase; content:"secret"; sid:1000003;)'
        logs = ["ADMIN panel secret", "ADMIN panel SECRET"]
        results = self.app_main._deterministic_suricata_simulation(rule, logs)
        self.assertIsNotNone(results)
        self.assertTrue(results[0]["matched"])   # "ADMIN" matches nocase, "secret" matches case-sensitively
        self.assertFalse(results[1]["matched"])  # "SECRET" fails the case-sensitive second term


class RuleSimulationEndpointTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    async def test_yara_rule_uses_deterministic_method_and_skips_llm(self):
        request = self.app_main.RuleSimulationRequest(
            rule_content="rule R\n{\n    strings:\n        $s1 = \"bad\"\n    condition:\n        any of them\n}\n",
            rule_type="yara",
            sample_logs=["this is bad", "this is fine"],
        )
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            result = await self.app_main.test_rule_simulation(request, session_token="tok")

        self.assertEqual(result["method"], "deterministic")
        self.assertFalse(mock_pm.mock_calls)  # LLM never touched for deterministic path
        self.assertEqual(len(result["results"]), 2)
        self.assertTrue(result["results"][0]["matched"])
        self.assertFalse(result["results"][1]["matched"])

    async def test_sigma_rule_uses_ai_simulated_method(self):
        import json as _json
        fake_provider = FakeProvider(_json.dumps({
            "results": [
                {"line_index": 0, "matched": True, "reason": "matched selection"},
                {"line_index": 1, "matched": False, "reason": "no match"},
            ]
        }))
        request = self.app_main.RuleSimulationRequest(
            rule_content="title: T\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine|contains: 'x'\n  condition: selection\n",
            rule_type="sigma",
            sample_logs=["CommandLine: x.exe", "CommandLine: y.exe"],
        )
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=_health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.test_rule_simulation(request, session_token="tok")

        self.assertEqual(result["method"], "ai_simulated")
        self.assertIn("AI-simulated", result["disclaimer"])
        self.assertEqual(len(fake_provider.calls), 1)
        self.assertTrue(result["results"][0]["matched"])
        self.assertFalse(result["results"][1]["matched"])

    async def test_empty_sample_logs_rejected(self):
        request = self.app_main.RuleSimulationRequest(
            rule_content="rule R\n{\n condition:\n  true\n}\n", rule_type="yara", sample_logs=[]
        )
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()):
            with self.assertRaises(self.app_main.HTTPException) as ctx:
                await self.app_main.test_rule_simulation(request, session_token="tok")
        self.assertEqual(ctx.exception.status_code, 400)


# ---------------------------------------------------------------------------
# D3 - feedback recording + fp-stats computation
# ---------------------------------------------------------------------------

class ComputeRuleFpStatsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    def test_correctness_with_known_input(self):
        now = datetime.utcnow()
        events = [
            {"event_type": "false_positive", "created_at": now - timedelta(days=5)},
            {"event_type": "false_positive", "created_at": now - timedelta(days=10)},
            {"event_type": "true_positive", "created_at": now - timedelta(days=15)},
            {"event_type": "true_positive", "created_at": now - timedelta(days=45)},
            {"event_type": "false_positive", "created_at": now - timedelta(days=100)},  # outside all windows
        ]
        stats = self.app_main._compute_rule_fp_stats(events)
        self.assertEqual(stats["total_feedback_count"], 5)
        self.assertEqual(stats["false_positive_count"], 3)
        self.assertEqual(stats["true_positive_count"], 2)
        self.assertEqual(stats["computed_fp_rate"], 60.0)

        # last_30_days: 2 fp + 1 tp = 3 total, 2 fp -> 66.7%
        w30 = stats["trend"]["last_30_days"]
        self.assertEqual(w30["total_feedback_count"], 3)
        self.assertEqual(w30["false_positive_count"], 2)
        self.assertAlmostEqual(w30["computed_fp_rate"], 66.7, places=1)

        # last_60_days adds the 45-day-old true_positive => 4 total, 2 fp -> 50%
        w60 = stats["trend"]["last_60_days"]
        self.assertEqual(w60["total_feedback_count"], 4)
        self.assertEqual(w60["computed_fp_rate"], 50.0)

        # last_90_days: still 4 (the 100-day-old event is outside even the 90-day window)
        w90 = stats["trend"]["last_90_days"]
        self.assertEqual(w90["total_feedback_count"], 4)

    def test_no_events_returns_none_rate_not_zero(self):
        stats = self.app_main._compute_rule_fp_stats([])
        self.assertEqual(stats["total_feedback_count"], 0)
        self.assertIsNone(stats["computed_fp_rate"])

    def test_string_created_at_is_handled(self):
        now = datetime.utcnow()
        events = [{"event_type": "false_positive", "created_at": now.isoformat()}]
        stats = self.app_main._compute_rule_fp_stats(events)
        self.assertEqual(stats["trend"]["last_30_days"]["total_feedback_count"], 1)


class RuleFeedbackEndpointTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    async def test_add_feedback_success(self):
        feedback = self.app_main.RuleFeedbackEventCreate(event_type="false_positive", notes="too noisy")
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main.db, "get_security_rule", return_value={"id": 7}), \
             mock.patch.object(self.app_main.db, "add_rule_feedback_event", return_value=99) as mock_add, \
             mock.patch.object(self.app_main.db, "add_audit_log", return_value=None):
            result = await self.app_main.add_rule_feedback(7, feedback, session_token="tok")

        self.assertEqual(result["id"], 99)
        self.assertEqual(result["event_type"], "false_positive")
        mock_add.assert_called_once()
        self.assertEqual(mock_add.call_args.kwargs["rule_id"], 7)
        self.assertEqual(mock_add.call_args.kwargs["event_type"], "false_positive")

    async def test_add_feedback_rule_not_found(self):
        feedback = self.app_main.RuleFeedbackEventCreate(event_type="true_positive")
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main.db, "get_security_rule", return_value=None):
            with self.assertRaises(self.app_main.HTTPException) as ctx:
                await self.app_main.add_rule_feedback(7, feedback, session_token="tok")
        self.assertEqual(ctx.exception.status_code, 404)

    async def test_fp_stats_endpoint_computes_from_events(self):
        events = [
            {"event_type": "false_positive", "created_at": datetime.utcnow()},
            {"event_type": "true_positive", "created_at": datetime.utcnow()},
        ]
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main.db, "get_security_rule", return_value={"id": 7, "false_positive_rate": "medium"}), \
             mock.patch.object(self.app_main.db, "get_rule_feedback_events", return_value=events):
            result = await self.app_main.get_rule_fp_stats(7, session_token="tok")

        self.assertEqual(result["rule_id"], 7)
        self.assertEqual(result["static_false_positive_rate"], "medium")
        self.assertEqual(result["total_feedback_count"], 2)
        self.assertEqual(result["computed_fp_rate"], 50.0)


# ---------------------------------------------------------------------------
# D4 - AI-assisted tuning based on feedback
# ---------------------------------------------------------------------------

class RuleTuneEndpointTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    async def test_no_feedback_skips_llm_entirely(self):
        request = self.app_main.RuleTuneRequest()
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main.db, "get_security_rule", return_value={"id": 5, "rule_type": "sigma", "rule_content": "x"}), \
             mock.patch.object(self.app_main.db, "get_rule_feedback_events", return_value=[]), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            result = await self.app_main.ai_tune_rule(5, request, session_token="tok")

        self.assertFalse(result["has_feedback"])
        self.assertIn("No feedback recorded yet", result["message"])
        self.assertFalse(mock_pm.mock_calls)  # LLM must not be called with nothing to work with

    async def test_feedback_context_included_in_prompt_and_syntax_validated(self):
        import json as _json
        good_sigma = (
            "title: Tuned\nlogsource:\n  category: process_creation\n"
            "detection:\n  selection:\n    CommandLine|contains: 'x'\n  condition: selection\n"
        )
        fake_provider = FakeProvider(_json.dumps({
            "analysis": "FPs came from admin scripts",
            "changes_summary": ["Exclude known admin script path"],
            "suggested_rule_content": good_sigma,
        }))
        events = [
            {"event_type": "false_positive", "notes": "admin_script.ps1 triggered this repeatedly", "created_at": datetime.utcnow()},
            {"event_type": "true_positive", "notes": "confirmed malicious", "created_at": datetime.utcnow()},
        ]
        request = self.app_main.RuleTuneRequest()
        rule = {"id": 5, "name": "Suspicious PS", "rule_type": "sigma", "rule_content": "title: Old\n"}

        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.db, "get_security_rule", return_value=rule), \
             mock.patch.object(self.app_main.db, "get_rule_feedback_events", return_value=events), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=_health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_tune_rule(5, request, session_token="tok")

        self.assertTrue(result["has_feedback"])
        sent_prompt = fake_provider.calls[0][-1]["content"]
        self.assertIn("admin_script.ps1 triggered this repeatedly", sent_prompt)
        self.assertIn("false_positive", sent_prompt)
        self.assertTrue(result["validation"]["valid"])
        self.assertEqual(result["feedback_summary"]["false_positive_count"], 1)

    async def test_rule_not_found_returns_404(self):
        request = self.app_main.RuleTuneRequest()
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main.db, "get_security_rule", return_value=None):
            with self.assertRaises(self.app_main.HTTPException) as ctx:
                await self.app_main.ai_tune_rule(5, request, session_token="tok")
        self.assertEqual(ctx.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()

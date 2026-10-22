"""
Tests for Phase 5B (Detection Engineering: bulk audit, version diff, asset-aware
generation, MITRE gap suggestions):

D5 - GET /api/rules/audit/bulk: re-runs _validate_rule_syntax across the repository and
     correctly categorizes valid/invalid rules per rule_type.
D6 - pure frontend (reuses GET /api/rules/{rule_id}/history), no new backend surface —
     skipped here per the task's own scoping note.
D7 - POST /api/ai/rules/generate: scan_level/target_asset_count context appears in the
     prompt when provided; generation still works when omitted.
D8 - POST /api/ai/rules/suggest-for-technique: technique lookup + rule generation +
     syntax validation, and graceful handling of an unknown technique ID.
"""

import json as _json
import pathlib
import sys
import unittest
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


GOOD_SIGMA = (
    "title: Test\nlogsource:\n  category: process_creation\n"
    "detection:\n  selection:\n    CommandLine|contains: 'x'\n  condition: selection\n"
)
BAD_SIGMA = "title: Missing detection\nlogsource:\n  category: process_creation\n"


# ---------------------------------------------------------------------------
# D5 - bulk rule quality audit
# ---------------------------------------------------------------------------

class BulkAuditEndpointTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    async def test_audit_categorizes_valid_and_invalid_rules_across_types(self):
        rules = [
            {"id": 1, "name": "Good Sigma", "rule_type": "sigma", "rule_content": GOOD_SIGMA},
            {"id": 2, "name": "Bad Sigma", "rule_type": "sigma", "rule_content": BAD_SIGMA},
            {"id": 3, "name": "Good Yara", "rule_type": "yara",
             "rule_content": "rule R {\n  condition:\n    true\n}\n"},
            {"id": 4, "name": "Bad Yara", "rule_type": "yara", "rule_content": "not a yara rule"},
        ]
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main.db, "get_all_rules_for_audit",
                                return_value={"rules": rules, "total": len(rules)}):
            result = await self.app_main.bulk_audit_rules(session_token="tok")

        self.assertEqual(result["total_rules"], 4)
        self.assertFalse(result["truncated"])
        self.assertEqual(result["summary_by_type"]["sigma"], {"count": 2, "valid": 1, "invalid": 1})
        self.assertEqual(result["summary_by_type"]["yara"], {"count": 2, "valid": 1, "invalid": 1})
        error_ids = {e["rule_id"] for e in result["syntax_errors"]}
        self.assertEqual(error_ids, {2, 4})

    async def test_requires_auth(self):
        with mock.patch.object(self.app_main, "get_current_user", return_value=None):
            with self.assertRaises(self.app_main.HTTPException) as ctx:
                await self.app_main.bulk_audit_rules(session_token=None)
        self.assertEqual(ctx.exception.status_code, 401)


# ---------------------------------------------------------------------------
# D7 - asset-aware rule generation (scan_level / target_asset_count)
# ---------------------------------------------------------------------------

class AssetAwareGenerateTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    async def test_scan_level_and_asset_count_appear_in_prompt(self):
        fake_provider = FakeProvider(_json.dumps({
            "name": "Rule", "description": "d", "rule_content": GOOD_SIGMA,
        }))
        request = self.app_main.RuleGenerateRequest(
            prompt="detect suspicious powershell", rule_type="sigma",
            scan_level="deep", target_asset_count=5000,
        )
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=_health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_generate_rule(request, session_token="tok")

        sent_prompt = fake_provider.calls[0][-1]["content"]
        self.assertIn("deep", sent_prompt.lower())
        self.assertIn("5000", sent_prompt)
        self.assertIn("OPERATIONAL CONTEXT", sent_prompt)
        self.assertTrue(result["validation"]["valid"])

    async def test_generation_works_when_scan_level_omitted(self):
        fake_provider = FakeProvider(_json.dumps({
            "name": "Rule", "description": "d", "rule_content": GOOD_SIGMA,
        }))
        request = self.app_main.RuleGenerateRequest(prompt="detect suspicious powershell", rule_type="sigma")
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=_health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_generate_rule(request, session_token="tok")

        sent_prompt = fake_provider.calls[0][-1]["content"]
        self.assertNotIn("OPERATIONAL CONTEXT", sent_prompt)
        self.assertTrue(result["validation"]["valid"])


# ---------------------------------------------------------------------------
# D8 - AI-suggest-rule-for-uncovered-MITRE-technique
# ---------------------------------------------------------------------------

class SuggestForTechniqueEndpointTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    async def test_technique_lookup_generation_and_validation(self):
        technique = {
            "attack_id": "T1055", "name": "Process Injection",
            "description": "Injecting code into processes.",
            "platforms": ["Windows", "Linux"],
        }
        fake_provider = FakeProvider(_json.dumps({
            "name": "Detect Process Injection", "description": "d",
            "rule_content": GOOD_SIGMA, "mitre_techniques": [],
        }))
        request = self.app_main.RuleSuggestForTechniqueRequest(technique_id="t1055", rule_type="sigma")
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.db, "mitre_get_technique", return_value=technique), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=_health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_suggest_rule_for_technique(request, session_token="tok")

        sent_prompt = fake_provider.calls[0][-1]["content"]
        self.assertIn("T1055", sent_prompt)
        self.assertIn("Process Injection", sent_prompt)
        self.assertEqual(result["technique"]["attack_id"], "T1055")
        self.assertIn("T1055", result["generated"]["mitre_techniques"])
        self.assertTrue(result["validation"]["valid"])

    async def test_unknown_technique_returns_404(self):
        request = self.app_main.RuleSuggestForTechniqueRequest(technique_id="T9999")
        with mock.patch.object(self.app_main, "get_current_user", return_value=_fake_user()), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.db, "mitre_get_technique", return_value=None):
            with self.assertRaises(self.app_main.HTTPException) as ctx:
                await self.app_main.ai_suggest_rule_for_technique(request, session_token="tok")
        self.assertEqual(ctx.exception.status_code, 404)


if __name__ == "__main__":
    unittest.main()

"""
Tests for Phase 2 AI UX quick wins:

A2/D1 - Real rule syntax validation wired into /api/ai/rules/generate, with
        one automatic retry when the first generation fails validation.
A5     - Persisted AI chat history (save on each turn + retrieval).
"""

import pathlib
import sys
import unittest
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import database  # noqa: E402


# ---------------------------------------------------------------------------
# A2/D1 - _validate_rule_syntax (pure function shared by /api/rules/validate
# and /api/ai/rules/generate)
# ---------------------------------------------------------------------------

class ValidateRuleSyntaxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    def test_valid_sigma_rule_passes(self):
        rule = (
            "title: Test Rule\n"
            "logsource:\n"
            "  category: process_creation\n"
            "detection:\n"
            "  selection:\n"
            "    CommandLine|contains: 'evil'\n"
            "  condition: selection\n"
        )
        result = self.app_main._validate_rule_syntax("sigma", rule)
        self.assertTrue(result["valid"])
        self.assertEqual(result["errors"], [])

    def test_invalid_sigma_rule_missing_fields_fails(self):
        rule = "title: Test Rule\n"  # missing logsource/detection
        result = self.app_main._validate_rule_syntax("sigma", rule)
        self.assertFalse(result["valid"])
        self.assertTrue(any("logsource" in e for e in result["errors"]))
        self.assertTrue(any("detection" in e for e in result["errors"]))

    def test_invalid_sigma_yaml_syntax_fails(self):
        rule = "title: [unclosed"
        result = self.app_main._validate_rule_syntax("sigma", rule)
        self.assertFalse(result["valid"])
        self.assertTrue(any("YAML" in e for e in result["errors"]))

    def test_valid_elastic_rule_passes(self):
        result = self.app_main._validate_rule_syntax("elastic", '{"query": "process.name: powershell.exe"}')
        self.assertTrue(result["valid"])

    def test_invalid_elastic_json_fails(self):
        result = self.app_main._validate_rule_syntax("elastic", "{not json")
        self.assertFalse(result["valid"])

    def test_unknown_rule_type_warns_but_valid(self):
        result = self.app_main._validate_rule_syntax("madeup", "anything")
        self.assertTrue(result["valid"])
        self.assertTrue(result["warnings"])


class FakeUser:
    def __init__(self, analyst_id=1, email="analyst@example.com", is_admin=False):
        self.analyst_id = analyst_id
        self.email = email
        self.is_admin = is_admin


class FakeProviderOneRetry:
    """LLM provider stub: first response is invalid Sigma, second (retry) is valid."""

    def __init__(self, bad_content, good_content):
        self.bad_content = bad_content
        self.good_content = good_content
        self.calls = 0

    async def chat(self, model, messages, tools=None, temperature=0.0, **kwargs):
        self.calls += 1
        content = self.bad_content if self.calls == 1 else self.good_content
        return {"message": {"content": content}}


class RuleGenerateValidationRetryTests(unittest.IsolatedAsyncioTestCase):
    """A2/D1: generate endpoint validates output and retries once on failure."""

    @classmethod
    def setUpClass(cls):
        import main as app_main
        cls.app_main = app_main

    def _health(self):
        return {
            "status": "connected",
            "models": [{"name": "test-model"}],
            "provider_config": {"default_model": "test-model"},
        }

    async def test_invalid_first_generation_retries_and_returns_validation(self):
        import json as _json
        bad = _json.dumps({
            "name": "Bad Rule", "description": "d", "rule_content": "title: Bad\n",  # missing fields
        })
        good = _json.dumps({
            "name": "Good Rule", "description": "d",
            "rule_content": (
                "title: Good\nlogsource:\n  category: process_creation\n"
                "detection:\n  selection:\n    CommandLine|contains: 'x'\n  condition: selection\n"
            ),
        })
        fake_provider = FakeProviderOneRetry(bad, good)

        request = self.app_main.RuleGenerateRequest(prompt="detect something", rule_type="sigma")
        user = FakeUser()

        with mock.patch.object(self.app_main, "get_current_user", return_value=user), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_generate_rule(request, session_token="tok")

        self.assertEqual(fake_provider.calls, 2)  # one retry happened
        self.assertTrue(result["retried"])
        self.assertTrue(result["validation"]["valid"])
        self.assertEqual(result["generated"]["name"], "Good Rule")

    async def test_valid_first_generation_no_retry(self):
        import json as _json
        good = _json.dumps({
            "name": "Good Rule", "description": "d",
            "rule_content": (
                "title: Good\nlogsource:\n  category: process_creation\n"
                "detection:\n  selection:\n    CommandLine|contains: 'x'\n  condition: selection\n"
            ),
        })
        fake_provider = FakeProviderOneRetry(good, good)
        request = self.app_main.RuleGenerateRequest(prompt="detect something", rule_type="sigma")
        user = FakeUser()

        with mock.patch.object(self.app_main, "get_current_user", return_value=user), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_generate_rule(request, session_token="tok")

        self.assertEqual(fake_provider.calls, 1)  # no retry needed
        self.assertFalse(result["retried"])
        self.assertTrue(result["validation"]["valid"])

    async def test_still_invalid_after_retry_returns_invalid_validation(self):
        import json as _json
        bad = _json.dumps({"name": "Bad Rule", "description": "d", "rule_content": "title: Bad\n"})
        fake_provider = FakeProviderOneRetry(bad, bad)  # both attempts invalid
        request = self.app_main.RuleGenerateRequest(prompt="detect something", rule_type="sigma")
        user = FakeUser()

        with mock.patch.object(self.app_main, "get_current_user", return_value=user), \
             mock.patch.object(self.app_main, "enforce_ai_rate_limit", return_value=None), \
             mock.patch.object(self.app_main.ollama, "health_check", new=mock.AsyncMock(return_value=self._health())), \
             mock.patch("llm_providers.provider_manager") as mock_pm:
            mock_pm.provider = fake_provider
            result = await self.app_main.ai_generate_rule(request, session_token="tok")

        self.assertEqual(fake_provider.calls, 2)
        self.assertTrue(result["retried"])
        self.assertFalse(result["validation"]["valid"])
        self.assertIn("generated", result)  # rule still returned so the analyst can review/fix it


# ---------------------------------------------------------------------------
# A5 - persisted AI chat history
# ---------------------------------------------------------------------------

class FakeCursor:
    def __init__(self, fetchone_result=None, fetchall_result=None):
        self.executed = []
        self._fetchone_result = fetchone_result
        self._fetchall_result = fetchall_result or []

    def execute(self, query, params=None):
        self.executed.append((query, params))

    def fetchone(self):
        return self._fetchone_result

    def fetchall(self):
        return self._fetchall_result

    def close(self):
        pass


class FakeConnection:
    def __init__(self, cursor):
        self._cursor = cursor
        self.committed = False
        self.rolled_back = False

    def cursor(self, cursor_factory=None):
        return self._cursor

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


class AIChatHistoryPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.db = database.DatabaseHandler.__new__(database.DatabaseHandler)  # skip __init__/connection setup

    def test_save_ai_chat_message_inserts_and_commits(self):
        cursor = FakeCursor(fetchone_result=(42,))
        conn = FakeConnection(cursor)
        with mock.patch.object(self.db, "get_connection", return_value=conn), \
             mock.patch.object(self.db, "return_connection") as mock_return:
            message_id = self.db.save_ai_chat_message(
                role="user", content="hello", investigation_id=5, analyst_id=1,
            )

        self.assertEqual(message_id, 42)
        self.assertTrue(conn.committed)
        mock_return.assert_called_once_with(conn)
        query, params = cursor.executed[0]
        self.assertIn("INSERT INTO ai_chat_messages", query)
        self.assertEqual(params[0], 5)   # investigation_id
        self.assertEqual(params[1], 1)   # analyst_id
        self.assertEqual(params[2], "user")
        self.assertEqual(params[3], "hello")

    def test_save_ai_chat_message_rejects_invalid_role(self):
        result = self.db.save_ai_chat_message(role="bogus", content="x")
        self.assertIsNone(result)

    def test_get_ai_chat_history_investigation_scoped_returns_chronological_order(self):
        # DB returns most-recent-first; helper should reverse to chronological.
        rows = [
            {"id": 2, "role": "assistant", "content": "second", "created_at": "t2"},
            {"id": 1, "role": "user", "content": "first", "created_at": "t1"},
        ]
        cursor = FakeCursor(fetchall_result=rows)
        conn = FakeConnection(cursor)
        with mock.patch.object(self.db, "get_connection", return_value=conn), \
             mock.patch.object(self.db, "return_connection"):
            history = self.db.get_ai_chat_history(investigation_id=5, limit=50, offset=0)

        self.assertEqual([m["id"] for m in history], [1, 2])  # chronological
        query, params = cursor.executed[0]
        self.assertIn("WHERE investigation_id = %s", query)
        self.assertEqual(params, (5, 50, 0))

    def test_get_ai_chat_history_global_scoped_by_analyst(self):
        cursor = FakeCursor(fetchall_result=[])
        conn = FakeConnection(cursor)
        with mock.patch.object(self.db, "get_connection", return_value=conn), \
             mock.patch.object(self.db, "return_connection"):
            self.db.get_ai_chat_history(investigation_id=None, analyst_id=7, limit=10, offset=0)

        query, params = cursor.executed[0]
        self.assertIn("investigation_id IS NULL AND analyst_id = %s", query)
        self.assertEqual(params, (7, 10, 0))


if __name__ == "__main__":
    unittest.main()

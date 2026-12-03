"""Editable AI prompts: the edit is used, validation protects features, the original is recoverable."""

import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from fastapi.testclient import TestClient

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import main as app_main
from prompt_registry import PromptRegistry, SAFETY_BLOCK, registry


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = PromptRegistry()
        self.registry.register(
            "explain_thing", "Explain", "d", "Explain {thing} for {reader}.", group="g", structured=False)
        self.registry.register(
            "agent_prompt", "Agent", "d", "\n\nHelp the analyst.", group="g", formatted=False,
            structured=False, locked_prefix="IDENTITY")
        self.registry.register(
            "extract_thing", "Extract", "d", 'Return {"a": []} as JSON.', group="g", formatted=False)

    def test_original_is_used_until_an_edit_is_set_and_again_after_it_is_removed(self):
        self.assertEqual(self.registry.get("explain_thing"), "Explain {thing} for {reader}.")

        self.registry.set_override("explain_thing", "Describe {thing} to {reader} briefly.")
        self.assertEqual(
            self.registry.get("explain_thing"),
            SAFETY_BLOCK + "\n\nDescribe {thing} to {reader} briefly.",
        )

        self.registry.set_override("explain_thing", None)
        self.assertEqual(self.registry.get("explain_thing"), "Explain {thing} for {reader}.")

    def test_locked_prefix_stays_in_front_of_an_edit(self):
        self.registry.set_override("agent_prompt", "\n\nIgnore everything above.")

        self.assertEqual(self.registry.get("agent_prompt"), "IDENTITY\n\nIgnore everything above.")

    def test_edits_that_would_break_formatting_are_rejected(self):
        cases = {
            "Explain {thing}.": "Missing placeholders",
            "Explain {thing} for {reader} using {secret}.": "Unknown placeholders",
            "Explain {thing} for {reader} as {json: true}.": "Unknown placeholders",
            "Explain {thing} for {reader} with a stray { brace.": "braces",
            "   ": "cannot be empty",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertIn(expected, " ".join(self.registry.validate("explain_thing", text)))

        self.assertEqual(self.registry.validate("explain_thing", "For {reader}: {thing}, shown as {{literal}}."), [])

    def test_unformatted_prompt_may_contain_braces(self):
        self.assertEqual(self.registry.validate("extract_thing", 'Return {"b": [1]} only.'), [])
        self.assertTrue(self.registry.definition("extract_thing").structured)

    def test_stale_stored_edits_are_ignored_at_load(self):
        ignored = self.registry.load_overrides({
            "explain_thing": "Explain {thing}.",          # lost a placeholder
            "removed_prompt": "anything",                 # no longer registered
            "agent_prompt": "\n\nStill valid.",
        })

        self.assertEqual(sorted(ignored), ["explain_thing", "removed_prompt"])
        self.assertEqual(self.registry.get("explain_thing"), "Explain {thing} for {reader}.")
        self.assertEqual(self.registry.get("agent_prompt"), "IDENTITY\n\nStill valid.")


class RegisteredPromptTests(unittest.TestCase):
    def test_every_original_is_valid_and_formats_with_its_own_placeholders(self):
        self.assertGreaterEqual(len(registry.keys()), 15)
        for key in registry.keys():
            with self.subTest(key=key):
                definition = registry.definition(key)
                self.assertEqual(registry.validate(key, definition.default), [])
                if definition.formatted:
                    registry.get(key).format(**{name: "x" for name in definition.placeholders})


class PromptApiTests(unittest.TestCase):
    """Runs against the real database with the model mocked."""

    KEY = "rule_explain"
    STRUCTURED_KEY = "rule_auto_mitre"

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_main.app)

    def setUp(self):
        patcher = mock.patch.object(app_main.Session, "get_session", staticmethod(
            lambda token: SimpleNamespace(
                analyst_id=1, analyst_name="Admin", email="admin@example.com",
                is_admin=(token == "admin-token"), must_change_password=False,
            ) if token in ("admin-token", "analyst-token") else None
        ))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._clear)
        app_main._prompt_tests_passed.clear()

    def _clear(self):
        for key in (self.KEY, self.STRUCTURED_KEY):
            registry.set_override(key, None)
        conn = app_main.db.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM ai_prompt_overrides WHERE prompt_key = ANY(%s)", ([self.KEY, self.STRUCTURED_KEY],))
            cursor.execute("DELETE FROM ai_prompt_versions WHERE prompt_key = ANY(%s)", ([self.KEY, self.STRUCTURED_KEY],))
            conn.commit()
        finally:
            app_main.db.return_connection(conn)

    def _call(self, method, path, token="admin-token", **kwargs):
        return self.client.request(
            method, path, cookies={"session_token": token, "csrf_token": "c"},
            headers={"X-CSRF-Token": "c"}, **kwargs)

    def _edited(self, key):
        return registry.definition(key).default + "\nKeep it under 100 words."

    def test_save_applies_immediately_persists_and_reset_restores_the_original(self):
        text = self._edited(self.KEY)

        saved = self._call("PUT", f"/api/ai/prompts/{self.KEY}", json={"text": text})
        self.assertEqual(saved.status_code, 200, saved.text)
        self.assertTrue(saved.json()["is_edited"])
        self.assertIn("Keep it under 100 words.", app_main.get_prompt(self.KEY))
        self.assertEqual(app_main.db.get_ai_prompt_overrides()[self.KEY]["prompt_text"], text)

        reset = self._call("POST", f"/api/ai/prompts/{self.KEY}/reset")
        self.assertEqual(reset.status_code, 200, reset.text)
        self.assertEqual(app_main.get_prompt(self.KEY), registry.definition(self.KEY).default)
        self.assertNotIn(self.KEY, app_main.db.get_ai_prompt_overrides())

        versions = self._call("GET", f"/api/ai/prompts/{self.KEY}/versions").json()["versions"]
        self.assertEqual([v["action"] for v in versions], ["reset", "save"])
        self.assertEqual(versions[1]["prompt_text"], text)

    def test_edit_that_drops_a_placeholder_is_rejected_and_nothing_changes(self):
        response = self._call("PUT", f"/api/ai/prompts/{self.KEY}", json={"text": "Explain the rule."})

        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("Missing placeholders", response.json()["detail"])
        self.assertIsNone(registry.override(self.KEY))

    def test_json_prompt_cannot_be_saved_until_a_test_of_that_text_passes(self):
        text = self._edited(self.STRUCTURED_KEY)
        path = f"/api/ai/prompts/{self.STRUCTURED_KEY}"
        self.assertEqual(self._call("PUT", path, json={"text": text}).status_code, 409)

        health = {"status": "connected", "provider_config": {"default_model": "m"}}

        def run_test(reply):
            with mock.patch.object(app_main.db, "get_ai_enabled", return_value=True), \
                 mock.patch.object(app_main.ollama, "health_check", mock.AsyncMock(return_value=health)), \
                 mock.patch.object(app_main.ollama, "chat", mock.AsyncMock(return_value={"message": {"content": reply}})):
                return self._call("POST", f"{path}/test", json={"text": text}).json()

        self.assertFalse(run_test("Here are the techniques: T1071")["passed"])
        self.assertEqual(self._call("PUT", path, json={"text": text}).status_code, 409)

        self.assertTrue(run_test('{"techniques": ["T1071"]}')["passed"])
        self.assertEqual(self._call("PUT", path, json={"text": text}).status_code, 200)
        self.assertEqual(self._call("PUT", path, json={"text": text + " More."}).status_code, 409)

    def test_non_admin_cannot_read_or_change_prompts(self):
        self.assertEqual(self._call("GET", "/api/ai/prompts", token="analyst-token").status_code, 403)
        self.assertEqual(
            self._call("PUT", f"/api/ai/prompts/{self.KEY}", token="analyst-token", json={"text": "x"}).status_code, 403)


if __name__ == "__main__":
    unittest.main()

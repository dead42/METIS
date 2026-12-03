"""AI stability: unknown states fail closed, errors reach the user, streams always terminate."""

import asyncio
import json
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ai_service
import llm_providers
import main as app_main
from database import DatabaseHandler


def _request():
    return SimpleNamespace(state=SimpleNamespace(request_id="t"), method="POST", url=SimpleNamespace(path="/api/ai/chat"))


async def _collect(async_iterable):
    return [chunk async for chunk in async_iterable]


class EnabledSettingTests(unittest.TestCase):
    def test_unreadable_setting_is_treated_as_off(self):
        handler = DatabaseHandler.__new__(DatabaseHandler)
        handler.get_connection = mock.Mock(side_effect=RuntimeError("db unavailable"))

        self.assertFalse(handler.get_ai_enabled())


class ErrorVisibilityTests(unittest.TestCase):
    def _handle(self, exc):
        response = asyncio.run(app_main.http_exception_handler(_request(), exc))
        return response.status_code, json.loads(response.body)["detail"]

    def test_deliberate_503_and_504_messages_reach_the_user(self):
        for status, message in ((503, "AI features are disabled."), (504, "AI response timed out.")):
            with self.subTest(status=status):
                self.assertEqual(self._handle(app_main.HTTPException(status, message)), (status, message))

    def test_unexpected_500_detail_stays_hidden(self):
        status, detail = self._handle(app_main.HTTPException(500, "psycopg2.OperationalError: host=10.0.0.5"))

        self.assertEqual(status, 500)
        self.assertNotIn("10.0.0.5", detail)


class ChatStreamTerminationTests(unittest.TestCase):
    def _events(self, generator):
        chunks = asyncio.run(_collect(app_main._persist_chat_stream(generator, None, 1)))
        return [chunk.split("\n", 1)[0] for chunk in chunks]

    def test_generator_failure_ends_with_an_error_event(self):
        async def failing():
            yield 'event: token\ndata: {"content": "partial"}\n\n'
            raise RuntimeError("provider socket closed")

        events = self._events(failing())

        self.assertEqual(events, ["event: token", "event: error"])

    def test_stream_that_ends_without_done_gets_an_error_event(self):
        async def truncated():
            yield 'event: token\ndata: {"content": "partial"}\n\n'

        self.assertEqual(self._events(truncated())[-1], "event: error")

    def test_completed_stream_is_left_alone(self):
        async def complete():
            yield 'event: token\ndata: {"content": "answer"}\n\n'
            yield 'event: done\ndata: {"tool_calls": []}\n\n'

        with mock.patch.object(app_main, "_save_ai_chat_turn"):
            self.assertEqual(self._events(complete()), ["event: token", "event: done"])


class ProviderRestoreTests(unittest.TestCase):
    def test_provider_down_at_startup_is_still_installed(self):
        manager = llm_providers.LLMProviderManager()
        down = mock.AsyncMock(return_value={"status": "error", "error": "connection refused"})

        with mock.patch.object(llm_providers.OpenAIProvider, "health_check", new=down):
            asyncio.run(manager.load_from_db({
                "provider": "openai", "base_url": "http://127.0.0.1:8080/v1", "default_model": "private-model",
            }))

        self.assertEqual(manager.get_config()["provider"], "openai")
        self.assertEqual(manager.get_config()["default_model"], "private-model")


class ProviderUrlTests(unittest.TestCase):
    def test_only_plain_http_urls_are_accepted(self):
        app_main._require_http_provider_url("http://10.0.0.8:8080/v1")
        app_main._require_http_provider_url("")
        for url in ("file:///etc/passwd", "ftp://host/v1", "https://user:secret@host/v1", "host:8080/v1"):
            with self.subTest(url=url):
                with self.assertRaises(app_main.HTTPException) as ctx:
                    app_main._require_http_provider_url(url)
                self.assertEqual(ctx.exception.status_code, 400)


class ModelOutputCleanupTests(unittest.TestCase):
    def test_reasoning_and_tool_markup_are_removed(self):
        raw = "<think>plan the answer</think>## Summary\nTwo hosts.<tool_call>{\"name\": \"x\"}</tool_call>"

        self.assertEqual(ai_service.clean_model_output(raw), "## Summary\nTwo hosts.")

    def test_unclosed_reasoning_block_is_dropped(self):
        self.assertEqual(ai_service.clean_model_output("Findings.\n<think>still reasoning"), "Findings.")


class UnreadableApiKeyTests(unittest.TestCase):
    """Runs against the real database, like the other provider-config tests."""

    @classmethod
    def setUpClass(cls):
        cls.db = DatabaseHandler(min_connections=1, max_connections=2)
        try:
            cls.db.return_connection(cls.db.get_connection())
        except Exception as exc:
            raise unittest.SkipTest(f"PostgreSQL is unavailable: {exc}") from exc

    def setUp(self):
        self._original = self.db.get_ai_provider_config()

    def tearDown(self):
        conn = self.db.get_connection()
        try:
            conn.cursor().execute("DELETE FROM ai_provider_config")
            conn.commit()
        finally:
            self.db.return_connection(conn)
        if self._original:
            self.db.save_ai_provider_config(
                provider=self._original.get("provider") or "",
                base_url=self._original.get("base_url") or "",
                api_key=self._original.get("api_key_encrypted") or "",
                default_model=self._original.get("default_model") or "",
                updated_by=self._original.get("updated_by"),
            )

    def test_ciphertext_that_no_longer_decrypts_is_not_used_as_the_key(self):
        self.db.save_ai_provider_config(
            provider="openai", base_url="http://127.0.0.1:8080/v1",
            api_key="sk-test-original", default_model="private-model",
        )

        with mock.patch("database.decrypt_token", return_value=None):
            restored = self.db.get_ai_provider_config()

        self.assertEqual(restored["api_key_encrypted"], "")
        self.assertTrue(restored["api_key_unreadable"])


if __name__ == "__main__":
    unittest.main()

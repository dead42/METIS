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
    def _rejected(self, url):
        with self.assertRaises(app_main.HTTPException) as ctx:
            app_main._require_http_provider_url(url)
        self.assertEqual(ctx.exception.status_code, 400)
        return ctx.exception.detail

    def test_only_plain_http_urls_are_accepted(self):
        app_main._require_http_provider_url("https://93.184.216.34/v1")
        app_main._require_http_provider_url("")
        for url in ("file:///etc/passwd", "ftp://host/v1", "https://user:secret@host/v1", "host:8080/v1"):
            with self.subTest(url=url):
                self._rejected(url)

    def test_internal_address_needs_an_approved_trusted_target(self):
        url = "http://10.0.0.8:8080/v1"
        with mock.patch.object(app_main.db, "list_trusted_data_source_targets", return_value=[]):
            self.assertIn("Trusted Connection Targets", self._rejected(url))

        approved = [{"id": 1, "target_kind": "cidr", "target_value": "10.0.0.0/24", "enabled": True}]
        with mock.patch.object(app_main.db, "list_trusted_data_source_targets", return_value=approved):
            app_main._require_http_provider_url(url)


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


class AIFollowUpEndpointTests(unittest.TestCase):
    """Runs against the real database with the model mocked."""

    @classmethod
    def setUpClass(cls):
        from fastapi.testclient import TestClient
        cls.client = TestClient(app_main.app)
        cls.inv_id = app_main.db.add_investigation(
            title="Follow-up endpoint case", description="Beaconing from 198.51.100.9", incident_type="Malware",
            severity="High", status="Closed", analyst="Case Owner",
        )
        app_main.db.add_comment(cls.inv_id, "Case Owner", "Host reimaged on request of IT.", comment_type="update")
        app_main.db.add_comment(cls.inv_id, "METIS AI", "Earlier AI briefing text", comment_type="ai_triage")

    @classmethod
    def tearDownClass(cls):
        app_main.db.delete_investigation(cls.inv_id)

    def setUp(self):
        patcher = mock.patch.object(app_main.Session, "get_session", staticmethod(
            lambda token: SimpleNamespace(
                analyst_id=1, analyst_name="Case Owner", email="owner@example.com",
                is_admin=False, must_change_password=False,
            ) if token == "test-token" else None
        ))
        patcher.start()
        self.addCleanup(patcher.stop)

    def _post(self, path):
        return self.client.post(
            path, json={},
            cookies={"session_token": "test-token", "csrf_token": "c"}, headers={"X-CSRF-Token": "c"},
        )

    def test_closing_summary_is_drafted_from_the_analyst_record_and_cleaned(self):
        health = {"status": "connected", "provider_config": {"default_model": "m"}}
        chat = mock.AsyncMock(return_value={"message": {"content": "<think>x</think>Closed after reimage."}})
        with mock.patch.object(app_main.db, "get_ai_enabled", return_value=True), \
             mock.patch.object(app_main.ollama, "health_check", mock.AsyncMock(return_value=health)), \
             mock.patch.object(app_main.ollama, "chat", chat):
            response = self._post(f"/api/investigations/{self.inv_id}/ai/closing-summary")

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["draft"], "Closed after reimage.")
        record = chat.await_args.kwargs["messages"][1]["content"]
        self.assertIn("Follow-up endpoint case", record)
        self.assertIn("Host reimaged on request of IT.", record)
        self.assertNotIn("Earlier AI briefing text", record)

    def test_triage_run_is_recorded_as_skipped_when_ai_is_off(self):
        with mock.patch.object(app_main.db, "get_ai_enabled", return_value=False):
            asyncio.run(app_main._ai_auto_triage_investigation(self.inv_id, {"email": "owner@example.com"}, True))

        job = next(j for j in app_main.db.list_ai_jobs(50) if j["investigation_id"] == self.inv_id)
        self.assertEqual((job["job_type"], job["status"]), ("briefing_refresh", "skipped"))

    def test_refresh_is_refused_while_a_briefing_is_already_running(self):
        job_id = app_main.db.start_ai_job("briefing_refresh", investigation_id=self.inv_id)
        self.addCleanup(app_main.db.finish_ai_job, job_id, "failed", "test cleanup")
        with mock.patch.object(app_main.db, "get_ai_enabled", return_value=True):
            response = self._post(f"/api/investigations/{self.inv_id}/ai/triage")

        self.assertEqual(response.status_code, 409, response.text)


class AIJobLogTests(unittest.TestCase):
    """Runs against the real database."""

    @classmethod
    def setUpClass(cls):
        cls.db = DatabaseHandler(min_connections=1, max_connections=2)
        try:
            cls.db.return_connection(cls.db.get_connection())
        except Exception as exc:
            raise unittest.SkipTest(f"PostgreSQL is unavailable: {exc}") from exc

    def test_job_is_running_until_finished_and_then_listed_with_its_outcome(self):
        inv_id = self.db.add_investigation(
            title="AI job log case", description="d", incident_type="Malware",
            severity="Low", status="Open", analyst="Job Tester",
        )
        self.addCleanup(self.db.delete_investigation, inv_id)

        job_id = self.db.start_ai_job("briefing_refresh", investigation_id=inv_id, triggered_by="t@example.com")
        self.assertTrue(self.db.has_running_ai_job("briefing_refresh", inv_id))

        self.db.finish_ai_job(job_id, "failed", "TimeoutError")

        self.assertFalse(self.db.has_running_ai_job("briefing_refresh", inv_id))
        job = next(j for j in self.db.list_ai_jobs(20) if j["id"] == job_id)
        self.assertEqual((job["status"], job["detail"], job["investigation_title"]), ("failed", "TimeoutError", "AI job log case"))


class RuleTuningCandidateTests(unittest.TestCase):
    """Runs against the real database."""

    @classmethod
    def setUpClass(cls):
        cls.db = DatabaseHandler(min_connections=1, max_connections=2)
        try:
            cls.db.return_connection(cls.db.get_connection())
        except Exception as exc:
            raise unittest.SkipTest(f"PostgreSQL is unavailable: {exc}") from exc

    def _rule_with_feedback(self, false_positives, true_positives):
        conn = self.db.get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO security_rules (name, rule_type, rule_content) VALUES (%s, 'sigma', 'title: t') RETURNING id",
                (f"tuning-test-{len(self._rule_ids)}-{id(self)}",),
            )
            rule_id = cursor.fetchone()[0]
            conn.commit()
        finally:
            self.db.return_connection(conn)
        self._rule_ids.append(rule_id)
        for event_type, count in (("false_positive", false_positives), ("true_positive", true_positives)):
            for _ in range(count):
                self.db.add_rule_feedback_event(rule_id, event_type, notes="n")
        return rule_id

    def setUp(self):
        self._rule_ids = []
        self.addCleanup(self._delete_rules)

    def _delete_rules(self):
        conn = self.db.get_connection()
        try:
            conn.cursor().execute("DELETE FROM security_rules WHERE id = ANY(%s)", (self._rule_ids,))
            conn.commit()
        finally:
            self.db.return_connection(conn)

    def test_only_rules_with_mostly_false_positive_feedback_qualify(self):
        noisy = self._rule_with_feedback(false_positives=3, true_positives=1)
        too_few = self._rule_with_feedback(false_positives=2, true_positives=0)
        mostly_true = self._rule_with_feedback(false_positives=3, true_positives=4)

        candidate_ids = {c["id"] for c in self.db.get_rule_tuning_candidates(limit=200)}

        self.assertIn(noisy, candidate_ids)
        self.assertNotIn(too_few, candidate_ids)
        self.assertNotIn(mostly_true, candidate_ids)


if __name__ == "__main__":
    unittest.main()

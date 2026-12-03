"""
Tests for Phase 3 dashboard AI expansion:

B2 - GET /api/dashboard/ai/campaign-clusters (direct get_campaign_clusters tool call)
B3 - GET /api/dashboard/ai/beaconing-candidates (direct get_beaconing_candidates tool call)
B4 - Executive summary scheduled digest: history endpoint, schedule config endpoints,
     and the scheduler job registration/storage helper.
"""

import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

import main as app_main  # noqa: E402


def _fake_session(is_admin=False):
    return SimpleNamespace(
        analyst_id=1,
        analyst_name="Analyst",
        email="analyst@example.com",
        is_admin=is_admin,
        must_change_password=False,
    )


class DashboardAIPanelsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_main.app)

    def setUp(self):
        self._orig_get_session = app_main.Session.get_session
        app_main.Session.get_session = staticmethod(
            lambda token: _fake_session() if token == "test-token" else None
        )

    def tearDown(self):
        app_main.Session.get_session = self._orig_get_session

    def _cookies(self):
        return {"session_token": "test-token", "csrf_token": "test-csrf"}

    # --- B2: campaign clusters ---

    def test_campaign_clusters_returns_expected_shape(self):
        clusters = [{
            "id": 1, "investigation_count": 2,
            "investigations": [{"id": 1, "title": "A", "severity": "High"}],
            "shared_tags": ["ransomware"], "shared_iocs_count": 3,
            "shared_systems": ["host1"], "severity_distribution": {"High": 2},
            "status_distribution": {"Open": 2}, "first_seen": "2026-01-01T00:00:00",
            "last_seen": "2026-01-02T00:00:00",
        }]
        with mock.patch.object(app_main.db, "get_campaign_clusters", return_value=clusters):
            resp = self.client.get("/api/dashboard/ai/campaign-clusters", cookies=self._cookies())
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertEqual(payload["total_clusters"], 1)
        self.assertEqual(len(payload["clusters"]), 1)
        self.assertIn("duration_ms", payload)

    def test_campaign_clusters_empty_no_signal(self):
        with mock.patch.object(app_main.db, "get_campaign_clusters", return_value=[]):
            resp = self.client.get("/api/dashboard/ai/campaign-clusters", cookies=self._cookies())
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertEqual(payload["clusters"], [])
        self.assertEqual(payload["total_clusters"], 0)

    def test_campaign_clusters_requires_auth(self):
        resp = self.client.get("/api/dashboard/ai/campaign-clusters")
        self.assertEqual(resp.status_code, 401)

    # --- B3: beaconing candidates ---

    def test_beaconing_candidates_returns_expected_shape(self):
        async def fake_execute(_self, tool_name, arguments, user_context=None):
            self.assertEqual(tool_name, "get_beaconing_candidates")
            import json
            return json.dumps({
                "scanned_ips": 2, "time_range": "7d", "min_confidence": 0.5,
                "candidate_count": 1,
                "candidates": [{
                    "source_ip": "10.0.0.5", "destination": "1.2.3.4",
                    "ports": [443], "confidence": 0.91, "active_hours": 6,
                    "duty_cycle": 0.4, "cov": 0.1,
                }],
            })
        with mock.patch.object(app_main.ToolExecutor, "execute", fake_execute):
            resp = self.client.get("/api/dashboard/ai/beaconing-candidates", cookies=self._cookies())
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertEqual(payload["candidate_count"], 1)
        self.assertEqual(len(payload["candidates"]), 1)
        self.assertIn("duration_ms", payload)

    def test_beaconing_candidates_empty_no_signal(self):
        async def fake_execute(_self, tool_name, arguments, user_context=None):
            import json
            return json.dumps({
                "scanned_ips": 5, "time_range": "7d", "min_confidence": 0.5,
                "candidate_count": 0, "candidates": [],
            })
        with mock.patch.object(app_main.ToolExecutor, "execute", fake_execute):
            resp = self.client.get("/api/dashboard/ai/beaconing-candidates", cookies=self._cookies())
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertEqual(payload["candidates"], [])
        self.assertEqual(payload["scanned_ips"], 5)

    def test_beaconing_candidates_no_es_sources_returns_503(self):
        async def fake_execute(_self, tool_name, arguments, user_context=None):
            import json
            return json.dumps({"error": "No Elasticsearch sources configured"})
        with mock.patch.object(app_main.ToolExecutor, "execute", fake_execute):
            resp = self.client.get("/api/dashboard/ai/beaconing-candidates", cookies=self._cookies())
        self.assertEqual(resp.status_code, 503)

    def test_beaconing_candidates_invalid_time_range_rejected(self):
        resp = self.client.get(
            "/api/dashboard/ai/beaconing-candidates?time_range=99d", cookies=self._cookies()
        )
        self.assertEqual(resp.status_code, 400)

    def test_beaconing_candidates_requires_auth(self):
        resp = self.client.get("/api/dashboard/ai/beaconing-candidates")
        self.assertEqual(resp.status_code, 401)


class ExecutiveSummaryDigestHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app_main.app)

    def setUp(self):
        self._orig_get_session = app_main.Session.get_session
        app_main.Session.get_session = staticmethod(
            lambda token: _fake_session(is_admin="admin" in token) if token else None
        )

    def tearDown(self):
        app_main.Session.get_session = self._orig_get_session

    def _cookies(self, admin=False):
        return {"session_token": "admin-token" if admin else "test-token", "csrf_token": "test-csrf"}

    def _csrf_headers(self):
        return {"X-CSRF-Token": "test-csrf"}

    def test_history_endpoint_returns_stored_digests(self):
        rows = [{
            "id": 1, "days": 1, "time_range": "Last 24 Hours", "model": "qwen3:14b",
            "summary": "...", "duration_ms": 1200, "triggered_by": "scheduled",
            "created_at": "2026-08-20T00:00:00",
        }]
        with mock.patch.object(app_main.db, "get_executive_summary_history", return_value=rows):
            resp = self.client.get("/api/ai/executive-summary/history", cookies=self._cookies())
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["history"][0]["triggered_by"], "scheduled")

    def test_history_endpoint_empty_no_digests_yet(self):
        with mock.patch.object(app_main.db, "get_executive_summary_history", return_value=[]):
            resp = self.client.get("/api/ai/executive-summary/history", cookies=self._cookies())
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"history": [], "count": 0})

    def test_history_requires_auth(self):
        resp = self.client.get("/api/ai/executive-summary/history")
        self.assertEqual(resp.status_code, 401)

    def test_get_schedule_returns_current_settings(self):
        settings = {
            "ai_digest_schedule_enabled": "true",
            "ai_digest_schedule_frequency": "weekly",
            "ai_digest_schedule_days": "7",
        }
        with mock.patch.object(app_main.db, "get_platform_setting", side_effect=lambda k, d=None: settings.get(k, d)):
            resp = self.client.get("/api/ai/executive-summary/schedule", cookies=self._cookies())
        self.assertEqual(resp.status_code, 200)
        payload = resp.json()
        self.assertEqual(payload, {"enabled": True, "frequency": "weekly", "days": 7})

    def test_put_schedule_requires_admin(self):
        resp = self.client.put(
            "/api/ai/executive-summary/schedule",
            json={"enabled": True, "frequency": "daily", "days": 1},
            cookies=self._cookies(admin=False),
            headers=self._csrf_headers(),
        )
        self.assertEqual(resp.status_code, 403)

    def test_put_schedule_persists_settings_as_admin(self):
        calls = []
        with mock.patch.object(app_main.db, "set_platform_setting", side_effect=lambda k, v, updated_by=None: calls.append((k, v))):
            resp = self.client.put(
                "/api/ai/executive-summary/schedule",
                json={"enabled": True, "frequency": "weekly", "days": 30},
                cookies=self._cookies(admin=True),
                headers=self._csrf_headers(),
            )
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"enabled": True, "frequency": "weekly", "days": 30})
        keys = dict(calls)
        self.assertEqual(keys["ai_digest_schedule_enabled"], "true")
        self.assertEqual(keys["ai_digest_schedule_frequency"], "weekly")
        self.assertEqual(keys["ai_digest_schedule_days"], "30")

    def test_put_schedule_rejects_invalid_frequency(self):
        resp = self.client.put(
            "/api/ai/executive-summary/schedule",
            json={"enabled": True, "frequency": "monthly", "days": 1},
            cookies=self._cookies(admin=True),
            headers=self._csrf_headers(),
        )
        self.assertEqual(resp.status_code, 400)

    def test_put_schedule_rejects_invalid_days(self):
        resp = self.client.put(
            "/api/ai/executive-summary/schedule",
            json={"enabled": True, "frequency": "daily", "days": 3},
            cookies=self._cookies(admin=True),
            headers=self._csrf_headers(),
        )
        self.assertEqual(resp.status_code, 400)


class ScheduledDigestJobTests(unittest.IsolatedAsyncioTestCase):
    """B4: the scheduler-invoked digest generator persists to history."""

    async def test_run_scheduled_digest_saves_history_on_success(self):
        health = {
            "status": "connected",
            "models": [{"name": "qwen3:14b"}],
            "provider_config": {"default_model": "qwen3:14b"},
        }
        report = {
            "summary": "Report body", "time_range": "Last 24 Hours",
            "days": 1, "model": "qwen3:14b", "duration_ms": 500,
            "generated_at": "2026-08-20T00:00:00",
        }
        saved = {}

        def fake_save(**kwargs):
            saved.update(kwargs)
            return 1

        fake_db = mock.Mock()
        fake_db.save_executive_summary_history = fake_save

        with mock.patch.object(app_main.ollama, "health_check", mock.AsyncMock(return_value=health)), \
             mock.patch.object(app_main, "_generate_executive_summary_report", mock.AsyncMock(return_value=report)):
            await app_main._run_scheduled_executive_summary_digest(fake_db, 1)

        self.assertEqual(saved["days"], 1)
        self.assertEqual(saved["model"], "qwen3:14b")
        self.assertEqual(saved["summary"], "Report body")
        self.assertEqual(saved["triggered_by"], "scheduled")

    async def test_run_scheduled_digest_skips_when_ai_unavailable(self):
        fake_db = mock.Mock()
        with mock.patch.object(app_main.ollama, "health_check", mock.AsyncMock(return_value={"status": "disconnected"})):
            await app_main._run_scheduled_executive_summary_digest(fake_db, 1)
        fake_db.save_executive_summary_history.assert_not_called()


class SchedulerDigestJobRegistrationTests(unittest.IsolatedAsyncioTestCase):
    """B4: the hourly due-check job in scheduler.py."""

    async def test_job_skips_when_schedule_disabled(self):
        import scheduler

        fake_db = mock.Mock()
        fake_db.get_platform_setting.side_effect = lambda k, d=None: {
            "ai_digest_schedule_enabled": "false",
        }.get(k, d)

        await scheduler._job_generate_scheduled_digest(fake_db)
        fake_db.get_executive_summary_history.assert_not_called()

    async def test_job_runs_when_due(self):
        import scheduler

        fake_db = mock.Mock()
        fake_db.get_platform_setting.side_effect = lambda k, d=None: {
            "ai_digest_schedule_enabled": "true",
            "ai_digest_schedule_frequency": "daily",
            "ai_digest_schedule_days": "1",
        }.get(k, d)
        fake_db.get_executive_summary_history.return_value = []  # never run before -> due

        fake_main = mock.Mock()
        fake_main._run_scheduled_executive_summary_digest = mock.AsyncMock()

        with mock.patch.dict(sys.modules, {"main": fake_main}):
            await scheduler._job_generate_scheduled_digest(fake_db)

        fake_main._run_scheduled_executive_summary_digest.assert_awaited_once_with(fake_db, 1)

    async def test_job_skips_when_not_yet_due(self):
        import scheduler
        from datetime import datetime, timezone

        fake_db = mock.Mock()
        fake_db.get_platform_setting.side_effect = lambda k, d=None: {
            "ai_digest_schedule_enabled": "true",
            "ai_digest_schedule_frequency": "daily",
            "ai_digest_schedule_days": "1",
        }.get(k, d)
        fake_db.get_executive_summary_history.return_value = [
            {"created_at": datetime.now(timezone.utc)}
        ]

        fake_main = mock.Mock()
        fake_main._run_scheduled_executive_summary_digest = mock.AsyncMock()

        with mock.patch.dict(sys.modules, {"main": fake_main}):
            await scheduler._job_generate_scheduled_digest(fake_db)

        fake_main._run_scheduled_executive_summary_digest.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()

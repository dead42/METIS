import asyncio
import json
import pathlib
import sys
import unittest
from datetime import datetime
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from integration_health_service import IntegrationHealthService, _ProbeBatch, build_integration_health_router


class Cursor:
    def __init__(self, rows):
        self.rows = rows
        self.params = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def execute(self, sql, params):
        self.params = params

    def fetchall(self):
        return self.rows


class Database:
    def __init__(self, rows):
        self.cur = Cursor(rows)
        self.conn = mock.Mock()
        self.conn.cursor.return_value = self.cur

    def get_connection(self):
        return self.conn

    def return_connection(self, conn):
        pass


class HealthTests(unittest.TestCase):
    def test_pagination_redaction_and_unknown(self):
        rows = [dict(id=i, name=str(i), type="elasticsearch", enabled=True,
                     last_tested_at=None, last_test_status="untested",
                     capabilities=["ai_tools"], connection_config={"password": "do-not-return"})
                for i in (1, 2)]
        db = Database(rows)
        result = IntegrationHealthService(db).list("data_source", limit=1)
        self.assertEqual(result["next_after_id"], 1)
        self.assertEqual(db.cur.params, (0, 2))
        item = result["items"][0]
        self.assertEqual(item["health"], "unknown")
        self.assertEqual(item["freshness"], "unknown")
        self.assertIsNone(item["last_success_at"])
        self.assertEqual(item["linked_consumers"][0]["capability"], "ai_tools")
        self.assertNotIn("do-not-return", str(result))
        db.conn.rollback.assert_called_once()

    def test_webhook_failure_details(self):
        row = dict(id=1, name="hook", type="webhook", enabled=True, events=["created"],
                   last_triggered_at=datetime(2025, 1, 1), last_failure_at=datetime(2025, 2, 1),
                   failure_count=10, last_failure_kind="http_error", last_failure_status=503)
        item = IntegrationHealthService(Database([row])).list("webhook")["items"][0]
        self.assertEqual(item["health"], "failed")
        self.assertTrue(item["delivery_paused"])
        self.assertEqual(item["last_failure_status"], 503)

    def test_passive_freshness_requires_matching_source_incarnation(self):
        created = datetime(2025, 1, 1)
        row = dict(id=1, name="source", type="elasticsearch", enabled=True,
                   created_at=created, last_test_status="untested", capabilities=[],
                   passive_health={"enabled": True, "active": True, "stale_after_minutes": 60,
                                   "now": "2025-02-01T02:00:00+00:00",
                                   "entry": {"identity": created.isoformat(),
                                             "first_observed_at": "2025-02-01T00:00:00+00:00",
                                             "last_outcome": "unknown"}})
        item = IntegrationHealthService(Database([row])).list("data_source")["items"][0]
        self.assertEqual(item["linked_consumers"][0]["freshness"], "stale")
        self.assertEqual(item["linked_consumers"][0]["health"], "unknown")
        row["passive_health"]["entry"]["identity"] = "old incarnation"
        item = IntegrationHealthService(Database([row])).list("data_source")["items"][0]
        self.assertEqual(item["linked_consumers"], [])

    def test_admin_dependency_and_limits(self):
        def deny():
            raise HTTPException(403)
        app = FastAPI()
        app.include_router(build_integration_health_router(Database([]), deny))
        client = TestClient(app)
        self.assertEqual(client.get("/api/admin/integration-health?kind=webhook").status_code, 403)
        app.dependency_overrides[deny] = lambda: None
        self.assertEqual(client.get("/api/admin/integration-health?kind=webhook&limit=101").status_code, 422)
        self.assertEqual(client.get("/api/admin/integration-health?kind=unknown").status_code, 422)

    def test_query_errors_are_logged_and_return_failure(self):
        db = Database([])
        db.get_connection = mock.Mock(side_effect=RuntimeError("sensitive details"))
        app = FastAPI()
        app.include_router(build_integration_health_router(db, lambda: None))
        with self.assertLogs("integration_health_service", level="ERROR") as logs:
            response = TestClient(app).get("/api/admin/integration-health?kind=webhook")
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.json(), {"detail": "Integration health unavailable"})
        self.assertIn("Integration health query failed", logs.output[0])
        self.assertNotIn("sensitive details", logs.output[0])


class WorkerTests(unittest.IsolatedAsyncioTestCase):
    async def test_opt_in_and_explicit_enabled_sources_only(self):
        row = {"id": 1, "source_type": "elasticsearch", "created_at": None, "updated_at": None}
        db = Database([row])
        probe = mock.AsyncMock(return_value={"ok": True})
        source = SimpleNamespace(is_configured=True, source_type="elasticsearch", test_connection=probe)
        manager = SimpleNamespace(get_source=lambda source_id: source)
        worker = _ProbeBatch(db, manager, [1, 2])
        await worker.run_once()
        probe.assert_not_awaited()
        worker.enabled = True
        await worker.run_once()
        probe.assert_awaited_once()
        self.assertEqual(worker.results[1]["health"], "healthy")
        self.assertNotIn(2, worker.results)

    async def test_timeout_unknown_and_limits(self):
        async def slow():
            await asyncio.sleep(10)
        row = {"id": 1, "source_type": "elasticsearch", "created_at": None, "updated_at": None}
        source = SimpleNamespace(is_configured=True, source_type="elasticsearch", test_connection=slow)
        worker = _ProbeBatch(Database([row]), SimpleNamespace(get_source=lambda _: source),
                                         [1], enabled=True, timeout_seconds=1)
        await worker.run_once()
        self.assertEqual(worker.results[1]["health"], "failed")
        self.assertIsNone(worker.results[1]["last_success_at"])
        with self.assertRaises(ValueError):
            _ProbeBatch(Database([]), None, list(range(1, 12)), enabled=True)
        with self.assertRaises(ValueError):
            _ProbeBatch(Database([]), None, [1], interval_seconds=1)

    async def test_exact_schema_baseline_change_and_failed_recovery(self):
        class Response:
            data = {"logs-1": {"mappings": {"ip": {"mapping": {"ip": {"type": "ip"}}}}}}
            headers = {}
            def __init__(self):
                self.bad = False
            async def __aenter__(self):
                return self
            async def __aexit__(self, *args):
                pass
            def raise_for_status(self):
                pass
            async def aiter_raw(self, chunk_size):
                yield b"x" * 131073 if self.bad else json.dumps(self.data).encode()
        response = Response()
        client = mock.Mock()
        client.stream.return_value = response
        probe = mock.AsyncMock(return_value={"ok": True})
        source = SimpleNamespace(is_configured=True, source_type="elasticsearch",
                                 test_connection=probe, _get_client=lambda: client)
        row = {"id": 1, "source_type": "elasticsearch", "created_at": None, "updated_at": None}
        worker = _ProbeBatch(Database([row]), SimpleNamespace(get_source=lambda _: source),
                                         [1], enabled=True, schema_targets={1: ("logs-1", "ip")})
        await worker.run_once()
        self.assertEqual(worker.results[1]["schema_check"]["status"], "baseline")
        response.bad = True
        await worker.run_once()
        self.assertEqual(worker.results[1]["schema_check"]["status"], "unknown")
        response.bad = False
        response.data = {"logs-1": {"mappings": {"ip": {"mapping": {"ip": {"type": "keyword"}}}}}}
        await worker.run_once()
        self.assertEqual(worker.results[1]["schema_check"]["status"], "changed")
        self.assertEqual(client.stream.call_args.args[1], "/logs-1/_mapping/field/ip")
        with self.assertRaises(ValueError):
            _ProbeBatch(Database([]), None, [1], schema_targets={1: ("*", "ip")})

import pathlib
import sys
import unittest
import copy
from datetime import datetime
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from integration_health_schedule import Schedule, _adapter_matches, build_integration_health_schedule_router, run_coordinated_probe_job


class ScheduleTests(unittest.TestCase):
    def test_adapter_must_match_the_persisted_target(self):
        from data_sources_service import ElasticsearchDataSource, normalize_connection_config
        config = {"host": "synthetic.example.invalid"}
        source = ElasticsearchDataSource(1, "synthetic", {}, {}, [])
        source._configured = True
        source.connection_config = normalize_connection_config("elasticsearch", config)
        source.connection_config["_trusted_target_provider"] = lambda: []
        self.assertTrue(_adapter_matches(source, {"connection_config": config}))
        source.connection_config["host"] = "different.example.invalid"
        self.assertFalse(_adapter_matches(source, {"connection_config": config}))

    def test_selection_bounds_and_admin_gate(self):
        for value in ({"enabled": True, "selections": []},
                      {"selections": [{"source_id": 1, "index": "*", "field": "ip"}]},
                      {"selections": [{"source_id": 1}, {"source_id": 1}]},
                      {"selections": [{"source_id": n} for n in range(1, 12)]}):
            with self.assertRaises(ValueError):
                Schedule(**value)
        def deny():
            raise HTTPException(403)
        app = FastAPI()
        app.include_router(build_integration_health_schedule_router(None, deny))
        client = TestClient(app)
        self.assertEqual(client.get("/schedule").status_code, 403)
        self.assertEqual(client.put("/schedule", json={}).status_code, 403)

    def test_disabled_configuration_persists_and_audit_failure_rolls_back(self):
        stamp = datetime(2026, 1, 1)
        conn = mock.Mock()
        conn.cursor.return_value = mock.MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [
            {"status": "idle", "selections": [], "results": {}},
            {"enabled": False, "selections": []},
        ]
        cur.fetchall.return_value = [{"id": 1, "created_at": stamp, "updated_at": stamp}]
        def execute(sql, *args):
            if "INSERT INTO audit_log" in sql:
                raise RuntimeError("audit failure")
        cur.execute.side_effect = execute
        db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
        session = SimpleNamespace(analyst_id=1, analyst_name="Admin", email="admin@example.invalid")
        app = FastAPI()
        app.include_router(build_integration_health_schedule_router(db, lambda: session))
        response = TestClient(app).put("/schedule", json={"selections": [{"source_id": 1}]})
        self.assertEqual(response.status_code, 500)
        conn.rollback.assert_called_once()
        conn.commit.assert_not_called()

    def test_disabled_configuration_commits_with_identity_and_audit(self):
        stamp = datetime(2026, 1, 1)
        conn = mock.Mock()
        conn.cursor.return_value = mock.MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [
            {"status": "idle", "selections": [], "results": {}},
            {"enabled": False, "selections": []},
        ]
        cur.fetchall.return_value = [{"id": 1, "created_at": stamp, "updated_at": stamp}]
        db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
        session = SimpleNamespace(analyst_id=1, analyst_name="Admin", email="admin@example.invalid")
        app = FastAPI()
        app.include_router(build_integration_health_schedule_router(db, lambda: session))
        response = TestClient(app).put("/schedule", json={"selections": [{"source_id": 1}]})
        self.assertEqual(response.status_code, 200)
        update = next(c for c in cur.execute.call_args_list if "UPDATE integration_health_schedule" in c.args[0])
        self.assertEqual(update.args[1][3].adapted[0]["created_at"], stamp.isoformat())
        self.assertTrue(any("INSERT INTO audit_log" in c.args[0] for c in cur.execute.call_args_list))
        conn.commit.assert_called_once()

    def test_enable_is_audited_and_scheduled(self):
        stamp = datetime(2026, 1, 1)
        conn = mock.Mock()
        conn.cursor.return_value = mock.MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        cur.fetchone.side_effect = [
            {"status": "idle", "selections": [], "results": {}},
            {"enabled": True, "selections": []},
        ]
        cur.fetchall.return_value = [{"id": 1, "created_at": stamp, "updated_at": stamp}]
        db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
        session = SimpleNamespace(analyst_id=1, analyst_name="Admin", email="admin@example.invalid")
        app = FastAPI()
        app.include_router(build_integration_health_schedule_router(db, lambda: session))
        response = TestClient(app).put("/schedule", json={"enabled": True, "selections": [{"source_id": 1}]})
        self.assertEqual(response.status_code, 200)
        conn.commit.assert_called_once()


class Cursor:
    def __init__(self, state):
        self.state, self.result, self.rowcount = state, None, 1

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def execute(self, sql, args=None):
        schedule = self.state["schedule"]
        if sql == "SELECT 1" and self.state.get("watcher_failure"):
            raise RuntimeError("lock connection lost")
        if "pg_try_advisory_lock" in sql:
            self.result = (self.state["lock"],)
        elif "SELECT *, (next_run_at" in sql:
            self.result = copy.deepcopy(schedule)
        elif "SET status='running'" in sql:
            schedule["status"] = "running"
            if schedule["due"]:
                schedule["due"] = False
        elif "FROM external_data_sources" in sql:
            self.result = self.state["sources"]
        elif "SET results=%s" in sql:
            schedule["results"] = args[0].adapted
        elif "SET status=%s" in sql:
            schedule["status"] = args[0]

    def fetchone(self):
        return self.result

    def fetchall(self):
        return self.result


class Connection:
    def __init__(self, state):
        self.state = state

    def cursor(self, **kwargs):
        return Cursor(self.state)

    def commit(self):
        pass

    def close(self):
        pass


def state(enabled=True):
    stamp = datetime(2026, 1, 1)
    return {"lock": True, "sources": [{"id": 1, "created_at": stamp, "updated_at": stamp,
                                       "connection_config": {}}],
            "schedule": {"enabled": enabled, "status": "idle", "due": True if enabled else None,
                         "interval_seconds": 900, "timeout_seconds": 5, "results": {},
                         "selections": [{"source_id": 1, "index": "logs-1", "field": "ip",
                                         "created_at": stamp.isoformat(), "updated_at": stamp.isoformat()}]}}


class CoordinatedProbeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.data = state()
        self.db = SimpleNamespace(get_db_config=lambda: {})
        self.selected = SimpleNamespace(test_connection=mock.AsyncMock(return_value={"ok": True}))
        self.other = SimpleNamespace(test_connection=mock.AsyncMock(return_value={"ok": True}))
        self.manager = SimpleNamespace(sources={1: self.selected, 2: self.other})
        self.conn_patch = mock.patch("integration_health_schedule.psycopg2.connect",
                                    side_effect=lambda **_: Connection(self.data))
        self.adapter_patch = mock.patch("integration_health_schedule._adapter_matches", return_value=True)
        self.schema_patch = mock.patch("integration_health_service._ProbeBatch._schema_fingerprint",
                                      new=mock.AsyncMock(side_effect=["baseline", "changed"]))
        for patch in (self.conn_patch, self.adapter_patch, self.schema_patch):
            patch.start()
            self.addCleanup(patch.stop)

    async def legacy(self, manager):
        for source in manager.sources.values():
            await source.test_connection()

    async def test_one_probe_per_source_and_persistent_schema_baseline(self):
        outcome = await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(outcome["status"], "completed")
        self.selected.test_connection.assert_awaited_once()
        self.other.test_connection.assert_awaited_once()
        result = self.data["schedule"]["results"]["1"]
        self.assertEqual(result["schema_check"]["status"], "baseline")
        self.assertEqual(result["_schema_baseline"], "baseline")
        await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(self.selected.test_connection.await_count, 2)
        self.assertEqual(self.schema_patch.new.await_count, 1)
        self.data["schedule"]["due"] = True
        await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(self.data["schedule"]["results"]["1"]["schema_check"]["status"], "changed")

    async def test_interrupted_run_blocks_selected_checks_after_restart(self):
        async def fail(_):
            raise RuntimeError("interrupted")
        with self.assertRaises(RuntimeError):
            await run_coordinated_probe_job(self.db, self.manager, fail)
        self.assertEqual(self.data["schedule"]["status"], "running")
        self.selected.test_connection.reset_mock()
        outcome = await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(outcome["status"], "recovery_required")
        self.selected.test_connection.assert_not_awaited()
        self.other.test_connection.assert_awaited_once()
        self.assertEqual(self.data["schedule"]["status"], "running")

    async def test_disabled_and_lock_contention(self):
        self.data["schedule"]["enabled"] = False
        self.data["schedule"]["due"] = None
        self.data["lock"] = False
        self.assertEqual((await run_coordinated_probe_job(self.db, self.manager, self.legacy))["status"], "locked")
        self.selected.test_connection.assert_not_awaited()
        self.data["lock"] = True
        await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.selected.test_connection.assert_awaited_once()
        self.other.test_connection.assert_awaited_once()
        self.assertEqual(self.data["schedule"]["results"], {})

    async def test_changed_source_is_unknown_and_not_probed(self):
        self.data["sources"][0]["updated_at"] = datetime(2026, 2, 1)
        outcome = await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(outcome["status"], "partial")
        self.assertEqual(self.data["schedule"]["results"]["1"]["health"], "unknown")
        self.selected.test_connection.assert_not_awaited()
        self.other.test_connection.assert_awaited_once()

    async def test_schema_failure_preserves_baseline_for_next_run(self):
        self.schema_patch.new.side_effect = ["baseline", RuntimeError("unavailable"), "different"]
        await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.data["schedule"]["due"] = True
        outcome = await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(outcome["status"], "partial")
        self.assertEqual(self.data["schedule"]["results"]["1"]["_schema_baseline"], "baseline")
        self.assertEqual(self.data["schedule"]["results"]["1"]["schema_check"]["status"], "unknown")
        self.data["schedule"]["due"] = True
        await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(self.data["schedule"]["results"]["1"]["schema_check"]["status"], "changed")

    async def test_lost_lock_cancels_probe_and_keeps_recovery_barrier(self):
        self.data["watcher_failure"] = True
        async def slow():
            import asyncio
            await asyncio.sleep(30)
        self.selected.test_connection = mock.AsyncMock(side_effect=slow)
        with self.assertRaises(RuntimeError):
            await run_coordinated_probe_job(self.db, self.manager, self.legacy)
        self.assertEqual(self.data["schedule"]["status"], "running")
        self.assertEqual(self.data["schedule"]["results"], {})

    async def test_existing_job_uses_coordinator(self):
        import scheduler
        with mock.patch("integration_health_schedule.run_coordinated_probe_job",
                        new=mock.AsyncMock(return_value={"status": "completed"})) as run:
            await scheduler._job_coordinated_data_source_health(self.db, self.manager)
        run.assert_awaited_once_with(self.db, self.manager, scheduler._job_probe_data_sources)

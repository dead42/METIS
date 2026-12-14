"""Worker tests. Database cases require an explicitly supplied disposable DB."""
import asyncio
import json
import os
import pathlib
import sys
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

import psycopg2
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import ipam_discovery_service
import ipam_passive_schedule_worker as worker
from ipam_passive_schedule_routes import build_ipam_passive_schedule_router
import scheduler


class ClassificationTests(unittest.TestCase):
    def test_error_and_partial_results(self):
        tracker = SimpleNamespace(write_attempts=0)
        self.assertEqual(worker._classify({"error": "no sources"}, tracker)[0], "failed")
        summary = {"discovered": 0, "enriched": 0, "sources": 1}
        for field in ("source_errors", "unavailable_sources", "agent_errors", "enrichment_errors", "truncations"):
            self.assertEqual(worker._classify({**summary, field: ["problem"]}, tracker)[0], "partial")
        tracker.write_attempts = 1
        self.assertEqual(worker._classify({"error": "write failed"}, tracker)[0], "partial")
        self.assertEqual(worker._classify(summary, tracker)[0], "completed")
        with self.assertRaises(ValueError):
            worker._classify({}, tracker)

    def test_scheduler_registers_passive_poll_independent_of_active_scan(self):
        class FakeScheduler:
            running = False
            def __init__(self, **kwargs):
                self.jobs = {}
            def add_job(self, func, **kwargs):
                self.jobs[kwargs["id"]] = (func, kwargs)
            def start(self):
                self.running = True
        with patch.object(scheduler, "_scheduler", None), patch.object(scheduler, "AsyncIOScheduler", FakeScheduler):
            sched = scheduler.start_scheduler(object(), object(), None)
            self.assertIn("ipam_passive_discovery", sched.jobs)
            self.assertNotIn("active_scan_scheduler", sched.jobs)
            self.assertEqual(sched.jobs["ipam_passive_discovery"][1]["max_instances"], 1)


@unittest.skipUnless(os.getenv("METIS_PASSIVE_TEST_DSN"), "Requires explicit disposable PostgreSQL DSN")
class WorkerDatabaseTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.dsn = os.environ["METIS_PASSIVE_TEST_DSN"]
        self.schema = "passive_test_" + uuid.uuid4().hex
        self.admin = psycopg2.connect(self.dsn)
        self.admin.autocommit = True
        with self.admin.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{self.schema}"')
            cur.execute(f'SET search_path TO "{self.schema}"')
            cur.execute((pathlib.Path(__file__).resolve().parents[1] /
                         "migrations/0010_ipam_passive_schedule.sql").read_text())
            cur.execute((pathlib.Path(__file__).resolve().parents[1] /
                         "migrations/0013_ipam_passive_health.sql").read_text())
            cur.execute((pathlib.Path(__file__).resolve().parents[1] /
                         "migrations/0016_ipam_passive_approved_scopes.sql").read_text())
            cur.execute("""CREATE TABLE analyst_profiles
                        (id integer PRIMARY KEY, is_active boolean, is_admin boolean);
                        CREATE TABLE user_notifications
                        (user_id integer, notification_type text, title text, message text,
                         data jsonb, link text);
                        CREATE TABLE audit_log
                        (action text, category text, actor_id integer, actor_name text,
                         actor_email text, details jsonb);
                        CREATE TABLE external_data_sources
                        (id integer PRIMARY KEY, name text, created_at timestamp,
                         enabled boolean, source_type text);
                        INSERT INTO external_data_sources VALUES
                        (1, 'synthetic', CURRENT_TIMESTAMP, true, 'elasticsearch'),
                        (2, 'two', CURRENT_TIMESTAMP, true, 'elasticsearch');
                        INSERT INTO analyst_profiles VALUES (1, true, true), (2, true, false),
                        (3, false, true)""")
        self.manager = SimpleNamespace(get_es_sources=lambda: [
            SimpleNamespace(source_id=1, name="synthetic")])
        self.db = SimpleNamespace(
            get_db_config=lambda: {"dsn": self.dsn, "options": f"-c search_path={self.schema}"},
            upsert_ipam_discovery=lambda **kwargs: 42,
            upsert_ipam_device_candidate=lambda **kwargs: 43,
        )

    def tearDown(self):
        with self.admin.cursor() as cur:
            cur.execute(f'DROP SCHEMA "{self.schema}" CASCADE')
        self.admin.close()

    def sql(self, sql, params=()):
        with self.admin.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall() if cur.description else None

    def enable_due(self):
        created_at = self.sql("SELECT created_at FROM external_data_sources WHERE id=1")[0][0]
        scopes = [{"source_id": 1, "source_created_at": created_at.isoformat(),
                   "cidrs": ["192.0.2.0/24"]}]
        self.sql("""INSERT INTO ipam_passive_schedule
            (id, enabled, interval_minutes, time_range, scan_level, next_run_at, approved_scopes)
            VALUES (1, true, 15, '7d', 'balanced', CURRENT_TIMESTAMP - interval '100 days', %s)""",
                 (json.dumps(scopes),))

    def history(self):
        return self.sql("SELECT id, status, result, error FROM ipam_passive_schedule_runs ORDER BY id")

    def test_scope_approval_persists_with_authenticated_actor_audit(self):
        db = SimpleNamespace(
            get_connection=lambda: psycopg2.connect(
                self.dsn, options=f"-c search_path={self.schema}"),
            return_connection=lambda conn: conn.close(),
        )
        session = SimpleNamespace(
            analyst_id=7, analyst_name="Synthetic admin", email="admin@example.test")
        app = FastAPI()
        app.include_router(build_ipam_passive_schedule_router(db, lambda: session))
        response = TestClient(app).put(
            "/api/admin/ipam/passive-schedule/scopes",
            json={"sources": [{"source_id": 1, "cidrs": ["192.0.2.7/24"]}]},
        )
        self.assertEqual(response.status_code, 200)
        saved = self.sql("SELECT approved_scopes FROM ipam_passive_schedule WHERE id=1")[0][0]
        self.assertEqual(saved[0]["source_id"], 1)
        self.assertEqual(saved[0]["cidrs"], ["192.0.2.0/24"])
        audit = self.sql("""SELECT actor_id, actor_name, actor_email FROM audit_log
                            WHERE action='set_ipam_passive_scopes'""")
        self.assertEqual(audit, [(7, "Synthetic admin", "admin@example.test")])

    async def test_disabled_missing_and_not_due_never_call_discovery(self):
        async def should_not_run(*args, **kwargs):
            self.fail("discovery ran without a due opt-in")
        with patch.object(ipam_discovery_service, "run_discovery", should_not_run):
            await worker.run_due_passive_discovery(self.db, self.manager)
            self.sql("""INSERT INTO ipam_passive_schedule
                (id, enabled, interval_minutes, time_range, scan_level, next_run_at)
                VALUES (1, false, 15, '7d', 'balanced', CURRENT_TIMESTAMP - interval '1 minute')""")
            await worker.run_due_passive_discovery(self.db, self.manager)
            self.sql("UPDATE ipam_passive_schedule SET enabled=true, next_run_at=CURRENT_TIMESTAMP + interval '1 hour'")
            await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history(), [])

    async def test_missing_approved_scopes_fail_without_calling_discovery(self):
        self.enable_due()
        self.sql("UPDATE ipam_passive_schedule SET approved_scopes='[]'::jsonb")
        async def must_not_run(*args, **kwargs):
            self.fail("discovery ran without administrator-approved source/CIDR scopes")
        with patch.object(ipam_discovery_service, "run_discovery", must_not_run):
            outcome = await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(outcome["status"], "failed")
        self.assertIn("No current administrator-approved", self.history()[0][3])

    async def test_one_invalid_approval_prevents_all_collection(self):
        self.enable_due()
        created_at = self.sql("SELECT created_at FROM external_data_sources WHERE id=2")[0][0]
        scopes = self.sql("SELECT approved_scopes FROM ipam_passive_schedule WHERE id=1")[0][0]
        scopes.append({"source_id": 2, "source_created_at": created_at.isoformat(),
                       "cidrs": ["198.51.100.0/24"]})
        self.sql("UPDATE ipam_passive_schedule SET approved_scopes=%s", (json.dumps(scopes),))
        self.sql("UPDATE external_data_sources SET enabled=false WHERE id=2")
        async def must_not_run(*args, **kwargs):
            self.fail("discovery ran with an invalid approved source")
        with patch.object(ipam_discovery_service, "run_discovery", must_not_run):
            outcome = await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(outcome["status"], "failed")
        self.assertIn("changed identity: 2", self.history()[0][3])
        self.assertEqual(self.history()[0][2]["confirmed_writes"], 0)

    async def test_competing_workers_and_bounded_advance(self):
        self.enable_due()
        entered, release = asyncio.Event(), asyncio.Event()
        calls = []
        async def discover(manager, db, **kwargs):
            calls.append(kwargs)
            entered.set()
            await release.wait()
            return {"discovered": 0, "enriched": 0, "sources": 1}
        with patch.object(ipam_discovery_service, "run_discovery", discover):
            first = asyncio.create_task(worker.run_due_passive_discovery(self.db, self.manager))
            await asyncio.wait_for(entered.wait(), 5)
            self.assertEqual(self.history()[0][1], "running")
            self.assertIsNone(await worker.run_due_passive_discovery(self.db, self.manager))
            release.set()
            outcome = await first
        self.assertEqual(outcome["status"], "completed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0], {
            "time_range": "7d", "scan_level": "balanced",
            "scope_by_source": {1: ["192.0.2.0/24"]},
        })
        self.assertEqual(self.history()[0][1], "completed")
        settings = self.sql("SELECT settings FROM ipam_passive_schedule_runs WHERE id=1")[0][0]
        self.assertEqual(settings["approved_scopes"], [
            {"source_id": 1, "cidrs": ["192.0.2.0/24"]}
        ])
        seconds = self.sql("SELECT EXTRACT(EPOCH FROM (next_run_at - CURRENT_TIMESTAMP)) FROM ipam_passive_schedule")[0][0]
        self.assertTrue(850 < seconds <= 900)

    async def test_partial_and_failed_diagnostics(self):
        self.enable_due()
        async def partial(manager, db, **kwargs):
            db.upsert_ipam_discovery(ip_address="192.0.2.1")
            return {"discovered": 1, "enriched": 1, "sources": 1, "agent_errors": [{"error": "synthetic"}]}
        with patch.object(ipam_discovery_service, "run_discovery", partial):
            self.assertEqual((await worker.run_due_passive_discovery(self.db, self.manager))["status"], "partial")
        row = self.history()[0]
        self.assertEqual(row[2]["confirmed_writes"], 1)
        self.assertTrue(row[2]["agent_errors"])
        self.sql("UPDATE ipam_passive_schedule SET next_run_at=CURRENT_TIMESTAMP")
        async def failed(manager, db, **kwargs):
            return {"error": "No sources"}
        with patch.object(ipam_discovery_service, "run_discovery", failed):
            self.assertEqual((await worker.run_due_passive_discovery(self.db, self.manager))["status"], "failed")
        self.assertEqual(self.history()[1][3], "No sources")

    async def test_write_exception_is_partial_and_not_rolled_back(self):
        self.enable_due()
        def fail_write(**kwargs):
            raise RuntimeError("synthetic write failure")
        self.db.upsert_ipam_discovery = fail_write
        async def discover(manager, db, **kwargs):
            db.upsert_ipam_discovery(ip_address="192.0.2.2")
        with patch.object(ipam_discovery_service, "run_discovery", discover):
            self.assertEqual((await worker.run_due_passive_discovery(self.db, self.manager))["status"], "partial")
        row = self.history()[0]
        self.assertEqual(row[2]["write_attempts"], 1)
        self.assertIn("synthetic write failure", row[3])

    async def test_real_discovery_partial_write_persists_with_history(self):
        self.enable_due()
        self.sql("CREATE TABLE synthetic_discoveries (ip text)")
        self.db.get_ipam_host_locations = lambda: {}
        self.db.get_discovery_location_mappings = lambda: []
        self.db.get_all_ipam_networks = lambda: []
        self.db.get_ipam_host_location_counts = lambda: {}
        self.db.get_ipam_discoveries = lambda **kwargs: {"entries": [], "total": 0}
        def persist(**kwargs):
            if kwargs["ip_address"] == "192.0.2.2":
                return None
            self.sql("INSERT INTO synthetic_discoveries (ip) VALUES (%s)", (kwargs["ip_address"],))
            return 1
        self.db.upsert_ipam_discovery = persist

        class Source:
            source_id = 1
            name = "synthetic"
            async def test_connection(self):
                return {"ok": True}

        class Agent:
            name = "synthetic"
            async def discover(self, source, **kwargs):
                return [{"ip_address": "192.0.2.1", "times_seen": 2},
                        {"ip_address": "192.0.2.2", "times_seen": 1}]

        manager = SimpleNamespace(get_es_sources=lambda: [Source()])
        with patch.object(ipam_discovery_service, "NetworkConnectionsAgent", return_value=Agent()):
            result = await worker.run_due_passive_discovery(self.db, manager)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(self.sql("SELECT ip FROM synthetic_discoveries"), [("192.0.2.1",)])
        self.assertEqual(self.history()[0][2]["confirmed_writes"], 1)

    async def test_recovery_only_while_lock_held_even_if_disabled(self):
        self.sql("INSERT INTO ipam_passive_schedule_runs (status, settings) VALUES ('running', '{}')")
        lock = psycopg2.connect(self.dsn, options=f"-c search_path={self.schema}")
        try:
            with lock.cursor() as cur:
                cur.execute("SELECT pg_advisory_lock(%s, %s)", (worker._LOCK_CLASS, worker._LOCK_JOB))
            lock.commit()
            await worker.run_due_passive_discovery(self.db, self.manager)
            self.assertEqual(self.history()[0][1], "running")
        finally:
            lock.close()
        await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history()[0][1], "interrupted")
        self.assertIn("may have committed", self.history()[0][3])

    async def test_cancelled_run_is_interrupted(self):
        self.enable_due()
        entered = asyncio.Event()
        async def discover(manager, db, **kwargs):
            db.upsert_ipam_discovery(ip_address="192.0.2.3")
            entered.set()
            await asyncio.Event().wait()
        with patch.object(ipam_discovery_service, "run_discovery", discover):
            task = asyncio.create_task(worker.run_due_passive_discovery(self.db, self.manager))
            await asyncio.wait_for(entered.wait(), 5)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        row = self.history()[0]
        self.assertEqual(row[1], "interrupted")
        self.assertEqual(row[2]["confirmed_writes"], 1)

    async def test_claim_failure_rolls_back_due_and_does_not_run(self):
        self.enable_due()
        self.sql("ALTER TABLE ipam_passive_schedule_runs ADD CONSTRAINT force_failure CHECK (false) NOT VALID")
        async def unexpected(*args, **kwargs):
            self.fail("discovery must not run when claim cannot be committed")
        with patch.object(ipam_discovery_service, "run_discovery", unexpected):
            with self.assertRaises(psycopg2.Error):
                await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history(), [])
        self.assertTrue(self.sql("SELECT next_run_at < CURRENT_TIMESTAMP FROM ipam_passive_schedule")[0][0])

    async def test_outcome_write_failure_propagates_and_is_recovered(self):
        self.enable_due()
        async def discover(manager, db, **kwargs):
            self.sql("ALTER TABLE ipam_passive_schedule_runs ADD CONSTRAINT force_failure CHECK (false) NOT VALID")
            return {"discovered": 0, "enriched": 0, "sources": 1}
        with patch.object(ipam_discovery_service, "run_discovery", discover):
            with self.assertRaises(psycopg2.Error):
                await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history()[0][1], "running")
        self.sql("ALTER TABLE ipam_passive_schedule_runs DROP CONSTRAINT force_failure")
        await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history()[0][1], "interrupted")

    async def test_lost_lock_session_cancels_discovery_and_recovers(self):
        self.enable_due()
        appname = "passive_worker_" + uuid.uuid4().hex
        self.db.get_db_config = lambda: {"dsn": self.dsn,
                                         "options": f"-c search_path={self.schema}",
                                         "application_name": appname}
        entered, cancelled = asyncio.Event(), asyncio.Event()
        async def discover(manager, db, **kwargs):
            entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
        with patch.object(ipam_discovery_service, "run_discovery", discover):
            task = asyncio.create_task(worker.run_due_passive_discovery(self.db, self.manager))
            await asyncio.wait_for(entered.wait(), 5)
            self.sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name=%s", (appname,))
            with self.assertRaises(psycopg2.Error):
                await asyncio.wait_for(task, 5)
        self.assertTrue(cancelled.is_set())
        self.assertEqual(self.history()[0][1], "running")
        await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history()[0][1], "interrupted")

    def health(self):
        return self.sql("SELECT health_state FROM ipam_passive_schedule WHERE id=1")[0][0]

    def alerts(self):
        return self.sql("SELECT user_id, data->>'kind', data->>'source_id' FROM user_notifications ORDER BY ctid")

    async def test_partial_and_fatal_keep_success_honest_and_deduplicate(self):
        self.enable_due()
        self.manager.get_es_sources = lambda: [
            SimpleNamespace(source_id=1, name="one"), SimpleNamespace(source_id=2, name="two")]
        created_at = self.sql("SELECT created_at FROM external_data_sources WHERE id=2")[0][0]
        scopes = [
            {"source_id": 1,
             "source_created_at": self.sql("SELECT created_at FROM external_data_sources WHERE id=1")[0][0].isoformat(),
             "cidrs": ["192.0.2.0/24"]},
            {"source_id": 2, "source_created_at": created_at.isoformat(),
             "cidrs": ["198.51.100.0/24"]},
        ]
        self.sql("UPDATE ipam_passive_schedule SET approved_scopes=%s", (json.dumps(scopes),))
        async def clean(*args, **kwargs):
            return {"discovered": 0, "enriched": 0, "sources": 2}
        async def partial(*args, **kwargs):
            return {"discovered": 0, "enriched": 0, "sources": 2,
                    "agent_errors": [{"source_id": 1, "error": "synthetic"}]}
        async def fatal(*args, **kwargs):
            raise RuntimeError("synthetic fatal error")
        async def run(fn):
            self.sql("UPDATE ipam_passive_schedule SET next_run_at=CURRENT_TIMESTAMP")
            with patch.object(ipam_discovery_service, "run_discovery", fn):
                return await worker.run_due_passive_discovery(self.db, self.manager)
        await run(clean)
        before = self.health()["sources"]
        await run(partial)
        after = self.health()["sources"]
        self.assertEqual(after["1"]["last_outcome"], "failed")
        self.assertEqual(after["2"]["last_outcome"], "unknown")
        self.assertEqual(after["1"]["last_success_at"], before["1"]["last_success_at"])
        self.assertEqual(after["2"]["last_success_at"], before["2"]["last_success_at"])
        self.assertIsNotNone(after["1"]["last_failure_at"])
        await run(partial)
        await run(fatal)
        fatal_state = self.health()["sources"]
        self.assertEqual(fatal_state["1"]["last_outcome"], "unknown")
        self.assertEqual(fatal_state["2"]["last_outcome"], "unknown")
        self.assertEqual(fatal_state["1"]["last_success_at"], before["1"]["last_success_at"])
        await run(fatal)
        self.assertEqual(self.alerts(), [(1, "source_failed", "1"), (1, "run_failed", None)])
        await run(clean)
        await run(partial)
        self.assertEqual(self.alerts()[-1], (1, "source_failed", "1"))
        self.assertEqual(len(self.alerts()), 3)

    async def test_no_success_stale_and_recovery(self):
        self.enable_due()
        self.sql("UPDATE ipam_passive_schedule SET next_run_at=CURRENT_TIMESTAMP + interval '1 day', stale_after_minutes=15")
        await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertNotIn("last_success_at", self.health()["sources"]["1"])
        self.assertEqual(self.alerts(), [])
        self.sql("""UPDATE ipam_passive_schedule SET health_state =
                 jsonb_set(health_state, '{sources,1,first_observed_at}',
                 to_jsonb((CURRENT_TIMESTAMP - interval '16 minutes')::text))""")
        await worker.run_due_passive_discovery(self.db, self.manager)
        await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.alerts(), [(1, "source_stale", "1")])
        self.sql("UPDATE ipam_passive_schedule SET next_run_at=CURRENT_TIMESTAMP")
        async def clean(*args, **kwargs):
            return {"discovered": 0, "enriched": 0, "sources": 1}
        with patch.object(ipam_discovery_service, "run_discovery", clean):
            await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertIsNotNone(self.health()["sources"]["1"]["last_success_at"])
        self.assertFalse(self.health()["sources"]["1"]["stale_alerted"])

    async def test_notification_failure_rolls_back_run_and_health(self):
        self.enable_due()
        self.sql("ALTER TABLE user_notifications ADD CONSTRAINT force_failure CHECK (false) NOT VALID")
        async def failed(*args, **kwargs):
            return {"error": "synthetic", "sources": 1,
                    "source_errors": [{"source_id": 1, "error": "synthetic"}]}
        with patch.object(ipam_discovery_service, "run_discovery", failed):
            with self.assertRaises(psycopg2.Error):
                await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history()[0][1], "running")
        self.assertEqual(self.health(), {})
        self.assertEqual(self.alerts(), [])

    async def test_health_api_threshold_and_stale_without_success(self):
        self.enable_due()
        self.sql("UPDATE ipam_passive_schedule SET next_run_at=CURRENT_TIMESTAMP + interval '1 day'")
        await worker.run_due_passive_discovery(self.db, self.manager)
        db = SimpleNamespace(
            get_connection=lambda: psycopg2.connect(self.dsn, options=f"-c search_path={self.schema}"),
            return_connection=lambda conn: conn.close())
        session = SimpleNamespace(analyst_id=1, analyst_name="Admin", email="admin@example.test")
        app = FastAPI()
        app.include_router(build_ipam_passive_schedule_router(db, lambda: session))
        client = TestClient(app)
        url = "/api/admin/ipam/passive-schedule/health"
        response = client.put(url, json={"stale_after_minutes": 15})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"stale_after_minutes": 15})
        self.assertEqual(self.sql("SELECT enabled, interval_minutes, time_range FROM ipam_passive_schedule"),
                         [(True, 15, "7d")])
        self.assertEqual(self.sql("SELECT action, actor_id FROM audit_log"), [("set_ipam_passive_health", 1)])
        self.sql("""UPDATE ipam_passive_schedule SET health_state =
                 jsonb_set(health_state, '{sources,1,first_observed_at}',
                 to_jsonb((CURRENT_TIMESTAMP - interval '16 minutes')::text))""")
        response = client.get(url)
        self.assertEqual(response.status_code, 200)
        source = response.json()["sources"][0]
        self.assertEqual(source["last_outcome"], "unknown")
        self.assertIsNone(source["last_success_at"])
        self.assertIsNone(source["last_failure_at"])
        self.assertTrue(source["stale"])

    async def test_health_configuration_without_schedule_remains_opt_in(self):
        db = SimpleNamespace(
            get_connection=lambda: psycopg2.connect(self.dsn, options=f"-c search_path={self.schema}"),
            return_connection=lambda conn: conn.close())
        session = SimpleNamespace(analyst_id=1, analyst_name="Admin", email="admin@example.test")
        app = FastAPI()
        app.include_router(build_ipam_passive_schedule_router(db, lambda: session))
        client = TestClient(app)
        response = client.put("/api/admin/ipam/passive-schedule/health",
                              json={"stale_after_minutes": 60})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.sql("SELECT enabled, next_run_at, stale_after_minutes FROM ipam_passive_schedule"),
                         [(False, None, 60)])
        await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.history(), [])
        self.assertEqual(self.alerts(), [])

    async def test_real_agent_error_followed_by_fatal_write_is_unknown(self):
        self.enable_due()
        self.db.get_ipam_host_locations = lambda: {}
        self.db.get_discovery_location_mappings = lambda: []
        self.db.upsert_ipam_discovery = lambda **kwargs: None
        class Source:
            source_id, name = 1, "synthetic"
            async def test_connection(self):
                return {"ok": True}
        class ScopedAgent:
            name = "network_connections"

            async def discover(self, source, **kwargs):
                result = ipam_discovery_service.DiscoveryResults()
                result.errors.append({"error": "agent failure"})
                result.append({"ip_address": "192.0.2.1"})
                return result
        manager = SimpleNamespace(get_es_sources=lambda: [Source()])
        with patch.object(ipam_discovery_service, "NetworkConnectionsAgent", return_value=ScopedAgent()):
            result = await worker.run_due_passive_discovery(self.db, manager)
        self.assertEqual(result["status"], "partial")
        source = self.health()["sources"]["1"]
        self.assertEqual(source["last_outcome"], "unknown")
        self.assertNotIn("last_success_at", source)
        self.assertNotIn("last_failure_at", source)
        self.assertEqual(self.alerts(), [(1, "run_failed", None)])

    async def test_replaced_source_never_inherits_a_previous_success(self):
        self.enable_due()
        async def clean(*args, **kwargs):
            return {"discovered": 0, "enriched": 0, "sources": 1}
        with patch.object(ipam_discovery_service, "run_discovery", clean):
            await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertIn("last_success_at", self.health()["sources"]["1"])
        self.sql("""UPDATE external_data_sources SET created_at=created_at + interval '1 day',
                 name='replacement' WHERE id=1""")
        await worker.run_due_passive_discovery(self.db, self.manager)
        source = self.health()["sources"]["1"]
        self.assertEqual(source["source_name"], "replacement")
        self.assertNotIn("last_success_at", source)
        self.assertNotIn("last_failure_at", source)

    async def test_source_replaced_while_running_is_unknown(self):
        self.enable_due()
        async def replaced(*args, **kwargs):
            self.sql("""UPDATE external_data_sources SET created_at=created_at + interval '1 day'
                     WHERE id=1""")
            return {"discovered": 0, "enriched": 0, "sources": 1}
        with patch.object(ipam_discovery_service, "run_discovery", replaced):
            await worker.run_due_passive_discovery(self.db, self.manager)
        source = self.health()["sources"]["1"]
        self.assertEqual(source["last_outcome"], "unknown")
        self.assertNotIn("last_success_at", source)

    async def test_missing_source_incarnation_cannot_be_reported_successful(self):
        self.enable_due()
        self.sql("UPDATE external_data_sources SET created_at=NULL WHERE id=1")
        async def clean(*args, **kwargs):
            return {"discovered": 0, "enriched": 0, "sources": 1}
        with patch.object(ipam_discovery_service, "run_discovery", clean):
            await worker.run_due_passive_discovery(self.db, self.manager)
        source = self.health()["sources"]["1"]
        self.assertIsNone(source["identity"])
        self.assertEqual(source["last_outcome"], "unknown")
        self.assertNotIn("last_success_at", source)

    async def test_unidentifiable_agent_error_alerts_globally_without_guessing(self):
        self.enable_due()
        self.sql("UPDATE external_data_sources SET created_at=NULL WHERE id=1")
        async def partial(*args, **kwargs):
            return {"discovered": 0, "enriched": 0, "sources": 1,
                    "agent_errors": [{"source_id": 1, "error": "synthetic"}]}
        with patch.object(ipam_discovery_service, "run_discovery", partial):
            await worker.run_due_passive_discovery(self.db, self.manager)
            self.sql("UPDATE ipam_passive_schedule SET next_run_at=CURRENT_TIMESTAMP")
            await worker.run_due_passive_discovery(self.db, self.manager)
        self.assertEqual(self.alerts(), [(1, "run_failed", None)])
        self.assertEqual(self.health()["sources"]["1"]["last_outcome"], "unknown")


if __name__ == "__main__":
    unittest.main()

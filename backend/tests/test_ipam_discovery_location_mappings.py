"""Mapping API and optional disposable-PostgreSQL regression tests."""
import os
import asyncio
import json
import pathlib
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import psycopg2
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from database import DatabaseHandler
from ipam_discovery_location_routes import build_discovery_location_router
import ipam_discovery_service as discovery
import ipam_passive_schedule_worker as worker
from db_management import DatabaseManager


URL = "/api/admin/ipam/discovery-location-mappings"
ADMIN = SimpleNamespace(analyst_id=7, analyst_name="Admin", email="admin@example.test")


class APIValidationTests(unittest.TestCase):
    def setUp(self):
        self.db = SimpleNamespace(get_discovery_location_mappings=lambda: [])
        self.app = FastAPI()
        self.dependency = lambda: ADMIN
        self.app.include_router(build_discovery_location_router(self.db, self.dependency))
        self.client = TestClient(self.app)

    def test_admin_required_for_all_methods(self):
        def deny():
            raise HTTPException(403, "Admin required")
        self.app.dependency_overrides[self.dependency] = deny
        self.assertEqual(self.client.get(URL).status_code, 403)
        self.assertEqual(self.client.post(URL, json={"data_source_id": 1, "subnet": "192.0.2.0/24", "network_location": "A"}).status_code, 403)
        self.assertEqual(self.client.delete(URL + "/1").status_code, 403)

    def test_invalid_inputs(self):
        good = {"data_source_id": 1, "subnet": "192.0.2.0/24", "network_location": "A"}
        for change in ({"subnet": "192.0.2.3/24"}, {"subnet": "192.0.2.1"},
                       {"subnet": "invalid"}, {"network_location": "  "},
                       {"data_source_id": "1"}, {"extra": True}):
            with self.subTest(change=change):
                self.assertEqual(self.client.post(URL, json={**good, **change}).status_code, 422)
        self.assertEqual(self.client.get(URL).json(), {"mappings": []})


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_TEST_DSN"), "requires disposable PostgreSQL DSN")
class PostgreSQLMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = os.environ["METIS_DISPOSABLE_TEST_DSN"]
        conn = psycopg2.connect(cls.dsn)
        with conn, conn.cursor() as cur:
            cur.execute("""CREATE TABLE external_data_sources (
                    id serial PRIMARY KEY, source_type text NOT NULL, name text NOT NULL,
                    created_at timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    enabled boolean NOT NULL DEFAULT true);
                CREATE TABLE ipam_locations (id serial PRIMARY KEY, name text NOT NULL UNIQUE);
                CREATE TABLE ipam_entries (network text, network_location text);
                CREATE TABLE analyst_profiles (id integer PRIMARY KEY, is_active boolean, is_admin boolean);
                CREATE TABLE user_notifications (user_id integer, notification_type text, title text,
                                                 message text, data jsonb, link text);
                CREATE TABLE audit_log (id serial PRIMARY KEY, action text, category text, actor_id int,
                                        actor_name text, actor_email text, details jsonb);
                CREATE TABLE ipam_discoveries (
                    id serial PRIMARY KEY, ip_address text NOT NULL, data_source_id int,
                    data_source_name text, first_seen timestamp, last_seen timestamp,
                    times_seen int DEFAULT 1, suggested_fields jsonb DEFAULT '{}',
                    enrichment jsonb DEFAULT '{}', status text DEFAULT 'pending',
                    accepted_by text, accepted_at timestamp, dismissed_by text,
                    dismissed_at timestamp, dismiss_reason text, updated_at timestamp DEFAULT now(),
                    UNIQUE(ip_address, data_source_id));
                INSERT INTO external_data_sources (source_type, name)
                    VALUES ('elasticsearch', 'synthetic'), ('postgresql', 'other');
                INSERT INTO ipam_locations (name) VALUES ('A'), ('B');""")
            migration = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "0011_ipam_discovery_location_mappings.sql"
            cur.execute(migration.read_text(encoding="utf-8"))
            migration = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "0010_ipam_passive_schedule.sql"
            cur.execute(migration.read_text(encoding="utf-8"))
            migration = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "0012_ipam_discovery_mapping_lock.sql"
            cur.execute(migration.read_text(encoding="utf-8"))
            migration = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "0013_ipam_passive_health.sql"
            cur.execute(migration.read_text(encoding="utf-8"))
            migration = pathlib.Path(__file__).resolve().parents[1] / "migrations" / "0016_ipam_passive_approved_scopes.sql"
            cur.execute(migration.read_text(encoding="utf-8"))
        conn.close()
        cls.db = DatabaseHandler.__new__(DatabaseHandler)
        cls.db.get_connection = lambda: psycopg2.connect(cls.dsn)
        cls.db.return_connection = lambda conn: conn.close()
        cls.db.get_db_config = lambda: {"dsn": cls.dsn}
        app = FastAPI()
        app.include_router(build_discovery_location_router(cls.db, lambda: ADMIN))
        cls.client = TestClient(app)

    def discovery_by_ip(self, address):
        with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT id FROM ipam_discoveries WHERE ip_address = %s", (address,))
            row = cur.fetchone()
        return self.db.get_ipam_discovery_by_id(row[0]) if row else None

    def test_api_crud_and_audit(self):
        body = {"data_source_id": 1, "subnet": "192.0.2.0/24", "network_location": "A"}
        self.assertEqual(self.client.post(URL, json={**body, "data_source_id": 999}).status_code, 422)
        self.assertEqual(self.client.post(URL, json={**body, "data_source_id": 2}).status_code, 422)
        self.assertEqual(self.client.post(URL, json={**body, "network_location": "missing"}).status_code, 422)
        response = self.client.post(URL, json=body)
        self.assertEqual(response.status_code, 200, response.text)
        mapping = response.json()
        self.assertEqual({k: mapping[k] for k in body}, body)
        self.assertEqual(self.client.post(URL, json=body).status_code, 409)
        self.assertEqual(self.client.post(URL, json={**body, "network_location": "B"}).status_code, 200)
        self.assertEqual(len(self.client.get(URL).json()["mappings"]), 2)
        self.assertEqual(self.client.delete(URL + f"/{mapping['id']}").json(), {"deleted": True})
        self.assertEqual(self.client.delete(URL + f"/{mapping['id']}").status_code, 404)
        with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("SELECT actor_id, count(*) FROM audit_log GROUP BY actor_id")
            self.assertEqual(cur.fetchall(), [(7, 3)])

    def test_accepted_location_changes_reopen_and_clear_suggestion(self):
        db = self.db
        args = dict(ip_address="192.0.2.25", data_source_id=1, data_source_name="synthetic")
        did = db.upsert_ipam_discovery(**args, location_status="mapped", network_location="A",
                                       suggested_fields={"network_location": "A"})
        self.assertTrue(db.update_discovery_status(did, "accepted", analyst_name="Analyst", accepted_network_location="A"))
        db.upsert_ipam_discovery(**args, location_status="mapped", network_location="A",
                                 suggested_fields={"network_location": "A"})
        self.assertEqual(db.get_ipam_discovery_by_id(did)["status"], "accepted")
        db.upsert_ipam_discovery(**args, location_status="ambiguous", network_location=None)
        row = db.get_ipam_discovery_by_id(did)
        self.assertEqual((row["status"], row["location_status"], row["network_location"]),
                         ("pending", "ambiguous", None))
        self.assertNotIn("network_location", row["suggested_fields"])
        self.assertTrue(db.update_discovery_status(did, "accepted", analyst_name="Analyst", accepted_network_location="B"))
        db.upsert_ipam_discovery(**args, location_status="mapped", network_location="A",
                                 suggested_fields={"network_location": "A"})
        self.assertEqual(db.get_ipam_discovery_by_id(did)["status"], "pending")

    def test_audit_failure_rolls_back_mapping(self):
        did = self.db.upsert_ipam_discovery(
            ip_address="198.51.100.5", data_source_id=1, data_source_name="synthetic",
            location_status="mapped", network_location="A",
            suggested_fields={"network_location": "A"})
        with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""CREATE FUNCTION reject_mapping_audit() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'synthetic audit failure'; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_mapping_audit BEFORE INSERT ON audit_log
                FOR EACH ROW EXECUTE FUNCTION reject_mapping_audit()""")
        try:
            body = {"data_source_id": 1, "subnet": "198.51.100.0/24", "network_location": "A"}
            self.assertEqual(self.client.post(URL, json=body).status_code, 500)
            self.assertFalse(any(m["subnet"] == body["subnet"]
                                 for m in self.client.get(URL).json()["mappings"]))
            self.assertEqual(self.db.get_ipam_discovery_by_id(did)["location_status"], "mapped")
        finally:
            with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
                cur.execute("DROP TRIGGER reject_mapping_audit ON audit_log; DROP FUNCTION reject_mapping_audit()")

    def test_mapping_change_invalidates_affected_suggestions(self):
        args = dict(ip_address="203.0.113.5", data_source_id=1, data_source_name="synthetic",
                    location_status="mapped", network_location="A",
                    suggested_fields={"network_location": "A"})
        did = self.db.upsert_ipam_discovery(**args)
        self.assertTrue(self.db.update_discovery_status(did, "accepted", analyst_name="Analyst",
                                                        accepted_network_location="A"))
        body = {"data_source_id": 1, "subnet": "203.0.113.0/24", "network_location": "B"}
        response = self.client.post(URL, json=body)
        self.assertEqual(response.status_code, 200, response.text)
        row = self.db.get_ipam_discovery_by_id(did)
        self.assertEqual((row["status"], row["location_status"], row["network_location"]),
                         ("pending", "unverified", None))
        self.assertNotIn("network_location", row["suggested_fields"])

    def test_manual_scan_rejects_mapping_deletion_until_suppression_finishes(self):
        async def scenario():
            body = {"data_source_id": 1, "subnet": "10.10.0.0/24", "network_location": "A"}
            mapping = self.client.post(URL, json=body).json()
            with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
                cur.execute("INSERT INTO ipam_entries VALUES ('10.10.0.5', 'A')")
            entered, release = asyncio.Event(), asyncio.Event()

            class Source:
                source_id, name = 1, "synthetic"
                async def test_connection(self):
                    return {"ok": True}

            class Agent:
                name = "synthetic"
                async def discover(self, source, **kwargs):
                    entered.set()
                    await release.wait()
                    return [{"ip_address": "10.10.0.5"}]

            manager = SimpleNamespace(get_es_sources=lambda: [Source()])
            with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]), \
                 patch.object(discovery, "ENRICHMENT_AGENTS", []):
                task = asyncio.create_task(discovery.run_discovery(manager, self.db))
                await asyncio.wait_for(entered.wait(), 5)
                self.assertEqual(self.client.delete(URL + f"/{mapping['id']}").status_code, 409)
                # The database trigger also protects non-route changes.
                with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
                    with self.assertRaises(psycopg2.errors.LockNotAvailable):
                        cur.execute("DELETE FROM ipam_discovery_location_mappings WHERE id=%s", (mapping["id"],))
                    conn.rollback()
                release.set()
                result = await asyncio.wait_for(task, 5)
            self.assertEqual(result["inventory_reconciliation"]["suppressed_observations"], 1)
            self.assertEqual(self.client.delete(URL + f"/{mapping['id']}").status_code, 200)

        asyncio.run(scenario())

    def test_scheduled_scan_rejects_ambiguous_change_then_invalidates_persisted_suggestion(self):
        async def scenario():
            body = {"data_source_id": 1, "subnet": "10.20.0.0/24", "network_location": "A"}
            self.assertEqual(self.client.post(URL, json=body).status_code, 200)
            with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
                cur.execute("SELECT created_at FROM external_data_sources WHERE id=1")
                created_at = cur.fetchone()[0]
                scopes = [{"source_id": 1, "source_created_at": created_at.isoformat(),
                           "cidrs": ["10.20.0.0/24"]}]
                cur.execute("""INSERT INTO ipam_passive_schedule
                    (id, enabled, interval_minutes, time_range, scan_level, next_run_at, approved_scopes)
                    VALUES (1, true, 15, '7d', 'balanced', CURRENT_TIMESTAMP, %s)""", (json.dumps(scopes),))
            entered, release = asyncio.Event(), asyncio.Event()

            class Source:
                source_id, name = 1, "synthetic"
                async def test_connection(self):
                    return {"ok": True}

            class Agent:
                name = "synthetic"
                async def discover(self, source, **kwargs):
                    entered.set()
                    await release.wait()
                    return [{"ip_address": "10.20.0.5"}]

            manager = SimpleNamespace(get_es_sources=lambda: [Source()])
            with patch.object(discovery, "NetworkConnectionsAgent", return_value=Agent()):
                task = asyncio.create_task(worker.run_due_passive_discovery(self.db, manager))
                await asyncio.wait_for(entered.wait(), 5)
                self.assertEqual(self.client.post(URL, json={**body, "network_location": "B"}).status_code, 409)
                release.set()
                result = await asyncio.wait_for(task, 5)
            self.assertEqual(result["status"], "completed")
            row = self.discovery_by_ip("10.20.0.5")
            self.assertEqual(row["suggested_fields"]["network_location"], "A")
            self.assertEqual(self.client.post(URL, json={**body, "network_location": "B"}).status_code, 200)
            row = self.discovery_by_ip("10.20.0.5")
            self.assertEqual(row["location_status"], "unverified")
            self.assertNotIn("network_location", row["suggested_fields"])

        asyncio.run(scenario())

    def test_lost_guard_rejects_stale_write_after_mapping_change(self):
        body = {"data_source_id": 1, "subnet": "10.30.0.0/24", "network_location": "A"}
        mapping = self.client.post(URL, json=body).json()
        snapshot = discovery.mapping_snapshot(self.db.get_discovery_location_mappings())
        self.assertEqual(self.client.delete(URL + f"/{mapping['id']}").status_code, 200)
        result = self.db.upsert_ipam_discovery(
            ip_address="10.30.0.5", data_source_id=1, data_source_name="synthetic",
            location_status="mapped", network_location="A",
            suggested_fields={"network_location": "A"}, expected_location_mappings=snapshot)
        self.assertIsNone(result)
        self.assertIsNone(self.discovery_by_ip("10.30.0.5"))

    def test_import_cannot_bypass_guard_by_disabling_triggers(self):
        guard = discovery.DiscoveryMappingGuard(self.db)
        try:
            config = psycopg2.extensions.parse_dsn(self.dsn)
            config["database"] = config.pop("dbname")
            manager = DatabaseManager(config)
            for mode in ("merge", "replace"):
                ok, message, _ = manager.import_database(b"", mode=mode)
                self.assertFalse(ok)
                self.assertIn("retry", message)
        finally:
            guard.close()

    def test_lost_guard_fails_inflight_scan_even_for_suppressed_observation(self):
        async def scenario():
            body = {"data_source_id": 1, "subnet": "10.40.0.0/24", "network_location": "A"}
            mapping = self.client.post(URL, json=body).json()
            with psycopg2.connect(self.dsn) as conn, conn.cursor() as cur:
                cur.execute("INSERT INTO ipam_entries VALUES ('10.40.0.5', 'A')")
            entered, release = asyncio.Event(), asyncio.Event()
            guards = []
            real_guard = discovery.DiscoveryMappingGuard
            def guard_factory(db):
                guard = real_guard(db)
                guards.append(guard)
                return guard

            class Source:
                source_id, name = 1, "synthetic"
                async def test_connection(self):
                    return {"ok": True}

            class Agent:
                name = "synthetic"
                async def discover(self, source, **kwargs):
                    entered.set()
                    await release.wait()
                    return [{"ip_address": "10.40.0.5"}]

            with patch.object(discovery, "DiscoveryMappingGuard", guard_factory), \
                 patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]), \
                 patch.object(discovery, "ENRICHMENT_AGENTS", []):
                task = asyncio.create_task(discovery.run_discovery(
                    SimpleNamespace(get_es_sources=lambda: [Source()]), self.db))
                await asyncio.wait_for(entered.wait(), 5)
                guards[0].connection.close()
                self.assertEqual(self.client.delete(URL + f"/{mapping['id']}").status_code, 200)
                release.set()
                with self.assertRaises(psycopg2.InterfaceError):
                    await asyncio.wait_for(task, 5)

        asyncio.run(scenario())

    def test_cancelled_scan_releases_mapping_guard(self):
        async def scenario():
            entered = asyncio.Event()

            class Source:
                source_id, name = 1, "synthetic"
                async def test_connection(self):
                    return {"ok": True}

            class Agent:
                name = "synthetic"
                async def discover(self, source, **kwargs):
                    entered.set()
                    await asyncio.Event().wait()

            with patch.object(discovery, "DISCOVERY_AGENTS", [Agent()]):
                task = asyncio.create_task(discovery.run_discovery(
                    SimpleNamespace(get_es_sources=lambda: [Source()]), self.db))
                await asyncio.wait_for(entered.wait(), 5)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            body = {"data_source_id": 1, "subnet": "10.50.0.0/24", "network_location": "A"}
            self.assertEqual(self.client.post(URL, json=body).status_code, 200)

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()

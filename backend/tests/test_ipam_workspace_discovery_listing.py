"""Disposable PostgreSQL checks for workspace discovery recovery pages."""

import asyncio
import os
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import psycopg2
from fastapi import HTTPException
from psycopg2 import sql
from psycopg2.extras import Json

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ipam_workspace_passive import collect_workspace_passive, get_workspace_passive_run, list_workspace_passive_runs
from ipam_workspace_scan import list_workspace_scans


@unittest.skipUnless(
    os.environ.get("METIS_DISPOSABLE_IPAM_TEST") == "1"
    and os.environ.get("DATABASE_HOST") == "127.0.0.1"
    and os.environ.get("DATABASE_PORT") == "1978"
    and os.environ.get("DATABASE_NAME") == "resource_scope_disposable"
    and os.environ.get("DATABASE_USER") == "postgres",
    "requires explicit dedicated disposable PostgreSQL fixture",
)
class WorkspaceDiscoveryListingTests(unittest.TestCase):
    def setUp(self):
        self.conn = psycopg2.connect(
            host=os.environ["DATABASE_HOST"], port=os.environ["DATABASE_PORT"],
            dbname=os.environ["DATABASE_NAME"], user=os.environ["DATABASE_USER"],
            password=os.environ["DATABASE_PASSWORD"], connect_timeout=3,
        )
        self.schema = "ws_discovery_list_" + uuid.uuid4().hex
        self.addCleanup(self.cleanup_schema)
        with self.conn.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            cur.execute("""
                CREATE TABLE analyst_profiles (id INTEGER PRIMARY KEY, is_active BOOLEAN);
                CREATE TABLE missions (
                    id INTEGER PRIMARY KEY, owner_id INTEGER, visibility TEXT, archived_at TIMESTAMPTZ
                );
                CREATE TABLE mission_members (mission_id INTEGER, analyst_id INTEGER);
                CREATE TABLE hunt_operations (id INTEGER PRIMARY KEY, created_by INTEGER);
                CREATE TABLE hunt_team_members (hunt_id INTEGER, analyst_id INTEGER);
                CREATE TABLE mission_hunts (
                    id INTEGER PRIMARY KEY, mission_id INTEGER, hunt_id INTEGER, is_workspace BOOLEAN
                );
                CREATE TABLE ipam_entries (
                    id INTEGER PRIMARY KEY, network TEXT NOT NULL, network_location TEXT NOT NULL,
                    do_not_scan BOOLEAN DEFAULT FALSE, UNIQUE (network, network_location)
                );
                CREATE TABLE external_data_sources (
                    id INTEGER PRIMARY KEY, enabled BOOLEAN, source_type TEXT
                );
            """)
            migrations = Path(__file__).resolve().parents[1] / "migrations"
            for name in ("0032_ipam_mission_origins.sql", "0033_hunt_workspace_data_sources.sql",
                         "0034_ipam_workspace_scans.sql", "0035_ipam_workspace_passive.sql"):
                cur.execute((migrations / name).read_text(encoding="utf-8"))
            cur.execute("""
                INSERT INTO analyst_profiles VALUES (10, TRUE), (20, TRUE), (30, FALSE);
                INSERT INTO missions VALUES (1, 10, 'shared', NULL), (2, 20, 'shared', NULL),
                                            (3, 20, 'restricted', NULL);
                INSERT INTO hunt_operations VALUES (11, 10), (22, 20), (33, 20);
                INSERT INTO mission_hunts VALUES (101, 1, 11, TRUE), (102, 2, 22, TRUE), (103, 3, 33, TRUE);
                INSERT INTO ipam_entries (id, network, network_location, origin_mission_id)
                    VALUES (1, '192.0.2.0/24', 'a', 1), (2, '198.51.100.0/24', 'b', 2);
                INSERT INTO external_data_sources VALUES
                    (1, TRUE, 'elasticsearch'), (2, TRUE, 'elasticsearch'),
                    (3, TRUE, 'elasticsearch'), (4, TRUE, 'elasticsearch');
                INSERT INTO hunt_workspace_data_sources VALUES (101, 1), (101, 2), (101, 3), (102, 4);
            """)
            for mission in (1, 2, 1, 1, 1):
                cur.execute("INSERT INTO ipam_workspace_scan_jobs (origin_mission_id, created_by) VALUES (%s, %s)",
                            (mission, 10 if mission == 1 else 20))
            for mission, source in ((1, 1), (2, 4), (1, 2), (1, 3), (1, 1), (1, 1)):
                entry, network = (1, "192.0.2.0/24") if mission == 1 else (2, "198.51.100.0/24")
                cur.execute("""INSERT INTO ipam_workspace_passive_runs
                    (origin_mission_id, source_id, collected_by, scope_entries, scope_networks, time_range, completeness)
                    VALUES (%s, %s, %s, %s, %s, '7d', 'complete')""",
                    (mission, source, 10 if mission == 1 else 20,
                     Json([{"entry_id": entry, "network": network}]), Json([network])))
            cur.execute("""INSERT INTO ipam_workspace_passive_observations
                (run_id, origin_mission_id, source_id, ip_address, times_seen)
                SELECT id, origin_mission_id, source_id,
                    CASE WHEN origin_mission_id = 1 THEN '192.0.2.10' ELSE '198.51.100.10' END, 2
                FROM ipam_workspace_passive_runs""")
            cur.execute("UPDATE external_data_sources SET enabled = FALSE WHERE id = 2")
            cur.execute("DELETE FROM hunt_workspace_data_sources WHERE workspace_link_id = 101 AND source_id = 3")
        self.conn.commit()

    def cleanup_schema(self):
        self.conn.rollback()
        with self.conn.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
        self.conn.commit()
        self.conn.close()

    def get_connection(self):
        return self.conn

    def return_connection(self, conn):
        self.assertIs(conn, self.conn)

    def test_scan_pages_are_scoped_live_and_reauthorize(self):
        first = list_workspace_scans(self, 1, 10, limit=2)
        self.assertEqual([x["id"] for x in first["items"]], [5, 4])
        self.assertEqual(first["next_before_id"], 4)
        second = list_workspace_scans(self, 1, 10, limit=2, before_id=first["next_before_id"])
        self.assertEqual([x["id"] for x in second["items"]], [3, 1])
        self.assertIsNone(second["next_before_id"])
        self.assertEqual([x["id"] for x in list_workspace_scans(self, 2, 20)["items"]], [2])
        with self.assertRaises(HTTPException) as exc:
            list_workspace_scans(self, 3, 10)
        self.assertEqual(exc.exception.status_code, 404)
        with self.assertRaises(ValueError):
            list_workspace_scans(self, 1, 10, limit=101)

    def test_passive_pages_preserve_disabled_and_unassigned_source_provenance(self):
        first = list_workspace_passive_runs(self, 1, 10, limit=2)
        self.assertEqual([x["id"] for x in first["items"]], [6, 5])
        self.assertEqual(first["next_before_id"], 5)
        second = list_workspace_passive_runs(self, 1, 10, limit=2, before_id=5)
        self.assertEqual([(x["id"], x["source_id"]) for x in second["items"]], [(4, 3), (3, 2)])
        self.assertEqual(second["next_before_id"], 3)
        self.assertEqual(second["items"][0]["scope_entries"][0]["entry_id"], 1)
        third = list_workspace_passive_runs(self, 1, 10, limit=2, before_id=3)
        self.assertEqual([x["id"] for x in third["items"]], [1])
        self.assertIsNone(third["next_before_id"])
        self.assertEqual([x["id"] for x in list_workspace_passive_runs(self, 2, 20)["items"]], [2])
        for mission, analyst, status in ((1, 30, 403), (3, 10, 404)):
            with self.assertRaises(HTTPException) as exc:
                list_workspace_passive_runs(self, mission, analyst)
            self.assertEqual(exc.exception.status_code, status)
        with self.assertRaises(ValueError):
            list_workspace_passive_runs(self, 1, 10, before_id=True)
        with self.conn.cursor() as cur:
            cur.execute("UPDATE external_data_sources SET enabled = FALSE WHERE id = 1")
        self.conn.commit()
        self.assertEqual([x["id"] for x in list_workspace_passive_runs(self, 1, 10)["items"]],
                         [6, 5, 4, 3, 1])

    def test_historical_read_survives_source_changes_but_new_collection_is_denied(self):
        manager = Mock()
        for run_id, source_id in ((3, 2), (4, 3)):
            run = get_workspace_passive_run(self, 1, run_id, 10)
            self.assertEqual((run["origin_mission_id"], run["source_id"]), (1, source_id))
            self.assertEqual([(o["origin_mission_id"], o["source_id"], o["ip_address"])
                              for o in run["observations"]], [(1, source_id, "192.0.2.10")])
            self.assertIsNone(get_workspace_passive_run(self, 2, run_id, 20))
            with self.assertRaises(HTTPException) as exc:
                asyncio.run(collect_workspace_passive(self, manager, 1, {"id": 10}, source_id, [1]))
            self.assertEqual(exc.exception.status_code, 403)
        manager.assert_not_called()
        manager.get_source.assert_not_called()
        for mission, analyst, status in ((1, 30, 403), (3, 10, 404)):
            with self.assertRaises(HTTPException) as exc:
                get_workspace_passive_run(self, mission, 3, analyst)
            self.assertEqual(exc.exception.status_code, status)
        self.assertIsNone(get_workspace_passive_run(self, 1, 999, 10))

    def test_archived_workspace_rejects_collection_before_external_access_but_reads_history(self):
        with self.conn.cursor() as cur:
            cur.execute("UPDATE missions SET archived_at = CURRENT_TIMESTAMP WHERE id = 1")
        self.conn.commit()
        manager = Mock()
        agent = Mock()
        agent.discover = AsyncMock()
        # Also simulate a future source-policy helper that omits its archive
        # check, so the passive service's own guard is exercised independently.
        for bypass_helper in (False, True):
            with self.subTest(bypass_helper=bypass_helper):
                helper = patch("ipam_workspace_passive._workspace", return_value=101) if bypass_helper else None
                try:
                    if helper:
                        helper.start()
                    with self.assertRaises(HTTPException) as exc:
                        asyncio.run(collect_workspace_passive(
                            self, manager, 1, {"id": 10}, 1, [1], agent=agent))
                    self.assertEqual(exc.exception.status_code, 409)
                finally:
                    if helper:
                        helper.stop()
        manager.get_source.assert_not_called()
        manager.get_es_sources.assert_not_called()
        agent.discover.assert_not_awaited()
        history = get_workspace_passive_run(self, 1, 5, 10)
        self.assertEqual((history["source_id"], history["observations"][0]["ip_address"]),
                         (1, "192.0.2.10"))
        self.assertIn(5, [item["id"] for item in list_workspace_passive_runs(self, 1, 10)["items"]])
        with self.conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM ipam_workspace_passive_runs WHERE origin_mission_id = 1")
            self.assertEqual(cur.fetchone()[0], 5)

    def test_lists_fail_closed_if_scope_guards_are_missing(self):
        with self.conn.cursor() as cur:
            cur.execute("ALTER TABLE ipam_workspace_scan_jobs DISABLE TRIGGER ipam_workspace_scan_job_scope")
            cur.execute("ALTER TABLE ipam_workspace_passive_runs DISABLE TRIGGER ipam_workspace_passive_run_scope")
        self.conn.commit()
        for listing in (list_workspace_scans, list_workspace_passive_runs):
            with self.assertRaises(HTTPException) as exc:
                listing(self, 1, 10)
            self.assertEqual(exc.exception.status_code, 503)

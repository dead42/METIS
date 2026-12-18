"""Workspace AI SQL regressions, only against an explicitly disposable DB."""
import json
import os
import pathlib
import sys
import unittest
import uuid
from unittest import mock

import psycopg2
from psycopg2 import sql

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from ai_service import ToolExecutor, get_workspace_ai_chat_history, save_workspace_ai_chat_message
from database import DatabaseHandler


@unittest.skipUnless(os.getenv("HUNT_SOURCE_DISPOSABLE_DSN"), "disposable PostgreSQL required")
class WorkspaceAIPostgresTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dsn = os.environ["HUNT_SOURCE_DISPOSABLE_DSN"]
        config = psycopg2.extensions.parse_dsn(self.dsn)
        if (config.get("host") not in ("127.0.0.1", "localhost") or
                not config.get("dbname", "").startswith("metis_disposable_")):
            raise RuntimeError("Explicit local disposable database required")
        self.schema = "ai_workspace_" + uuid.uuid4().hex
        self.root = psycopg2.connect(self.dsn)
        self.root.autocommit = True
        with self.root.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            cur.execute("""
                CREATE TABLE missions (id integer primary key, owner_id integer,
                                       visibility text, archived_at timestamptz);
                CREATE TABLE mission_members (mission_id integer, analyst_id integer);
                CREATE TABLE hunt_operations (id integer primary key, created_by integer);
                CREATE TABLE hunt_team_members (hunt_id integer, analyst_id integer);
                CREATE TABLE mission_hunts (mission_id integer, hunt_id integer, is_workspace boolean);
                CREATE TABLE mission_investigations (mission_id integer, investigation_id integer);
                INSERT INTO missions VALUES (10,7,'shared',NULL), (20,8,'shared',NULL),
                    (30,8,'restricted',NULL), (40,7,'shared',now()), (50,7,'shared',NULL);
                CREATE TABLE investigations (
                    id serial primary key, title text, incident_type text, severity text,
                    status text, analyst text, analyst_id integer, affected_systems text,
                    incident_datetime text, description text, initial_findings text,
                    actions_taken text, iocs jsonb, recommendations text, evidence_notes text,
                    tags jsonb, mitre_techniques jsonb, investigation_datetime timestamp,
                    detection_datetime timestamp, locked_for_editing boolean,
                    locked_for_deletion boolean, origin_mission_id integer,
                    created_at timestamp default now()
                );
                INSERT INTO investigations (title,status,origin_mission_id)
                    VALUES ('native ten','open',10), ('native twenty','open',20),
                           ('global linked','open',NULL);
                INSERT INTO mission_investigations VALUES (10,2), (10,3);
                CREATE TABLE ipam_entries (
                    id serial primary key, network text, network_location text, system_name text,
                    origin_mission_id integer,
                    CONSTRAINT ipam_entries_network_location_key UNIQUE NULLS NOT DISTINCT
                        (network, network_location, origin_mission_id)
                );
                INSERT INTO ipam_entries (network,network_location,system_name,origin_mission_id)
                    VALUES ('192.0.2.0/24','site','subnet ten',10),
                           ('192.0.2.1','site','host ten',10),
                           ('192.0.2.1','site','host twenty',20),
                           ('192.0.2.1','site','global host',NULL);
            """)
        self.db = DatabaseHandler.__new__(DatabaseHandler)
        self.db.get_connection = lambda: psycopg2.connect(
            self.dsn, options=f"-c search_path={self.schema}")
        self.db.return_connection = lambda conn: conn.close()
        self.executor = ToolExecutor(self.db)

    async def asyncTearDown(self):
        with self.root.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(self.schema)))
        self.root.close()

    async def run_tool(self, name, args, mission, actor=7):
        result = await self.executor.execute(
            name, args, {"id": actor, "email": "actor@example.invalid", "mission_id": mission})
        return json.loads(result)

    async def test_native_linked_empty_and_scoped_subnet_reads(self):
        first = await self.run_tool("search_investigations", {}, 10)
        self.assertEqual({i["title"] for i in first["investigations"]},
                         {"native ten", "native twenty", "global linked"})
        second = await self.run_tool("search_investigations", {}, 20)
        self.assertEqual([i["title"] for i in second["investigations"]], ["native twenty"])
        empty = await self.run_tool("search_investigations", {}, 50)
        self.assertEqual(empty["count"], 0)
        first_ip = await self.run_tool("search_ipam", {"ip_address": "192.0.2.1", "limit": 1}, 10)
        self.assertEqual(first_ip["count"], 2)
        self.assertEqual(first_ip["entries"][0]["hostname"], "subnet ten")
        second_ip = await self.run_tool("search_ipam", {"ip_address": "192.0.2.1"}, 20)
        self.assertEqual([e["hostname"] for e in second_ip["entries"]], ["host twenty"])
        self.assertIn("error", await self.run_tool("search_ipam", {"ip_address": "192.0.2.1"}, 30))
        self.assertIn("error", await self.run_tool("search_ipam", {"ip_address": "invalid"}, 30))
        self.assertEqual((await self.run_tool("search_ipam", {"ip_address": "invalid"}, 10))["count"], 0)

    async def test_workspace_search_candidates_include_native_and_linked_only(self):
        if (os.getenv("DATABASE_HOST") != "127.0.0.1" or os.getenv("DATABASE_PORT") != "1978"
                or not os.getenv("DATABASE_NAME", "").startswith("metis_disposable_")
                or os.getenv("DATABASE_USER") != "postgres" or not os.getenv("DATABASE_PASSWORD")):
            self.skipTest("main requires explicit disposable DATABASE_* configuration")
        import main
        from types import SimpleNamespace

        actor = SimpleNamespace(analyst_id=7)
        with mock.patch.object(main, "db", self.db):
            first, truncated = main._workspace_search_investigations(actor, 10)
            second, _ = main._workspace_search_investigations(actor, 20)
            empty, _ = main._workspace_search_investigations(actor, 50)
        self.assertFalse(truncated)
        self.assertEqual({row["id"] for row in first}, {1, 2, 3})
        self.assertEqual({row["id"] for row in second}, {2})
        self.assertEqual(empty, [])

    async def test_create_commit_and_unauthorized_writes(self):
        created = await self.run_tool("create_investigation", {"title": "Synthetic created"}, 10)
        self.assertTrue(created["success"])
        for mission in (20, 30, 40):
            denied = await self.run_tool("create_investigation", {"title": "Must not exist"}, mission)
            self.assertIn("error", denied)
        with self.root.cursor() as cur:
            cur.execute("SELECT title,origin_mission_id,analyst_id FROM investigations "
                        "WHERE title IN ('Synthetic created','Must not exist')")
            self.assertEqual(cur.fetchall(), [("Synthetic created", 10, 7)])

    async def test_failed_insert_and_pending_ipam_schema_fail_closed(self):
        with self.root.cursor() as cur:
            cur.execute("""
                CREATE FUNCTION reject_synthetic_insert() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'synthetic write failure'; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_insert BEFORE INSERT ON investigations
                FOR EACH ROW EXECUTE FUNCTION reject_synthetic_insert();
                ALTER TABLE ipam_entries DROP CONSTRAINT ipam_entries_network_location_key;
            """)
        failed = await self.run_tool("create_investigation", {"title": "Must rollback"}, 10)
        self.assertIn("error", failed)
        self.assertNotIn("synthetic write failure", json.dumps(failed))
        ipam = await self.run_tool("search_ipam", {"ip_address": "192.0.2.1"}, 10)
        self.assertIn("error", ipam)
        with self.root.cursor() as cur:
            cur.execute("SELECT count(*) FROM investigations WHERE title = 'Must rollback'")
            self.assertEqual(cur.fetchone()[0], 0)

    async def test_triage_comment_and_job_commit_or_rollback_together(self):
        if (os.getenv("DATABASE_HOST") != "127.0.0.1" or os.getenv("DATABASE_PORT") != "1978"
                or not os.getenv("DATABASE_NAME", "").startswith("metis_disposable_")
                or os.getenv("DATABASE_USER") != "postgres" or not os.getenv("DATABASE_PASSWORD")):
            self.skipTest("main requires explicit disposable DATABASE_* configuration")
        import main
        with self.root.cursor() as cur:
            cur.execute("""
                CREATE TABLE analyst_profiles (id integer primary key, is_active boolean);
                INSERT INTO analyst_profiles VALUES (7, TRUE);
                ALTER TABLE mission_hunts ADD COLUMN id integer;
                ALTER TABLE mission_hunts ADD PRIMARY KEY (id);
                INSERT INTO hunt_operations VALUES (10,7);
                INSERT INTO mission_hunts (id, mission_id, hunt_id, is_workspace)
                    VALUES (1000,10,10,TRUE);
                CREATE TABLE external_data_sources (id integer primary key);
                INSERT INTO external_data_sources VALUES (1), (2);
                CREATE TABLE investigation_comments (
                    id serial primary key, investigation_id integer,
                    analyst text, comment text, comment_type text);
                CREATE TABLE ai_job_runs (
                    id integer primary key, investigation_id integer,
                    status text, detail text, finished_at timestamp);
                INSERT INTO ai_job_runs VALUES (1,1,'running',NULL,NULL),
                    (2,1,'running',NULL,NULL), (3,1,'running',NULL,NULL);
            """)
            migration = (pathlib.Path(__file__).resolve().parents[1] /
                         "migrations/0033_hunt_workspace_data_sources.sql")
            cur.execute(migration.read_text(encoding="utf-8"))
            cur.execute("INSERT INTO hunt_workspace_data_sources VALUES (1000,1)")
        context = {"id": 7, "email": "actor@example.invalid", "mission_id": 10}
        from hunt_source_assignments import get_query_source_policy
        initial = get_query_source_policy(self.db, 10, 7)
        with mock.patch.object(main, "db", self.db):
            main._commit_ai_triage(1, context, "synthetic", 1, "synthetic", initial)
            with self.root.cursor() as cur:
                cur.execute("""DELETE FROM hunt_workspace_data_sources WHERE workspace_link_id = 1000;
                               INSERT INTO hunt_workspace_data_sources VALUES (1000,2);
                               DELETE FROM hunt_workspace_data_sources WHERE workspace_link_id = 1000;
                               INSERT INTO hunt_workspace_data_sources VALUES (1000,1);""")
            with self.assertRaises(Exception):
                main._commit_ai_triage(1, context, "stale ABA", 2, "synthetic", initial)
            current = get_query_source_policy(self.db, 10, 7)
            self.assertEqual(initial[0], current[0])
            self.assertNotEqual(initial[1], current[1])
            with self.root.cursor() as cur:
                cur.execute("""
                    CREATE FUNCTION reject_job_update() RETURNS trigger AS $$
                    BEGIN RAISE EXCEPTION 'synthetic history failure'; END;
                    $$ LANGUAGE plpgsql;
                    CREATE TRIGGER reject_job_update BEFORE UPDATE ON ai_job_runs
                    FOR EACH ROW EXECUTE FUNCTION reject_job_update();
                """)
            with self.assertRaises(psycopg2.Error):
                main._commit_ai_triage(1, context, "rollback", 3, "synthetic", current)
        with self.root.cursor() as cur:
            cur.execute("SELECT comment FROM investigation_comments ORDER BY id")
            self.assertEqual(cur.fetchall(), [("synthetic",)])
            cur.execute("SELECT id,status FROM ai_job_runs ORDER BY id")
            self.assertEqual(cur.fetchall(), [(1, "completed"), (2, "running"), (3, "running")])

    async def test_workspace_history_isolation_authorization_and_failed_write(self):
        from fastapi import HTTPException

        with self.root.cursor() as cur:
            cur.execute("""
                CREATE TABLE analyst_profiles (id integer primary key, is_active boolean);
                INSERT INTO analyst_profiles VALUES (7,TRUE), (8,TRUE), (9,FALSE);
                INSERT INTO hunt_operations VALUES (10,7), (20,8);
                INSERT INTO mission_hunts VALUES (10,10,TRUE), (20,20,TRUE);
                CREATE TABLE ai_chat_messages (content text);
                INSERT INTO ai_chat_messages VALUES ('global sentinel');
            """)
        with self.assertRaises(psycopg2.errors.UndefinedTable):
            get_workspace_ai_chat_history(self.db, mission_id=10, analyst_id=7, investigation_id=None)
        with self.root.cursor() as cur:
            cur.execute((pathlib.Path(__file__).resolve().parents[1] /
                         "migrations/0036_workspace_ai_history.sql").read_text())

        def save(mission, actor, investigation, text):
            return save_workspace_ai_chat_message(
                self.db, mission_id=mission, analyst_id=actor, investigation_id=investigation,
                role="user", content=text)

        def read(mission, actor, investigation):
            return get_workspace_ai_chat_history(
                self.db, mission_id=mission, analyst_id=actor, investigation_id=investigation)

        save(10, 7, 2, "linked from twenty")
        save(20, 8, 2, "native twenty")
        save(10, 7, None, "actor seven")
        save(10, 8, None, "actor eight")
        self.assertEqual([x["content"] for x in read(10, 8, 2)], ["linked from twenty"])
        self.assertEqual([x["content"] for x in read(20, 7, 2)], ["native twenty"])
        self.assertEqual([x["content"] for x in read(10, 7, None)], ["actor seven"])
        self.assertEqual([x["content"] for x in read(10, 8, None)], ["actor eight"])
        with self.assertRaises(HTTPException):
            save(10, 9, None, "inactive")
        with self.assertRaises(HTTPException):
            save(20, 7, 1, "not linked")
        with self.root.cursor() as cur:
            cur.execute("DELETE FROM mission_investigations WHERE mission_id=10 AND investigation_id=2")
        with self.assertRaises(HTTPException):
            read(10, 7, 2)
        with self.root.cursor() as cur:
            cur.execute("""
                CREATE FUNCTION reject_history() RETURNS trigger AS $$
                BEGIN RAISE EXCEPTION 'synthetic write failure'; END; $$ LANGUAGE plpgsql;
                CREATE TRIGGER reject_history BEFORE INSERT ON ai_workspace_chat_messages
                FOR EACH ROW EXECUTE FUNCTION reject_history();
            """)
        with self.assertRaises(psycopg2.Error):
            save(10, 7, None, "must rollback")
        self.assertEqual([x["content"] for x in read(10, 7, None)], ["actor seven"])

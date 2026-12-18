"""Metadata-only tests. PostgreSQL cases require an explicitly disposable DSN."""

import os
import pathlib
import sys
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from contextlib import contextmanager
from types import SimpleNamespace
from unittest import mock

import psycopg2
from fastapi import HTTPException
from psycopg2 import sql
from pydantic import ValidationError

BACKEND = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND))
from hunt_source_assignments import (
    HuntSourceSelection, get_query_source_ids, get_query_source_policy, get_selection, get_settings,
    locked_query_source_policy, replace_selection,
)
from schema_migrations import discover_migrations


class SelectionValidationTests(unittest.TestCase):
    def test_strict_ids_and_no_extra_fields(self):
        for value in ([True], ["1"], [0], [-1], [2147483648], [1, 1], list(range(1, 1002))):
            for field in ("source_ids", "expected_source_ids"):
                with self.subTest(field=field, value=value[:3]), self.assertRaises(ValidationError):
                    HuntSourceSelection(**{"source_ids": [], "expected_source_ids": [],
                                           "expected_revision": "1", field: value})
        with self.assertRaises(ValidationError):
            HuntSourceSelection(source_ids=[], expected_source_ids=[], expected_revision="1",
                                credentials="not allowed")
        with self.assertRaises(ValidationError):
            HuntSourceSelection(source_ids=[])
        for invalid in (None, 1, True, "", "0", "01", "-1", "1.0", "9223372036854775808"):
            with self.subTest(revision=invalid), self.assertRaises(ValidationError):
                HuntSourceSelection(source_ids=[], expected_source_ids=[], expected_revision=invalid)
        with self.assertRaises(ValidationError):
            HuntSourceSelection(source_ids=[], expected_source_ids=[])
        selection = HuntSourceSelection(source_ids=[2, 1], expected_source_ids=[2, 1], expected_revision="1")
        self.assertEqual(selection.source_ids, [1, 2])
        self.assertEqual(selection.expected_source_ids, [1, 2])

    def test_mutated_model_is_revalidated_before_database_access(self):
        selection = HuntSourceSelection(source_ids=[1], expected_source_ids=[], expected_revision="1")
        selection.source_ids.append(True)
        with self.assertRaises(ValidationError):
            replace_selection(None, 1, 1, selection)
        selection = HuntSourceSelection(source_ids=[], expected_source_ids=[1], expected_revision="1")
        selection.expected_source_ids.append(True)
        with self.assertRaises(ValidationError):
            replace_selection(None, 1, 1, selection)

    def test_workspace_migrations_are_discovered_in_order(self):
        migrations = discover_migrations(BACKEND / "migrations")
        self.assertEqual([migration.version for migration in migrations if 32 <= migration.version <= 36],
                         [32, 33, 34, 35, 36])

    def test_revision_and_source_ids_are_read_under_the_workspace_lock(self):
        state = {"revision": 7, "ids": [1]}

        class Cursor:
            def execute(self, query, params=None):
                self.query = query
                if "FROM mission_hunts" in query:
                    self.workspace_query = query

            def fetchone(self):
                if "analyst_profiles" in self.query:
                    return {"id": 3}
                if "FROM mission_hunts" in self.query:
                    return {"id": 1000}
                if "last_value" in self.query:
                    return {"last_value": state["revision"]}
                raise AssertionError(self.query)

            def fetchall(self):
                return [{"source_id": value} for value in state["ids"]]

        cursor = Cursor()

        @contextmanager
        def transaction(db):
            yield cursor

        with mock.patch("hunt_source_assignments.mission_transaction", side_effect=transaction), \
             mock.patch("hunt_source_assignments.get_mission", return_value={"visibility": "shared"}):
            initial = get_query_source_policy(None, 100, 3)
            self.assertIn("FOR SHARE", cursor.workspace_query)
            state["revision"] += 2
            current = get_query_source_policy(None, 100, 3)
            self.assertEqual(initial[0], current[0])
            self.assertNotEqual(initial[1], current[1])
            self.assertEqual(get_query_source_ids(None, 100, 3), frozenset({1}))

    def test_equal_ids_with_stale_revision_do_not_write(self):
        class Cursor:
            def __init__(self):
                self.query = ""
                self.writes = []

            def execute(self, query, params=None):
                self.query = query
                if query.lstrip().startswith(("DELETE", "INSERT")):
                    self.writes.append(query)

            def fetchone(self):
                if "mission_hunts" in self.query:
                    return {"id": 1000}
                if "last_value" in self.query:
                    return {"last_value": 9}
                raise AssertionError(self.query)

            def fetchall(self):
                if "external_data_sources" in self.query:
                    return [{"id": 1}, {"id": 2}]
                if "hunt_workspace_data_sources" in self.query:
                    return [{"source_id": 1}]
                raise AssertionError(self.query)

        cursor = Cursor()

        @contextmanager
        def transaction(db):
            yield cursor

        with mock.patch("hunt_source_assignments.mission_transaction", transaction), \
             mock.patch("hunt_source_assignments._workspace", return_value=1000):
            with self.assertRaises(HTTPException) as error:
                replace_selection(None, 100, 3, HuntSourceSelection(
                    source_ids=[2], expected_source_ids=[1], expected_revision="7"))
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(cursor.writes, [])


@unittest.skipUnless(os.getenv("HUNT_SOURCE_DISPOSABLE_DSN"), "Requires explicit disposable PostgreSQL DSN")
class PostgresSelectionTests(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ["HUNT_SOURCE_DISPOSABLE_DSN"]
        config = psycopg2.extensions.parse_dsn(self.dsn)
        allowed_name = config.get("dbname", "").startswith("metis_disposable_")
        allowed_named_fixture = (config.get("dbname") == "resource_scope_disposable"
                                 and config.get("port") == "1978")
        if config.get("host") not in ("127.0.0.1", "localhost") or not (allowed_name or allowed_named_fixture):
            raise RuntimeError("An explicitly named local disposable database is required")
        self.schema = "hunt_source_test_" + uuid.uuid4().hex
        self.root = psycopg2.connect(self.dsn)
        with self.root, self.root.cursor() as cur:
            cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))
            cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(self.schema)))
            cur.execute("""
                CREATE TABLE analyst_profiles (id INTEGER PRIMARY KEY, is_active BOOLEAN);
                CREATE TABLE hunt_operations (id INTEGER PRIMARY KEY, created_by INTEGER);
                CREATE TABLE hunt_team_members (hunt_id INTEGER, analyst_id INTEGER);
                CREATE TABLE missions (
                    id INTEGER PRIMARY KEY, owner_id INTEGER, visibility TEXT, archived_at TIMESTAMPTZ
                );
                CREATE TABLE mission_members (mission_id INTEGER, analyst_id INTEGER);
                CREATE TABLE mission_hunts (
                    id INTEGER PRIMARY KEY, mission_id INTEGER REFERENCES missions(id),
                    hunt_id INTEGER REFERENCES hunt_operations(id), is_workspace BOOLEAN NOT NULL DEFAULT FALSE
                );
                CREATE TABLE external_data_sources (
                    id INTEGER PRIMARY KEY, name TEXT, source_type TEXT, enabled BOOLEAN, connection_config JSONB
                );
                INSERT INTO analyst_profiles VALUES (1, TRUE), (2, TRUE), (3, TRUE), (4, FALSE);
                INSERT INTO hunt_operations VALUES (10, 1), (20, 1), (30, 1);
                INSERT INTO hunt_team_members VALUES (10, 2);
                INSERT INTO missions VALUES
                    (100, 1, 'shared', NULL), (200, 1, 'shared', NULL),
                    (300, 1, 'restricted', NULL), (400, 1, 'shared', now()),
                    (500, 1, 'shared', NULL);
                INSERT INTO mission_members VALUES (100, 3), (300, 2);
                INSERT INTO mission_hunts VALUES
                    (1000, 100, 10, TRUE), (2000, 200, 20, TRUE),
                    (3000, 300, 30, TRUE), (5000, 500, 30, FALSE);
                INSERT INTO external_data_sources VALUES
                    (1, 'synthetic', 'elasticsearch', TRUE, '{"password":"synthetic-secret"}'),
                    (2, 'disabled', 'postgresql', FALSE, '{"api_key":"synthetic-secret"}');
            """)
            cur.execute((BACKEND / "migrations/0033_hunt_workspace_data_sources.sql").read_text())
        self.db = SimpleNamespace(get_connection=self.connect, return_connection=lambda conn: conn.close())

    def connect(self):
        return psycopg2.connect(self.dsn, options=f"-c search_path={self.schema}")

    def tearDown(self):
        with self.root, self.root.cursor() as cur:
            cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(self.schema)))
        self.root.close()

    def replace(self, mission=100, actor=1, ids=(1,), expected=(), revision=None):
        if revision is None:
            revision = str(get_query_source_policy(self.db, 100, 1)[1])
        result = replace_selection(
            self.db, mission, actor,
            HuntSourceSelection(source_ids=list(ids), expected_source_ids=list(expected),
                                expected_revision=revision))
        return {"source_ids": result["source_ids"]}

    def test_replace_isolated_metadata_and_global_settings_unchanged(self):
        self.assertEqual(get_selection(self.db, 100, 1), {"source_ids": []})
        self.assertEqual(self.replace(ids=(2, 1)), {"source_ids": [1, 2]})
        self.assertEqual(get_selection(self.db, 100, 2), {"source_ids": [1, 2]})
        self.assertEqual(get_selection(self.db, 100, 3), {"source_ids": [1, 2]})
        self.assertEqual(get_selection(self.db, 200, 1), {"source_ids": []})
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id, enabled, connection_config FROM external_data_sources ORDER BY id")
            self.assertEqual(cur.fetchall(), [(1, True, {"password": "synthetic-secret"}),
                                               (2, False, {"api_key": "synthetic-secret"})])
        self.assertEqual(self.replace(ids=(), expected=(1, 2)), {"source_ids": []})

    def test_settings_catalog_is_safe_and_read_policy_allows_shared_viewer(self):
        self.replace(ids=(1, 2))
        settings = get_settings(self.db, 100, 1)
        self.assertEqual(settings["source_ids"], [1, 2])
        self.assertEqual(set(settings["sources"][0]), {"id", "name", "source_type", "enabled"})
        self.assertNotIn("synthetic-secret", repr(settings))
        self.assertEqual(get_query_source_ids(self.db, 100, 3), frozenset({1, 2}))
        self.assertEqual(get_query_source_ids(self.db, 200, 3), frozenset())
        with self.assertRaises(HTTPException):
            get_settings(self.db, 200, 3)

    def test_policy_revision_detects_aba_and_rollback_fails_closed(self):
        self.replace(ids=(1,))
        first = get_query_source_policy(self.db, 100, 3)
        self.replace(ids=(2,), expected=(1,))
        middle = get_query_source_policy(self.db, 100, 3)
        self.replace(ids=(1,), expected=(2,))
        last = get_query_source_policy(self.db, 100, 3)
        self.assertEqual(first[0], last[0])
        self.assertLess(first[1], middle[1])
        self.assertLess(middle[1], last[1])
        conn = self.connect()
        try:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM hunt_workspace_data_sources WHERE workspace_link_id = 1000")
            conn.rollback()
        finally:
            conn.close()
        after_rollback = get_query_source_policy(self.db, 100, 3)
        self.assertEqual(after_rollback[0], last[0])
        self.assertGreater(after_rollback[1], last[1])

    def test_revision_is_global_and_sequence_is_not_owned_by_a_table(self):
        baseline = get_query_source_policy(self.db, 100, 3)
        self.replace(mission=200, ids=(1,))
        after_other_workspace = get_query_source_policy(self.db, 100, 3)
        self.assertEqual(after_other_workspace[0], baseline[0])
        self.assertGreater(after_other_workspace[1], baseline[1])
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""SELECT 1 FROM pg_depend
                           WHERE objid = 'hunt_source_policy_revision_seq'::regclass
                             AND refobjid = 'mission_hunts'::regclass
                             AND deptype IN ('a', 'i')""")
            self.assertIsNone(cur.fetchone())

    def test_revision_tracks_cascade_truncate_and_replica_restore(self):
        self.replace(ids=(1,))
        first = get_query_source_policy(self.db, 100, 3)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM external_data_sources WHERE id = 1")
        after_cascade = get_query_source_policy(self.db, 100, 3)
        self.assertEqual(after_cascade[0], frozenset())
        self.assertGreater(after_cascade[1], first[1])
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SET LOCAL session_replication_role = 'replica'")
            cur.execute("INSERT INTO hunt_workspace_data_sources VALUES (1000, 2)")
            cur.execute("DELETE FROM hunt_workspace_data_sources WHERE workspace_link_id = 1000")
        after_replica = get_query_source_policy(self.db, 100, 3)
        self.assertEqual(after_replica[0], after_cascade[0])
        self.assertGreater(after_replica[1], after_cascade[1])
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("TRUNCATE hunt_workspace_data_sources RESTART IDENTITY")
        after_truncate = get_query_source_policy(self.db, 100, 3)
        self.assertEqual(after_truncate[0], after_replica[0])
        self.assertGreater(after_truncate[1], after_replica[1])

    def test_locked_policy_blocks_change_until_response_is_sent(self):
        self.replace(ids=(1,))
        started = threading.Event()

        def edit():
            started.set()
            return self.replace(ids=(2,), expected=(1,))

        with ThreadPoolExecutor(max_workers=1) as pool:
            with locked_query_source_policy(self.db, 100, 3) as baseline:
                future = pool.submit(edit)
                self.assertTrue(started.wait(5))
                with self.assertRaises(TimeoutError):
                    future.result(timeout=0.25)
                self.assertEqual(baseline[0], frozenset({1}))
            self.assertEqual(future.result(timeout=5), {"source_ids": [2]})
        self.assertNotEqual(get_query_source_policy(self.db, 100, 3), baseline)

    def test_prepared_settings_routes_use_authenticated_actor_and_validate(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from hunt_source_assignments import build_hunt_source_router

        app = FastAPI()
        app.include_router(build_hunt_source_router(self.db, lambda: SimpleNamespace(analyst_id=1)))
        client = TestClient(app)
        response = client.get("/api/missions/100/data-sources")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(set(response.json()), {"source_ids", "sources", "revision"})
        revision = response.json()["revision"]
        updated = client.put("/api/missions/100/data-sources",
                             json={"source_ids": [2], "expected_source_ids": [],
                                   "expected_revision": revision})
        self.assertEqual(updated.json()["source_ids"], [2])
        self.assertNotEqual(updated.json()["revision"], revision)
        self.assertEqual(client.put("/api/missions/100/data-sources",
                                    json={"source_ids": [True], "expected_source_ids": [],
                                          "expected_revision": revision}).status_code, 422)
        self.assertEqual(client.put("/api/missions/100/data-sources",
                                    json={"source_ids": []}).status_code, 422)
        stale = client.put("/api/missions/100/data-sources",
                           json={"source_ids": [1], "expected_source_ids": [], "expected_revision": revision})
        self.assertEqual(stale.status_code, 409)
        self.assertEqual(client.get("/api/missions/100/data-sources").json()["source_ids"], [2])
        viewer_app = FastAPI()
        viewer_app.include_router(build_hunt_source_router(self.db, lambda: SimpleNamespace(analyst_id=3)))
        viewer = TestClient(viewer_app)
        self.assertEqual(viewer.get("/api/missions/200/data-sources").status_code, 403)
        self.assertEqual(viewer.put("/api/missions/200/data-sources",
                                    json={"source_ids": [1], "expected_source_ids": [],
                                          "expected_revision": revision}).status_code, 403)

    def test_stale_editor_cannot_overwrite_after_aba(self):
        self.replace(ids=(1,))
        baseline = get_settings(self.db, 100, 1)
        self.replace(ids=(2,), expected=(1,))
        self.replace(ids=(1,), expected=(2,))
        current = get_settings(self.db, 100, 1)
        self.assertEqual(baseline["source_ids"], current["source_ids"])
        self.assertNotEqual(baseline["revision"], current["revision"])
        with self.assertRaises(HTTPException) as error:
            self.replace(ids=(2,), expected=(1,), revision=baseline["revision"])
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(get_selection(self.db, 100, 1)["source_ids"], [1])

    def test_real_policy_drives_scoped_external_and_ai_consumers(self):
        import asyncio
        import json
        from unittest import mock
        from ai_service import ToolExecutor
        from data_sources_service import DataSourceManager, ElasticsearchDataSource

        manager = DataSourceManager()
        sources = []
        for source_id in (1, 2):
            source = ElasticsearchDataSource(source_id, f"source-{source_id}", {}, {}, ["ai_tools", "search"])
            source._configured = True
            source.search_ip = mock.AsyncMock(return_value={"source_id": source_id, "total_hits": 1})
            manager._sources[source_id] = source
            sources.append(source)
        self.replace(ids=(1,))

        async def run():
            executor = ToolExecutor(self.db, ds_manager=manager)
            result = json.loads(await executor.execute("search_es_ip", {"ip_address": "192.0.2.1"},
                                                       user_context={"id": 3, "mission_id": 100}))
            self.assertEqual([r["source_id"] for r in result["sources"]], [1])
            self.replace(ids=(2,), expected=(1,))
            result = json.loads(await executor.execute("search_es_ip", {"ip_address": "192.0.2.1"},
                                                       user_context={"id": 3, "mission_id": 100}))
            self.assertEqual([r["source_id"] for r in result["sources"]], [2])
            self.replace(ids=(), expected=(2,))
            result = json.loads(await executor.execute("search_es_ip", {"ip_address": "192.0.2.1"},
                                                       user_context={"id": 3, "mission_id": 100}))
            self.assertFalse(result["available"])
            global_result = json.loads(await executor.execute("search_es_ip", {"ip_address": "192.0.2.1"},
                                                              user_context={"id": 3}))
            self.assertEqual({r["source_id"] for r in global_result["sources"]}, {1, 2})

        asyncio.run(run())

    def test_authorization_and_invalid_or_missing_source_preserve_selection(self):
        self.replace()
        for mission, actor, code in [(100, 4, 403), (100, 999, 403), (200, 2, 403),
                                      (300, 2, 409), (300, 3, 404),
                                      (400, 1, 409), (500, 1, 409), (999, 1, 404)]:
            with self.subTest(mission=mission, actor=actor), self.assertRaises(HTTPException) as error:
                self.replace(mission, actor, (2,))
            self.assertEqual(error.exception.status_code, code)
        with self.assertRaises(HTTPException) as error:
            self.replace(ids=(2, 999), expected=(1,))
        self.assertEqual(error.exception.status_code, 422)
        self.assertEqual(get_selection(self.db, 100, 1), {"source_ids": [1]})

    def test_stale_baseline_fails_even_for_noop_or_missing_target(self):
        self.replace(ids=(2, 1))
        # List order is immaterial, but every baseline ID is required.
        self.assertEqual(self.replace(ids=(2, 1), expected=(2, 1)), {"source_ids": [1, 2]})
        for desired in ((1, 2), (), (999,)):
            with self.subTest(desired=desired), self.assertRaises(HTTPException) as error:
                self.replace(ids=desired, expected=(1,))
            self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(get_selection(self.db, 100, 1), {"source_ids": [1, 2]})

    def test_simultaneous_editors_cannot_overwrite_same_baseline(self):
        ready = threading.Barrier(2)
        revision = get_settings(self.db, 100, 1)["revision"]

        def edit(actor, target):
            ready.wait(timeout=5)
            try:
                return ("ok", self.replace(actor=actor, ids=(target,), expected=(), revision=revision))
            except HTTPException as error:
                return ("error", error.status_code)

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(edit, 1, 1), pool.submit(edit, 2, 2)]
            outcomes = [future.result(timeout=10) for future in futures]
        successes = [result for status, result in outcomes if status == "ok"]
        failures = [result for status, result in outcomes if status == "error"]
        self.assertEqual(len(successes), 1)
        self.assertEqual(failures, [409])
        self.assertEqual(get_selection(self.db, 100, 1), successes[0])
        self.assertEqual(get_selection(self.db, 200, 1), {"source_ids": []})
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("SELECT id, enabled, connection_config FROM external_data_sources ORDER BY id")
            self.assertEqual(cur.fetchall(), [(1, True, {"password": "synthetic-secret"}),
                                               (2, False, {"api_key": "synthetic-secret"})])

    def test_concurrent_source_deletion_changes_baseline_before_edit(self):
        self.replace(ids=(1,))
        blocker = self.connect()
        started = threading.Event()

        def edit():
            started.set()
            return self.replace(ids=(2,), expected=(1,))

        pool = ThreadPoolExecutor(max_workers=1)
        try:
            with blocker.cursor() as cur:
                cur.execute("DELETE FROM external_data_sources WHERE id = 1")
            future = pool.submit(edit)
            self.assertTrue(started.wait(5))
            with self.assertRaises(TimeoutError):
                future.result(timeout=0.25)
            blocker.commit()
            with self.assertRaises(HTTPException) as error:
                future.result(timeout=5)
            self.assertEqual(error.exception.status_code, 409)
            self.assertEqual(get_selection(self.db, 100, 1), {"source_ids": []})
        finally:
            blocker.rollback()
            blocker.close()
            pool.shutdown(wait=True)

    def test_failed_insert_rolls_back_delete_and_exception_propagates(self):
        self.replace()
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("""
                CREATE FUNCTION reject_selection() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'synthetic failure'; END; $$;
                CREATE TRIGGER reject_selection BEFORE INSERT ON hunt_workspace_data_sources
                FOR EACH ROW EXECUTE FUNCTION reject_selection();
            """)
        with self.assertRaises(psycopg2.Error):
            self.replace(ids=(2,), expected=(1,))
        self.assertEqual(get_selection(self.db, 100, 1), {"source_ids": [1]})

    def test_hunt_membership_revocation_serializes_with_edit(self):
        blocker = self.connect()
        started = threading.Event()

        def edit():
            started.set()
            return self.replace(actor=2)

        pool = ThreadPoolExecutor(max_workers=1)
        try:
            with blocker.cursor() as cur:
                cur.execute("SELECT id FROM hunt_operations WHERE id = 10 FOR NO KEY UPDATE")
                cur.execute("DELETE FROM hunt_team_members WHERE hunt_id = 10 AND analyst_id = 2")
            future = pool.submit(edit)
            self.assertTrue(started.wait(5))
            with self.assertRaises(TimeoutError):
                future.result(timeout=0.25)
            blocker.commit()
            with self.assertRaises(HTTPException) as error:
                future.result(timeout=5)
            self.assertEqual(error.exception.status_code, 403)
            self.assertEqual(get_selection(self.db, 100, 1), {"source_ids": []})
        finally:
            blocker.rollback()
            blocker.close()
            pool.shutdown(wait=True)

    def test_database_guards_and_source_deletion(self):
        self.replace()
        for statement in (
            "INSERT INTO hunt_workspace_data_sources VALUES (3000, 1)",
            "INSERT INTO hunt_workspace_data_sources VALUES (5000, 1)",
            "UPDATE missions SET visibility = 'restricted' WHERE id = 100",
            "UPDATE mission_hunts SET is_workspace = FALSE WHERE id = 1000",
            "UPDATE mission_hunts SET mission_id = 300 WHERE id = 1000",
        ):
            with self.subTest(statement=statement), self.assertRaises(psycopg2.Error):
                with self.connect() as conn, conn.cursor() as cur:
                    cur.execute(statement)
        with self.connect() as conn, conn.cursor() as cur:
            cur.execute("DELETE FROM external_data_sources WHERE id = 1")
        self.assertEqual(get_selection(self.db, 100, 1), {"source_ids": []})


if __name__ == "__main__":
    unittest.main()

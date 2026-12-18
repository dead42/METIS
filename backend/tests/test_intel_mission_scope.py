"""Intel scope regressions; real SQL cases require explicit disposable-DB opt-in."""
import os
import pathlib
import sys
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from fastapi import HTTPException
from pydantic import ValidationError

from database import DatabaseHandler
from db_management import DatabaseManager, FK_REMAP_CONFIG, _validate_restored_intel_origins
from models import IntelRequestCreate


class IntelMissionScopeTests(unittest.TestCase):
    def handler(self):
        cursor = Mock()
        conn = Mock()
        conn.cursor.return_value = cursor
        handler = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
        return handler, conn, cursor

    def test_request_origin_is_optional_and_positive(self):
        self.assertIsNone(IntelRequestCreate(investigation_id=1, title="Synthetic").origin_mission_id)
        with self.assertRaises(ValidationError):
            IntelRequestCreate(investigation_id=1, title="Synthetic", origin_mission_id=0)

    def test_global_lists_all_scoped_list_and_stats_validate_and_filter(self):
        db, _, cursor = self.handler()
        cursor.fetchall.return_value = []
        cursor.fetchone.return_value = {"total": 0}
        with patch("database.get_mission") as get_mission:
            DatabaseHandler.list_intel_requests(db)
            self.assertNotIn("origin_mission_id = %s", cursor.execute.call_args.args[0])
            get_mission.assert_not_called()
            DatabaseHandler.list_intel_requests(db, {"status": "submitted"}, mission_id=7, analyst_id=2)
            self.assertIn("ir.origin_mission_id = %s", cursor.execute.call_args.args[0])
            self.assertEqual(cursor.execute.call_args.args[1], [7, "submitted"])
            DatabaseHandler.get_intel_request_stats(db, mission_id=7, analyst_id=2)
            self.assertIn("WHERE origin_mission_id = %s", cursor.execute.call_args.args[0])
            self.assertEqual(get_mission.call_count, 2)

    def test_scoped_reads_and_writes_propagate_mission_rejection(self):
        db, conn, cursor = self.handler()
        with patch("database.get_mission", side_effect=HTTPException(404, "Mission not found")):
            with self.assertRaises(HTTPException):
                DatabaseHandler.list_intel_requests(db, mission_id=7, analyst_id=2)
        with patch("database.require_shared_origin", side_effect=HTTPException(403, "Denied")):
            with self.assertRaises(HTTPException):
                DatabaseHandler.create_intel_request(db, {"origin_mission_id": 7, "requested_by_id": 2})
        conn.rollback.assert_called_once()
        cursor.execute.assert_not_called()

    def test_creation_history_failure_rolls_back_before_success(self):
        db, conn, cursor = self.handler()
        cursor.fetchone.return_value = {"id": 42}
        def execute(query, *args):
            if "INSERT INTO investigation_comments" in query:
                raise RuntimeError("synthetic history failure")
        cursor.execute.side_effect = execute
        with patch("database.require_shared_origin") as require:
            ok, _ = DatabaseHandler.create_intel_request(db, {
                "investigation_id": 3, "title": "Synthetic", "requested_by": "Actor",
                "requested_by_id": 2, "origin_mission_id": 7,
            }, _investigation_history=True)
        self.assertFalse(ok)
        require.assert_called_once_with(cursor, 7, 2)
        conn.rollback.assert_called_once()
        conn.commit.assert_not_called()

    def test_import_requires_mission_and_investigation_dependencies(self):
        self.assertEqual(FK_REMAP_CONFIG["intel_requests"]["origin_mission_id"], "missions")
        dump = "INSERT INTO intel_requests (id, investigation_id, origin_mission_id) VALUES (10, 5, 20);"
        manager = DatabaseManager({})
        with self.assertRaisesRegex(ValueError, "investigations.*missions"):
            manager._import_merge(dump, Mock(), Mock(), {}, "fixture", selected_tables={"intel_requests"})
        with self.assertRaisesRegex(ValueError, "included shared missions"):
            manager._import_merge(dump, Mock(), Mock(), {}, "fixture",
                                  selected_tables={"intel_requests", "investigations", "missions"})

    def test_restore_rejects_invalid_mission_or_investigation(self):
        cursor = Mock()
        cursor.fetchone.return_value = (1,)
        with self.assertRaisesRegex(ValueError, "intel_requests mission origin"):
            _validate_restored_intel_origins(cursor)
        self.assertIn("i.id IS NULL", cursor.execute.call_args.args[0])


@unittest.skipUnless(os.getenv("METIS_DISPOSABLE_INTEL_TEST") == "1", "Requires explicit disposable database opt-in")
class IntelMissionPostgresTests(unittest.TestCase):
    def setUp(self):
        import psycopg2

        expected = {
            "DATABASE_HOST": "127.0.0.1",
            "DATABASE_PORT": "1978",
            "DATABASE_NAME": "resource_scope_disposable",
            "DATABASE_USER": "postgres",
        }
        for key, value in expected.items():
            if os.environ.get(key) != value:
                raise RuntimeError(f"{key} must point to the explicitly authorized disposable database")
        password = os.environ.get("DATABASE_PASSWORD")
        if not password:
            raise RuntimeError("DATABASE_PASSWORD must be explicitly set")
        self.config = dict(host=expected["DATABASE_HOST"], port=int(expected["DATABASE_PORT"]),
                           dbname=expected["DATABASE_NAME"], user=expected["DATABASE_USER"],
                           password=password, connect_timeout=5)
        self.schema = "intel_scope_test_" + uuid.uuid4().hex
        self.root = psycopg2.connect(**self.config)
        self.root.autocommit = True
        self.addCleanup(self.cleanup_schema)
        with self.root.cursor() as cur:
            cur.execute(f'CREATE SCHEMA "{self.schema}"')
            cur.execute(f'SET search_path TO "{self.schema}"')
            cur.execute("""
                CREATE TABLE analyst_profiles (
                    id SERIAL PRIMARY KEY, email TEXT, imported_from TEXT, imported_at TIMESTAMP);
                INSERT INTO analyst_profiles (id, email) VALUES
                    (1, 'one@example.invalid'), (2, 'two@example.invalid');
                CREATE TABLE missions (
                    id SERIAL PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'threat_hunt',
                    visibility TEXT NOT NULL, owner_id INTEGER NOT NULL REFERENCES analyst_profiles(id),
                    archived_at TIMESTAMPTZ
                );
                INSERT INTO missions (id, name, visibility, owner_id, archived_at) VALUES
                    (11, 'alpha', 'shared', 1, NULL), (12, 'private', 'restricted', 1, NULL),
                    (13, 'archive', 'shared', 1, now()), (14, 'other', 'shared', 2, NULL),
                    (15, 'beta', 'shared', 1, NULL);
                SELECT setval(pg_get_serial_sequence('missions', 'id'), 15);
                SELECT setval(pg_get_serial_sequence('analyst_profiles', 'id'), 2);
                CREATE TABLE hunt_operations (id INTEGER PRIMARY KEY, created_by INTEGER);
                CREATE TABLE hunt_team_members (hunt_id INTEGER, analyst_id INTEGER);
                CREATE TABLE mission_members (mission_id INTEGER, analyst_id INTEGER);
                CREATE TABLE mission_hunts (mission_id INTEGER, hunt_id INTEGER, is_workspace BOOLEAN);
                CREATE TABLE investigations (
                    id SERIAL PRIMARY KEY, title TEXT NOT NULL, status TEXT,
                    locked_for_editing BOOLEAN DEFAULT FALSE, locked_for_deletion BOOLEAN DEFAULT FALSE,
                    imported_from TEXT, imported_at TIMESTAMP
                );
                INSERT INTO investigations (title, status) VALUES ('Synthetic investigation', 'open');
                CREATE TABLE investigation_comments (
                    id SERIAL PRIMARY KEY, investigation_id INTEGER, analyst TEXT, analyst_id INTEGER,
                    comment TEXT, comment_type TEXT
                );
                CREATE TABLE intel_requests (
                    id SERIAL PRIMARY KEY, investigation_id INTEGER NOT NULL REFERENCES investigations(id),
                    title TEXT NOT NULL, request_type TEXT DEFAULT 'threat_intel',
                    priority TEXT DEFAULT 'medium', status TEXT DEFAULT 'submitted', description TEXT,
                    context_snapshot JSONB DEFAULT '{}', requested_by_id INTEGER, requested_by TEXT NOT NULL,
                    assigned_to_id INTEGER, assigned_to TEXT, assigned_by_id INTEGER, assigned_by TEXT,
                    due_date TIMESTAMP, response_summary TEXT, created_at TIMESTAMP DEFAULT now(),
                    updated_at TIMESTAMP DEFAULT now(), completed_at TIMESTAMP,
                    imported_from TEXT, imported_at TIMESTAMP
                );
                INSERT INTO intel_requests (investigation_id, title, requested_by)
                    VALUES (1, 'legacy', 'Synthetic');
            """)
            self.migration = (pathlib.Path(__file__).resolve().parents[1] /
                              "migrations/0030_intel_request_mission_origin.sql").read_text(encoding="utf-8")
            cur.execute(self.migration)
        self.db = SimpleNamespace(get_connection=self.connect, return_connection=lambda conn: conn.close())

    def cleanup_schema(self):
        from psycopg2 import sql
        try:
            with self.root.cursor() as cur:
                cur.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(self.schema)))
        finally:
            self.root.close()

    def connect(self):
        import psycopg2
        conn = psycopg2.connect(**self.config, options=f"-c search_path={self.schema}")
        self.addCleanup(conn.close)
        return conn

    def test_upgrade_preserves_legacy_and_database_guards(self):
        import psycopg2
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT origin_mission_id FROM intel_requests WHERE title = 'legacy'")
                self.assertIsNone(cur.fetchone()[0])
                cur.execute(self.migration)
                cur.execute("""INSERT INTO intel_requests (investigation_id, title, requested_by, origin_mission_id)
                               VALUES (1, 'alpha request', 'Synthetic', 11)""")
        for query in (
            "INSERT INTO intel_requests (investigation_id, title, requested_by, origin_mission_id) VALUES (1, 'blocked', 'Synthetic', 12)",
            "UPDATE intel_requests SET origin_mission_id = 12 WHERE title = 'legacy'",
            "UPDATE missions SET visibility = 'restricted' WHERE id = 11",
            "DELETE FROM missions WHERE id = 11",
        ):
            with self.subTest(query=query), self.connect() as conn:
                with self.assertRaises(psycopg2.Error):
                    with conn.cursor() as cur:
                        cur.execute(query)
                conn.rollback()

    def test_upgrade_rejects_invalid_existing_origin_without_changing_it(self):
        import psycopg2
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SET LOCAL session_replication_role = 'replica'")
                cur.execute("UPDATE intel_requests SET origin_mission_id = 12 WHERE title = 'legacy'")
        with self.connect() as conn:
            with self.assertRaises(psycopg2.Error):
                with conn.cursor() as cur:
                    cur.execute(self.migration)
            conn.rollback()
            with conn.cursor() as cur:
                cur.execute("SELECT origin_mission_id FROM intel_requests WHERE title = 'legacy'")
                self.assertEqual(cur.fetchone()[0], 12)

    def test_scope_creation_stats_access_and_atomic_history(self):
        payload = {"investigation_id": 1, "title": "alpha request", "requested_by": "Synthetic",
                   "requested_by_id": 1, "origin_mission_id": 11}
        ok, alpha = DatabaseHandler.create_intel_request(self.db, payload, _investigation_history=True)
        self.assertTrue(ok)
        ok, beta = DatabaseHandler.create_intel_request(
            self.db, {**payload, "title": "beta request", "origin_mission_id": 15})
        self.assertTrue(ok)
        self.assertEqual(len(DatabaseHandler.list_intel_requests(self.db)), 3)
        self.assertEqual([x["id"] for x in DatabaseHandler.list_intel_requests(
            self.db, mission_id=11, analyst_id=1)], [alpha["id"]])
        self.assertEqual([x["id"] for x in DatabaseHandler.list_intel_requests(
            self.db, {"investigation_id": 1}, mission_id=15, analyst_id=1)], [beta["id"]])
        self.assertEqual(DatabaseHandler.get_intel_request_stats(self.db)["total"], 3)
        self.assertEqual(DatabaseHandler.get_intel_request_stats(self.db, mission_id=11, analyst_id=1)["total"], 1)
        for read in (DatabaseHandler.list_intel_requests, DatabaseHandler.get_intel_request_stats):
            with self.assertRaises(HTTPException) as error:
                read(self.db, mission_id=12, analyst_id=2)
            self.assertEqual(error.exception.status_code, 404)
        for mission, actor, status in ((12, 2, 404), (12, 1, 409), (13, 1, 409), (14, 1, 403), (999, 1, 404)):
            with self.subTest(mission=mission, actor=actor):
                with self.assertRaises(HTTPException) as error:
                    DatabaseHandler.create_intel_request(
                        self.db, {**payload, "origin_mission_id": mission, "requested_by_id": actor})
                self.assertEqual(error.exception.status_code, status)
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM investigation_comments")
                self.assertEqual(cur.fetchone()[0], 1)
                cur.execute("""CREATE FUNCTION reject_intel_history() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'synthetic history failure'; END; $$;
                    CREATE TRIGGER reject_intel_history BEFORE INSERT ON investigation_comments
                    FOR EACH ROW EXECUTE FUNCTION reject_intel_history()""")
        ok, _ = DatabaseHandler.create_intel_request(
            self.db, {**payload, "title": "rolled back"}, _investigation_history=True)
        self.assertFalse(ok)
        self.assertEqual(len(DatabaseHandler.list_intel_requests(self.db)), 3)

    def test_restore_validation_rejects_trigger_bypasses(self):
        with self.connect() as conn:
            with conn.cursor() as cur:
                _validate_restored_intel_origins(cur)
                cur.execute("SET LOCAL session_replication_role = 'replica'")
                cur.execute("""INSERT INTO intel_requests (investigation_id, title, requested_by, origin_mission_id)
                               VALUES (1, 'invalid private', 'Synthetic', 12)""")
                with self.assertRaisesRegex(ValueError, "intel_requests mission origin"):
                    _validate_restored_intel_origins(cur)
            conn.rollback()
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SET LOCAL session_replication_role = 'replica'")
                cur.execute("""INSERT INTO intel_requests (investigation_id, title, requested_by, origin_mission_id)
                               VALUES (999, 'missing investigation', 'Synthetic', 11)""")
                with self.assertRaisesRegex(ValueError, "intel_requests mission origin"):
                    _validate_restored_intel_origins(cur)
            conn.rollback()

    def test_merge_remaps_mission_and_investigation_without_using_colliding_ids(self):
        class SchemaBoundCursor:
            """Limit the importer's global sequence sweep to this throwaway schema."""
            def __init__(self, cursor):
                self.cursor = cursor

            def execute(self, query, *args):
                if isinstance(query, str) and "WHERE c.relkind = 'S'" in query:
                    query += " AND t.relnamespace = current_schema()::regnamespace"
                return self.cursor.execute(query, *args)

            def __getattr__(self, name):
                return getattr(self.cursor, name)

        dump = """
            INSERT INTO analyst_profiles (id, email) VALUES (101, 'source@example.invalid');
            INSERT INTO missions (id, name, kind, visibility, owner_id)
                VALUES (11, 'imported mission', 'threat_hunt', 'shared', 101);
            INSERT INTO investigations (id, title, status) VALUES (1, 'imported investigation', 'open');
            INSERT INTO intel_requests (id, investigation_id, title, requested_by, origin_mission_id)
                VALUES (999, 1, 'imported request', 'Synthetic', 11);
        """
        with self.connect() as conn:
            with conn.cursor() as cur:
                result = DatabaseManager({})._import_merge(
                    dump, SchemaBoundCursor(cur), conn, {"tables_processed": {}, "errors": []}, "synthetic-source")
                self.assertEqual(result, (4, 0, 0))
                cur.execute("""SELECT r.origin_mission_id, m.name, r.investigation_id, i.title
                    FROM intel_requests r JOIN missions m ON m.id = r.origin_mission_id
                    JOIN investigations i ON i.id = r.investigation_id WHERE r.title = 'imported request'""")
                mission_id, name, investigation_id, title = cur.fetchone()
                self.assertNotEqual(mission_id, 11)
                self.assertNotEqual(investigation_id, 1)
                self.assertEqual((name, title), ("imported mission", "imported investigation"))
            conn.rollback()

    def test_merge_missing_investigation_mapping_fails_without_orphan_or_reassignment(self):
        dump = """
            INSERT INTO analyst_profiles (id, email) VALUES (101, 'source@example.invalid');
            INSERT INTO missions (id, name, kind, visibility, owner_id)
                VALUES (11, 'imported mission', 'threat_hunt', 'shared', 101);
            INSERT INTO intel_requests (id, investigation_id, title, requested_by, origin_mission_id)
                VALUES (999, 1, 'must not import', 'Synthetic', 11);
        """
        with self.connect() as conn:
            with conn.cursor() as cur:
                with self.assertRaisesRegex(ValueError, "Cannot remap intel request investigation"):
                    DatabaseManager({})._import_merge(
                        dump, cur, conn, {"tables_processed": {}, "errors": []}, "synthetic-source")
            conn.rollback()
            with conn.cursor() as cur:
                cur.execute("SELECT title, origin_mission_id FROM intel_requests ORDER BY id")
                self.assertEqual(cur.fetchall(), [("legacy", None)])
                cur.execute("SELECT count(*) FROM missions WHERE name = 'imported mission'")
                self.assertEqual(cur.fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()

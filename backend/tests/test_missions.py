import pathlib
import os
import sys
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from types import SimpleNamespace
from unittest.mock import Mock

BACKEND_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi import HTTPException

from db_management import DatabaseManager
from database import DatabaseHandler
from missions import (
    build_mission_router, get_mission, install_mission_schema,
    mission_transaction, require_shared_origin, resolve_hunt_workspace, work_list_scope,
)


class MissionAccessTests(unittest.TestCase):
    def test_nonmember_cannot_distinguish_restricted_mission_from_missing(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"visibility": "restricted", "can_edit": False, "owner_id": 1},
            None,
            None,
        ]
        for mission_id in (1, 2):
            with self.assertRaises(HTTPException) as error:
                get_mission(cursor, mission_id, 9)
            self.assertEqual((error.exception.status_code, error.exception.detail), (404, "Mission not found"))

    def test_archived_mission_preserves_read_access_but_blocks_record_writes(self):
        cursor = Mock()
        cursor.fetchone.return_value = {
            "visibility": "restricted", "owner_id": 2, "archived_at": "2026-01-01",
        }
        self.assertTrue(get_mission(cursor, 1, 2)["can_edit"])
        with self.assertRaises(HTTPException) as error:
            get_mission(cursor, 1, 2, write=True)
        self.assertEqual(error.exception.status_code, 409)

    def test_native_records_require_membership_in_an_active_shared_mission(self):
        cursor = Mock()
        for scenario, status in (
            ((("restricted", None, 2),), 409),
            ((("restricted", None, 1), None), 404),
            ((("shared", None, 1), None), 403),
            ((("shared", "2026-01-01", 2),), 409),
        ):
            with self.subTest(scenario=scenario):
                cursor.fetchone.side_effect = scenario
                with self.assertRaises(HTTPException) as error:
                    require_shared_origin(cursor, 1, 2)
                self.assertEqual(error.exception.status_code, status)
        cursor.fetchone.side_effect = [("shared", None, 1), (1,)]
        require_shared_origin(cursor, 1, 2)


class MissionImportTests(unittest.TestCase):
    def test_selecting_cases_requires_missions_if_the_dump_has_mission_origins(self):
        manager = DatabaseManager({})
        cursor = Mock()
        with self.assertRaisesRegex(ValueError, "mission dependencies: missions"):
            manager._import_merge(
                "INSERT INTO investigations (id, origin_mission_id) VALUES (10, 20);",
                cursor, Mock(), {}, "fixture", selected_tables={"investigations"},
            )
        cursor.execute.assert_not_called()

    def test_selecting_missions_requires_categories_for_linked_records(self):
        manager = DatabaseManager({})
        cursor = Mock()
        with self.assertRaisesRegex(ValueError, "mission dependencies: ipam_entries"):
            manager._import_merge(
                "INSERT INTO mission_assets (id, mission_id, asset_id) VALUES (10, 20, 30);",
                cursor, Mock(), {}, "fixture", selected_tables={"missions", "mission_assets"},
            )
        cursor.execute.assert_not_called()


class MissionWorkListTests(unittest.TestCase):
    def test_shared_scope_includes_origins_and_links(self):
        cursor = Mock()
        cursor.fetchone.return_value = {"id": 8, "owner_id": 2, "visibility": "shared"}
        sql, params = work_list_scope(cursor, "hunts", "h", 8, 2, False)
        self.assertIn("h.origin_mission_id = %s OR", sql)
        self.assertIn("link.hunt_id = h.id", sql)
        self.assertEqual(params, [8, 8])

    def test_restricted_scope_only_includes_links_and_requires_membership(self):
        cursor = Mock()
        mission = {"id": 8, "owner_id": 2, "visibility": "restricted"}
        cursor.fetchone.side_effect = [mission, (1,), mission, None]
        sql, params = work_list_scope(cursor, "investigations", "investigations", 8, 3, False)
        self.assertNotIn("origin_mission_id", sql)
        self.assertIn("link.investigation_id = investigations.id", sql)
        self.assertEqual(params, [8])
        with self.assertRaises(HTTPException) as error:
            work_list_scope(cursor, "investigations", "investigations", 8, 3, False)
        self.assertEqual(error.exception.status_code, 404)

    def test_global_work_list_excludes_mission_origins_without_a_membership_lookup(self):
        cursor = Mock()
        self.assertEqual(work_list_scope(cursor, "hunts", "h", None, None, True),
                         ("h.origin_mission_id IS NULL", []))
        cursor.execute.assert_not_called()


class HuntWorkspaceUnitTests(unittest.TestCase):
    def test_missing_or_template_hunt_does_not_write(self):
        cursor = Mock()
        cursor.fetchone.return_value = None
        with self.assertRaises(HTTPException) as error:
            resolve_hunt_workspace(cursor, 5, 9)
        self.assertEqual(error.exception.status_code, 404)
        self.assertEqual(cursor.execute.call_count, 1)
        self.assertIn("'_template'", cursor.execute.call_args.args[0])

    def test_creation_is_minimal_and_creator_owned_not_actor_owned(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"id": 5, "title": "x" * 500}, None,
            {"workspace_owner_id": 1}, {"id": 12},
        ]
        self.assertEqual(resolve_hunt_workspace(cursor, 5, 9), {"hunt_id": 5, "mission_id": 12})
        self.assertEqual(cursor.execute.call_args_list[3].args[1], ("x" * 160, 1))
        self.assertIn("'shared'", cursor.execute.call_args_list[3].args[0])
        self.assertIn("is_workspace", cursor.execute.call_args.args[0])
        self.assertFalse(any("origin_mission_id" in call.args[0] for call in cursor.execute.call_args_list))

    def test_existing_restricted_mapping_is_not_disclosed(self):
        cursor = Mock()
        cursor.fetchone.side_effect = [
            {"id": 5, "title": "hunt"}, {"mission_id": 12},
            {"owner_id": 1, "visibility": "restricted"}, None,
        ]
        with self.assertRaises(HTTPException) as error:
            resolve_hunt_workspace(cursor, 5, 9)
        self.assertEqual((error.exception.status_code, error.exception.detail), (404, "Mission not found"))
        self.assertFalse(any("INSERT" in call.args[0] for call in cursor.execute.call_args_list))

    def test_failed_commit_is_propagated_and_connection_returned(self):
        db = Mock()
        conn = db.get_connection.return_value
        conn.__enter__ = Mock(return_value=conn)
        conn.__exit__ = Mock(side_effect=RuntimeError("commit failed"))
        cursor_context = Mock()
        cursor_context.__enter__ = Mock(return_value=Mock())
        cursor_context.__exit__ = Mock(return_value=False)
        conn.cursor.return_value = cursor_context
        with self.assertRaisesRegex(RuntimeError, "commit failed"):
            with mission_transaction(db):
                pass
        db.return_connection.assert_called_once_with(conn)


class HuntWorkspaceOwnershipUnitTests(unittest.TestCase):
    def handler(self, missions, target=True):
        cursor = Mock()
        cursor.rowcount = 0
        cursor.fetchone.side_effect = [
            {"id": 1, "email": "synthetic@example.test", "first_name": "Old", "last_name": "Owner"},
            {"id": 2, "first_name": "New", "last_name": "Owner"} if target else None,
        ]
        cursor.fetchall.side_effect = [[{"id": 10, "created_by": 1}], missions, [], []]
        conn = Mock()
        conn.cursor.return_value = cursor
        db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
        return db, conn, cursor

    def test_hard_delete_requires_replacement_and_preserves_legacy_missions(self):
        for missions, replacement, expected in (
            ([{"id": 20, "owner_id": 1, "hunt_id": 10, "created_by": 1}], None, "replacement"),
            ([{"id": 21, "owner_id": 1, "hunt_id": None, "created_by": None}], 2, "legacy"),
            ([{"id": 20, "owner_id": 1, "hunt_id": 10, "created_by": 3}], 2, "mismatched"),
        ):
            with self.subTest(expected=expected):
                db, conn, cursor = self.handler(missions)
                result = DatabaseHandler.hard_delete_analyst(db, 1, replacement, 9, "Actor")
                self.assertEqual(result["status_code"], 409)
                self.assertIn(expected, result["error"].lower())
                conn.rollback.assert_called_once()
                conn.commit.assert_not_called()
                self.assertFalse(any("DELETE FROM analyst_profiles" in c.args[0] for c in cursor.execute.call_args_list))

    def test_hard_delete_transfers_workspace_and_records_actor_in_same_commit(self):
        db, conn, cursor = self.handler([{"id": 20, "owner_id": 1, "hunt_id": 10, "created_by": 1}])
        result = DatabaseHandler.hard_delete_analyst(db, 1, 2, 9, "Actor")
        self.assertTrue(result["success"])
        commands = cursor.execute.call_args_list
        hunt = next(i for i, c in enumerate(commands) if "UPDATE hunt_operations SET created_by = %s" in c.args[0])
        mission = next(i for i, c in enumerate(commands) if "UPDATE missions SET owner_id" in c.args[0])
        history = next(i for i, c in enumerate(commands) if "INSERT INTO hunt_comments" in c.args[0])
        self.assertLess(hunt, mission)
        self.assertLess(mission, history)
        self.assertEqual(commands[history].args[1][:2], (10, 9))
        conn.commit.assert_called_once()

    def test_hard_delete_history_failure_rolls_back(self):
        db, conn, cursor = self.handler([{"id": 20, "owner_id": 1, "hunt_id": 10, "created_by": 1}])
        def execute(query, *args):
            if "INSERT INTO hunt_comments" in query:
                raise RuntimeError("synthetic history failure")
        cursor.execute.side_effect = execute
        result = DatabaseHandler.hard_delete_analyst(db, 1, 2, 9, "Actor")
        self.assertFalse(result["success"])
        conn.rollback.assert_called_once()
        conn.commit.assert_not_called()

    def test_team_mutations_recheck_owner_after_lock(self):
        for action in ("add", "delete"):
            conn = Mock()
            cursor = conn.cursor.return_value
            cursor.fetchone.return_value = (2,)  # current creator changed since route check
            db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
            with self.subTest(action=action), self.assertRaises(HTTPException) as error:
                if action == "add":
                    DatabaseHandler.add_hunt_team_member(db, 10, {"analyst_id": 3}, actor_id=1)
                else:
                    DatabaseHandler.delete_hunt_team_member(db, 4, hunt_id=10, actor_id=1)
            self.assertEqual(error.exception.status_code, 403)
            self.assertIn("FOR NO KEY UPDATE", cursor.execute.call_args_list[1].args[0])
            conn.rollback.assert_called_once()
            conn.commit.assert_not_called()

    def test_transfer_rechecks_actor_after_lock(self):
        conn = Mock()
        cursor = conn.cursor.return_value
        cursor.fetchone.return_value = {"created_by": 2}
        db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
        with self.assertRaises(HTTPException) as error:
            DatabaseHandler.transfer_hunt_ownership(db, 10, 3, 1, "Actor")
        self.assertEqual(error.exception.status_code, 403)
        self.assertIn("FOR UPDATE", cursor.execute.call_args.args[0])
        conn.rollback.assert_called_once()
        conn.commit.assert_not_called()


@unittest.skipUnless(os.getenv("HUNT_WORKSPACE_TEST_DSN"), "Requires an explicit disposable database DSN")
class HuntWorkspaceDatabaseTests(unittest.TestCase):
    """Synthetic per-test schemas only; never use the application database config."""

    def setUp(self):
        import psycopg2
        self.schema = "workspace_test_" + uuid.uuid4().hex
        self.dsn = os.environ["HUNT_WORKSPACE_TEST_DSN"]
        self.conn = psycopg2.connect(self.dsn)
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute(f'CREATE SCHEMA "{self.schema}"; SET search_path TO "{self.schema}"')
                cursor.execute("""
                    CREATE TABLE analyst_profiles (
                        id INTEGER PRIMARY KEY, first_name TEXT, last_name TEXT,
                        email TEXT, is_active BOOLEAN DEFAULT TRUE);
                    INSERT INTO analyst_profiles (id, first_name, last_name, email) VALUES
                        (1, 'One', 'User', 'one@example.test'), (2, 'Two', 'User', 'two@example.test'),
                        (3, 'Three', 'User', 'three@example.test');
                    CREATE TABLE investigations (id SERIAL PRIMARY KEY, title TEXT);
                    CREATE TABLE hunt_operations (
                        id SERIAL PRIMARY KEY, title TEXT, tags JSONB DEFAULT '[]', created_by INTEGER,
                        lead_analyst_id INTEGER,
                        updated_at TIMESTAMP);
                    CREATE TABLE hunt_team_members (hunt_id INTEGER, analyst_id INTEGER, id SERIAL PRIMARY KEY);
                    CREATE TABLE hunt_comments (hunt_id INTEGER, analyst_id INTEGER, content TEXT, comment_type TEXT);
                    CREATE TABLE ipam_entries (
                        id SERIAL PRIMARY KEY, system_name TEXT, network TEXT, device_type TEXT);
                """)
                install_mission_schema(cursor)
                cursor.execute((BACKEND_DIR / "migrations/0027_hunt_workspaces.sql").read_text())
                cursor.execute("INSERT INTO hunt_operations (title, created_by) VALUES ('synthetic hunt', 1), ('new hunt', 1)")
        self.db = SimpleNamespace(get_connection=self.connect, return_connection=lambda conn: conn.close())

    def connect(self):
        import psycopg2
        return psycopg2.connect(self.dsn, options=f"-c search_path={self.schema}")

    def tearDown(self):
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute(f'DROP SCHEMA "{self.schema}" CASCADE')
        self.conn.close()

    def resolve(self, hunt_id=1, actor=1):
        with mission_transaction(self.db) as cursor:
            return resolve_hunt_workspace(cursor, hunt_id, actor)

    def test_write_and_revocation_serialize_in_both_orders(self):
        mission_id = self.resolve()["mission_id"]
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("INSERT INTO hunt_team_members (hunt_id, analyst_id) VALUES (1, 2) RETURNING id")
                member_id = cursor.fetchone()[0]
        started = threading.Event()

        def revoke():
            started.set()
            return DatabaseHandler.delete_hunt_team_member(self.db, member_id, 1)

        with ThreadPoolExecutor(max_workers=1) as pool:
            with mission_transaction(self.db) as cursor:
                get_mission(cursor, mission_id, 2, write=True)
                pending = pool.submit(revoke)
                self.assertTrue(started.wait(5))
                with self.assertRaises(TimeoutError):
                    pending.result(timeout=0.25)
                cursor.execute("""INSERT INTO mission_observations (mission_id, asset_label, note)
                                  VALUES (%s, 'synthetic', 'authorized before revocation')""", (mission_id,))
            self.assertTrue(pending.result(timeout=5))

        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("INSERT INTO hunt_team_members (hunt_id, analyst_id) VALUES (1, 2)")
        blocker = self.connect()
        started.clear()

        def write():
            started.set()
            with mission_transaction(self.db) as cursor:
                get_mission(cursor, mission_id, 2, write=True)

        pool = ThreadPoolExecutor(max_workers=1)
        try:
            with blocker.cursor() as cursor:
                cursor.execute("SELECT id FROM hunt_operations WHERE id = 1 FOR NO KEY UPDATE")
                cursor.execute("DELETE FROM hunt_team_members WHERE hunt_id = 1 AND analyst_id = 2")
            pending = pool.submit(write)
            self.assertTrue(started.wait(5))
            with self.assertRaises(TimeoutError):
                pending.result(timeout=0.25)
            blocker.commit()
            with self.assertRaises(HTTPException) as error:
                pending.result(timeout=5)
            self.assertEqual(error.exception.status_code, 403)
        finally:
            blocker.close()
            pool.shutdown(wait=True)

    def test_transfer_moves_only_dedicated_workspace_and_preserves_explicit_members(self):
        workspace = self.resolve()["mission_id"]
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("""INSERT INTO missions (name, kind, visibility, owner_id)
                                  VALUES ('legacy', 'threat_hunt', 'restricted', 1) RETURNING id""")
                legacy = cursor.fetchone()[0]
                cursor.execute("INSERT INTO mission_hunts (mission_id, hunt_id) VALUES (%s, 1)", (legacy,))
                cursor.execute("INSERT INTO mission_members (mission_id, analyst_id) VALUES (%s, 1)", (workspace,))
                cursor.execute("UPDATE missions SET visibility = 'restricted' WHERE id = %s", (workspace,))
        self.assertTrue(DatabaseHandler.transfer_hunt_ownership(self.db, 1, 2, 1, 'Actor'))
        with self.conn.cursor() as cursor:
            cursor.execute("SELECT created_by FROM hunt_operations WHERE id = 1")
            self.assertEqual(cursor.fetchone()[0], 2)
            cursor.execute("SELECT owner_id FROM missions WHERE id = %s", (workspace,))
            self.assertEqual(cursor.fetchone()[0], 2)
            cursor.execute("SELECT owner_id FROM missions WHERE id = %s", (legacy,))
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute("SELECT analyst_id, content FROM hunt_comments WHERE hunt_id = 1")
            actor, history = cursor.fetchone()
            self.assertEqual(actor, 1)
            self.assertIn(f"workspace #{workspace}", history)
        with mission_transaction(self.db) as cursor:
            self.assertTrue(get_mission(cursor, workspace, 1, write=True)["can_edit"])
            self.assertTrue(get_mission(cursor, workspace, 2, owner=True)["can_edit"])

    def test_transfer_rejects_stale_owner_and_history_failure_rolls_back(self):
        workspace = self.resolve()["mission_id"]
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("UPDATE missions SET owner_id = 3 WHERE id = %s", (workspace,))
        with self.assertRaises(HTTPException) as error:
            DatabaseHandler.transfer_hunt_ownership(self.db, 1, 2, 1, 'Actor')
        self.assertEqual(error.exception.status_code, 409)
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("UPDATE missions SET owner_id = 1 WHERE id = %s", (workspace,))
                cursor.execute("""CREATE FUNCTION reject_history() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'synthetic history failure'; END; $$;
                    CREATE TRIGGER reject_history BEFORE INSERT ON hunt_comments
                    FOR EACH ROW EXECUTE FUNCTION reject_history()""")
        self.assertFalse(DatabaseHandler.transfer_hunt_ownership(self.db, 1, 2, 1, 'Actor'))
        with self.conn.cursor() as cursor:
            cursor.execute("SELECT created_by FROM hunt_operations WHERE id = 1")
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute("SELECT owner_id FROM missions WHERE id = %s", (workspace,))
            self.assertEqual(cursor.fetchone()[0], 1)

    def test_hard_delete_conflict_and_history_failure_keep_both_owners(self):
        workspace = self.resolve()["mission_id"]
        result = DatabaseHandler.hard_delete_analyst(self.db, 1, None, 3, "Actor")
        self.assertEqual(result["status_code"], 409)
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("""CREATE FUNCTION reject_delete_history() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'synthetic history failure'; END; $$;
                    CREATE TRIGGER reject_delete_history BEFORE INSERT ON hunt_comments
                    FOR EACH ROW EXECUTE FUNCTION reject_delete_history()""")
        result = DatabaseHandler.hard_delete_analyst(self.db, 1, 2, 3, "Actor")
        self.assertFalse(result["success"])
        with self.conn.cursor() as cursor:
            cursor.execute("SELECT created_by FROM hunt_operations WHERE id = 1")
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute("SELECT owner_id FROM missions WHERE id = %s", (workspace,))
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute("SELECT id FROM analyst_profiles WHERE id = 1")
            self.assertEqual(cursor.fetchone()[0], 1)

    def test_concurrent_resolution_creates_exactly_one_workspace(self):
        with ThreadPoolExecutor(max_workers=6) as executor:
            results = list(executor.map(lambda actor: self.resolve(actor=actor), [1, 2, 3, 1, 2, 3]))
        self.assertEqual(len({r["mission_id"] for r in results}), 1)
        with self.conn.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM missions")
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute("SELECT COUNT(*) FROM mission_hunts WHERE is_workspace")
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute("SELECT COUNT(*) FROM mission_members")
            self.assertEqual(cursor.fetchone()[0], 0)

    def test_resolution_waiting_on_transfer_uses_current_creator(self):
        blocker = self.connect()
        pool = ThreadPoolExecutor(max_workers=1)
        started = threading.Event()

        def resolve():
            started.set()
            return self.resolve(actor=3)

        try:
            with blocker.cursor() as cursor:
                cursor.execute("UPDATE hunt_operations SET created_by = 2 WHERE id = 1")
            pending = pool.submit(resolve)
            self.assertTrue(started.wait(5))
            with self.assertRaises(TimeoutError):
                pending.result(timeout=0.25)
            blocker.commit()
            result = pending.result(timeout=5)
        finally:
            blocker.close()
            pool.shutdown(wait=True)
        with self.conn.cursor() as cursor:
            cursor.execute("SELECT owner_id FROM missions WHERE id = %s", (result["mission_id"],))
            self.assertEqual(cursor.fetchone()[0], 2)

    def test_legacy_origin_and_restricted_link_are_not_adopted(self):
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("""
                    INSERT INTO missions (name, kind, visibility, owner_id)
                    VALUES ('legacy', 'threat_hunt', 'shared', 1),
                           ('secret', 'threat_hunt', 'restricted', 1);
                    UPDATE hunt_operations SET origin_mission_id = 1 WHERE id = 1;
                    INSERT INTO mission_hunts (mission_id, hunt_id) VALUES (2, 1);
                """)
        result = self.resolve(actor=2)
        self.assertNotIn(result["mission_id"], (1, 2))
        with self.conn.cursor() as cursor:
            cursor.execute("SELECT origin_mission_id FROM hunt_operations WHERE id = 1")
            self.assertEqual(cursor.fetchone()[0], 1)
            cursor.execute("SELECT is_workspace FROM mission_hunts WHERE mission_id = 2")
            self.assertFalse(cursor.fetchone()[0])
            cursor.execute("SELECT name, visibility, owner_id FROM missions WHERE id = %s", (result["mission_id"],))
            self.assertEqual(cursor.fetchone(), ("synthetic hunt", "shared", 1))
        self.assertNotEqual(self.resolve(2)["mission_id"], result["mission_id"])

    def test_failed_association_insert_rolls_back_workspace(self):
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("""
                    CREATE FUNCTION reject_link() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'synthetic write failure'; END; $$;
                    CREATE TRIGGER reject_link BEFORE INSERT ON mission_hunts
                    FOR EACH ROW EXECUTE FUNCTION reject_link();
                """)
        with self.assertRaisesRegex(Exception, "synthetic write failure"):
            self.resolve()
        with self.conn.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM missions")
            self.assertEqual(cursor.fetchone()[0], 0)

    def test_restricted_access_archive_and_unlink_guard(self):
        result = self.resolve()
        mission_id = result["mission_id"]
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("UPDATE missions SET visibility = 'restricted', archived_at = now() WHERE id = %s",
                               (mission_id,))
        with self.assertRaises(HTTPException) as error:
            self.resolve(actor=2)
        self.assertEqual(error.exception.status_code, 404)
        self.assertEqual(self.resolve(), result)
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("UPDATE missions SET archived_at = NULL WHERE id = %s", (mission_id,))
        router = build_mission_router(self.db, lambda: None)
        unlink = next(route.endpoint for route in router.routes
                      if route.path.endswith("/references/{kind}/{resource_id}") and "DELETE" in route.methods)
        with self.assertRaises(HTTPException) as error:
            unlink(mission_id, "hunts", 1, SimpleNamespace(analyst_id=1))
        self.assertEqual(error.exception.status_code, 409)
        self.assertEqual(self.resolve(), result)

    def test_database_enforces_both_sides_and_exported_flag_roundtrips(self):
        import psycopg2
        result = self.resolve()
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("INSERT INTO missions (name, kind, visibility, owner_id) "
                               "VALUES ('other', 'threat_hunt', 'shared', 1) RETURNING id")
                other = cursor.fetchone()[0]
        for mission_id, hunt_id in ((other, 1), (result["mission_id"], 2)):
            with self.assertRaises(psycopg2.IntegrityError):
                with self.conn:
                    with self.conn.cursor() as cursor:
                        cursor.execute("INSERT INTO mission_hunts (mission_id, hunt_id, is_workspace) VALUES (%s,%s,TRUE)",
                                       (mission_id, hunt_id))
        with self.conn:
            with self.conn.cursor() as cursor:
                # A full-table export includes the discriminator; reinsert preserves it.
                cursor.execute("DELETE FROM mission_hunts WHERE is_workspace RETURNING mission_id, hunt_id, is_workspace")
                exported = cursor.fetchone()
                cursor.execute("INSERT INTO mission_hunts (mission_id, hunt_id, is_workspace) VALUES (%s,%s,%s)", exported)
        self.assertEqual(self.resolve(), result)

    def test_primary_hunt_scope_and_live_team_editing_without_restricted_leak(self):
        result = self.resolve(actor=3)
        mission_id = result["mission_id"]
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("UPDATE hunt_operations SET created_by = 1 WHERE id = 1")
                cursor.execute("INSERT INTO hunt_team_members (hunt_id, analyst_id) VALUES (1, 2)")
        with mission_transaction(self.db) as cursor:
            self.assertTrue(get_mission(cursor, mission_id, 1, write=True)["can_edit"])
            self.assertTrue(get_mission(cursor, mission_id, 2, write=True)["can_edit"])
            sql, params = work_list_scope(cursor, "hunts", "h", mission_id, 2, False)
            cursor.execute(f"SELECT h.id FROM hunt_operations h WHERE {sql}", params)
            self.assertEqual([row["id"] for row in cursor.fetchall()], [1])
            require_shared_origin(cursor, mission_id, 2)
        router = build_mission_router(self.db, lambda: None)
        listing = next(route.endpoint for route in router.routes
                       if route.path == "/api/missions" and "GET" in route.methods)
        self.assertTrue(listing(SimpleNamespace(analyst_id=2))[0]["can_edit"])
        self.assertEqual(listing(SimpleNamespace(analyst_id=2))[0]["workspace_hunt_id"], 1)
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("DELETE FROM hunt_team_members WHERE analyst_id = 2")
        with mission_transaction(self.db) as cursor:
            self.assertFalse(get_mission(cursor, mission_id, 2)["can_edit"])
            with self.assertRaises(HTTPException) as error:
                get_mission(cursor, mission_id, 2, write=True)
            self.assertEqual(error.exception.status_code, 403)
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("INSERT INTO hunt_team_members (hunt_id, analyst_id) VALUES (1, 2)")
                cursor.execute("UPDATE missions SET visibility = 'restricted' WHERE id = %s", (mission_id,))
        with self.assertRaises(HTTPException) as error:
            self.resolve(actor=2)
        self.assertEqual(error.exception.status_code, 404)
        self.assertEqual(listing(SimpleNamespace(analyst_id=2)), [])

    def test_viewer_first_selection_does_not_grant_workspace_authority(self):
        result = self.resolve(actor=3)
        with mission_transaction(self.db) as cursor:
            self.assertEqual(get_mission(cursor, result["mission_id"], 3)["owner_id"], 1)
            with self.assertRaises(HTTPException) as error:
                get_mission(cursor, result["mission_id"], 3, write=True)
            self.assertEqual(error.exception.status_code, 403)
        self.assertEqual(self.resolve(actor=1), result)

    def test_null_or_missing_creator_blocks_creation_but_not_existing_resolution(self):
        for creator in (None, 999):
            with self.conn:
                with self.conn.cursor() as cursor:
                    cursor.execute("UPDATE hunt_operations SET created_by = %s WHERE id = 1", (creator,))
            with self.assertRaises(HTTPException) as error:
                self.resolve(actor=3)
            self.assertEqual(error.exception.status_code, 409)
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) FROM missions")
                self.assertEqual(cursor.fetchone()[0], 0)
                cursor.execute("UPDATE hunt_operations SET created_by = 1 WHERE id = 1")
        result = self.resolve()
        with self.conn:
            with self.conn.cursor() as cursor:
                cursor.execute("UPDATE hunt_operations SET created_by = NULL WHERE id = 1")
        self.assertEqual(self.resolve(actor=3), result)

    def test_router_auth_validation_and_minimal_response(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        def auth():
            raise HTTPException(401, "Not authenticated")

        app = FastAPI()
        app.include_router(build_mission_router(self.db, auth))
        with TestClient(app) as client:
            self.assertEqual(client.post("/api/missions/hunts/1/workspace").status_code, 401)
            app.dependency_overrides[auth] = lambda: SimpleNamespace(analyst_id=1)
            self.assertEqual(client.post("/api/missions/hunts/0/workspace").status_code, 422)
            self.assertEqual(client.post("/api/missions/hunts/999/workspace").status_code, 404)
            with self.conn:
                with self.conn.cursor() as cursor:
                    cursor.execute("INSERT INTO hunt_operations (title, tags) VALUES ('template', '[\"_template\"]')")
            self.assertEqual(client.post("/api/missions/hunts/3/workspace").status_code, 404)
            response = client.post("/api/missions/hunts/1/workspace")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(set(response.json()), {"hunt_id", "mission_id"})
            self.assertEqual(client.post("/api/missions/hunts/1/workspace").json(), response.json())
            mission_id = response.json()["mission_id"]
            self.assertEqual(client.get(f"/api/missions/{mission_id}").json()["workspace_hunt_id"], 1)
            self.assertEqual(client.get("/api/missions").json()[0]["workspace_hunt_id"], 1)
            legacy = client.post("/api/missions", json={"name": "legacy", "kind": "threat_hunt"}).json()
            self.assertIsNone(client.get(f"/api/missions/{legacy['id']}").json()["workspace_hunt_id"])
            self.assertIsNone(next(row for row in client.get("/api/missions").json()
                                   if row["id"] == legacy["id"])["workspace_hunt_id"])

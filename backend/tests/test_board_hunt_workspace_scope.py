"""Message Board hunt-workspace isolation and provenance regressions."""
import asyncio
from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
import psycopg2
from psycopg2 import sql

import main
from database import DatabaseHandler
from db_management import DatabaseManager, FK_REMAP_CONFIG, _validate_restored_board_origins
from models import BoardChannelCreate, BoardThreadCreate
from schema_migrations import apply_pending_migrations


@pytest.fixture(scope="session", autouse=True)
def initialized_schema():
    """Keep the global conftest initializer from touching the disposable DB's public schema."""
    yield True


def _handler():
    cursor = Mock()
    conn = Mock()
    conn.cursor.return_value = cursor
    db = DatabaseHandler.__new__(DatabaseHandler)
    db.get_connection = lambda: conn
    db.return_connection = lambda _: None
    return db, conn, cursor


def test_board_models_keep_legacy_payloads_and_accept_optional_workspace_context():
    assert BoardChannelCreate(name="Legacy").mission_id is None
    assert BoardChannelCreate(name="Workspace", mission_id=17).mission_id == 17
    assert BoardThreadCreate(channel_id=1, title="Legacy", content="body", tags=["ioc"]).tags == ["ioc"]
    with pytest.raises(ValidationError):
        BoardChannelCreate(name="Invalid", mission_id=0)


def test_global_board_reads_include_scoped_origins_and_workspace_reads_filter():
    db, _, cursor = _handler()
    cursor.fetchall.return_value = []
    with patch("missions.get_mission") as get_mission:
        DatabaseHandler.get_board_channels(db, analyst_id=5)
        query, params = cursor.execute.call_args.args
        assert "bc.origin_mission_id IS NULL" in query
        assert "board_mission.visibility <> 'restricted'" in query
        assert params == [5, 5]
        get_mission.assert_not_called()

        DatabaseHandler.get_board_channels(db, mission_id=17, analyst_id=5)
        query, params = cursor.execute.call_args.args
        assert "bc.origin_mission_id = %s" in query
        assert params == [17]
        get_mission.assert_called_once_with(cursor, 17, 5, write=False)


def test_board_channel_creation_persists_provenance_after_workspace_authorization():
    db, conn, cursor = _handler()
    cursor.fetchone.return_value = {"id": 31, "origin_mission_id": 17}
    with patch("missions.get_mission") as get_mission:
        row = DatabaseHandler.create_board_channel(
            db, "Hunt Room", created_by=5, mission_id=17, analyst_id=5
        )
    query, params = cursor.execute.call_args.args
    assert "origin_mission_id" in query
    assert params[-2:] == (17, 17)
    assert row["origin_mission_id"] == 17
    get_mission.assert_called_once_with(cursor, 17, 5, write=True)
    conn.commit.assert_called_once()


def test_workspace_thread_creation_checks_scoped_channel_and_persists_origin():
    db, conn, cursor = _handler()
    cursor.fetchone.side_effect = [
        {"id": 41, "origin_mission_id": 17},
        {"first_name": "Analyst", "last_name": "One"},
        {"name": "Hunt Room"},
    ]
    with patch("missions.get_mission") as get_mission:
        thread = DatabaseHandler.create_board_thread(
            db, 31, 5, "Synthetic thread", "Synthetic content",
            tags=["ioc"], mission_id=17, analyst_id=5,
        )
    first_query, params = cursor.execute.call_args_list[0].args
    assert "bc.origin_mission_id IS NOT DISTINCT FROM %s" in first_query
    assert params[-2:] == (31, 17)
    assert thread["origin_mission_id"] == 17
    assert thread["tags"] == ["ioc"]
    get_mission.assert_called_once_with(cursor, 17, 5, write=True)
    conn.commit.assert_called_once()


def test_scoped_thread_read_propagates_mission_denial_without_querying_board():
    db, _, cursor = _handler()
    denial = HTTPException(404, "Mission not found")
    with patch("missions.get_mission", side_effect=denial):
        with pytest.raises(HTTPException) as error:
            DatabaseHandler.get_board_thread(db, 41, mission_id=17, analyst_id=5)
    assert error.value.status_code == 404
    cursor.execute.assert_not_called()


def test_scoped_board_access_rejects_non_workspace_missions():
    db, _, cursor = _handler()
    with patch("missions.get_mission", return_value={"workspace_hunt_id": None}):
        with pytest.raises(HTTPException) as error:
            DatabaseHandler.get_board_channels(db, mission_id=17, analyst_id=5)
    assert error.value.status_code == 404
    cursor.execute.assert_not_called()


@pytest.mark.parametrize(
    "method,args",
    [
        (DatabaseHandler.get_unread_threads, (5,)),
        (DatabaseHandler.get_unread_count, (5,)),
        (DatabaseHandler.search_board_global, ("synthetic",)),
    ],
)
def test_scoped_board_aggregate_reads_propagate_mission_denial(method, args):
    db, _, cursor = _handler()
    denial = HTTPException(404, "Mission not found")
    with patch("missions.get_mission", side_effect=denial):
        with pytest.raises(HTTPException) as error:
            method(db, *args, mission_id=17, analyst_id=5)
    assert error.value.status_code == 404
    cursor.execute.assert_not_called()


def test_scoped_reply_history_preserves_cross_scope_not_found():
    user = SimpleNamespace(analyst_id=5)
    denial = HTTPException(404, "Thread not found")
    with patch.object(main, "get_current_user", return_value=user), \
         patch.object(main, "_board_scope_reply", side_effect=denial), \
         patch.object(main.db, "get_reply_edit_history") as get_history:
        with pytest.raises(HTTPException) as error:
            asyncio.run(main.get_reply_edit_history(9, mission_id=17, session_token="synthetic"))
    assert error.value.status_code == 404
    get_history.assert_not_called()


def test_route_preserves_channel_admin_permission_and_passes_actor_and_origin():
    user = SimpleNamespace(analyst_id=5, is_admin=False)
    request = SimpleNamespace(json=lambda: None)
    async def payload():
        return {"name": "Private"}
    request.json = payload
    with patch.object(main, "get_current_user", return_value=user), \
         patch.object(main.db, "create_board_channel") as create:
        with pytest.raises(HTTPException) as error:
            asyncio.run(main.create_board_channel(request, "synthetic-token"))
    assert error.value.status_code == 403
    create.assert_not_called()

    user.is_admin = True
    with patch.object(main, "get_current_user", return_value=user), \
         patch.object(main.db, "create_board_channel", return_value={"id": 3, "origin_mission_id": 17}) as create:
        response = asyncio.run(main.create_board_channel(request, "synthetic-token"))
    assert response["origin_mission_id"] == 17
    assert create.call_args.kwargs["mission_id"] is None
    assert create.call_args.kwargs["analyst_id"] == 5


def test_failed_reply_history_rolls_back_reply_edit_and_propagates():
    db, conn, cursor = _handler()
    cursor.fetchone.side_effect = [{"content": "before"}, {"id": 7}]
    def execute(query, params=None):
        if "INSERT INTO reply_edit_history" in query:
            raise RuntimeError("synthetic history write failure")
    cursor.execute.side_effect = execute
    with pytest.raises(RuntimeError, match="history write failure"):
        DatabaseHandler.update_board_reply(
            db, 9, 5, "after", edited_by=5,
        )
    conn.rollback.assert_called_once()
    conn.commit.assert_not_called()


def test_backup_import_keeps_workspace_channels_distinct_and_requires_mission():
    assert FK_REMAP_CONFIG["board_channels"]["origin_mission_id"] == "missions"
    assert FK_REMAP_CONFIG["board_threads"]["origin_mission_id"] == "missions"
    manager = DatabaseManager({})
    dump = "INSERT INTO board_channels (id, name, origin_mission_id) VALUES (9, 'Room', 17);"
    with pytest.raises(ValueError, match="mission dependencies"):
        manager._import_merge(
            dump, Mock(), Mock(), {}, "fixture", selected_tables={"board_channels"},
        )
    restricted_dump = (
        "INSERT INTO missions (id, visibility) VALUES (17, 'restricted');"
        "INSERT INTO hunt_operations (id, title) VALUES (5, 'Synthetic hunt');"
        "INSERT INTO mission_hunts (id, mission_id, hunt_id, is_workspace) VALUES (1, 17, 5, TRUE);"
        "INSERT INTO board_channels (id, name, origin_mission_id) VALUES (9, 'Room', 17);"
    )
    with pytest.raises(ValueError, match="included shared missions"):
        manager._import_merge(
            restricted_dump, Mock(), Mock(), {}, "fixture",
            selected_tables={"missions", "hunt_operations", "mission_hunts", "board_channels"},
        )
    non_workspace_dump = (
        "INSERT INTO missions (id, visibility) VALUES (17, 'shared');"
        "INSERT INTO hunt_operations (id, title) VALUES (5, 'Synthetic hunt');"
        "INSERT INTO mission_hunts (id, mission_id, hunt_id, is_workspace) VALUES (1, 17, 5, FALSE);"
        "INSERT INTO board_channels (id, name, origin_mission_id) VALUES (9, 'Room', 17);"
    )
    with pytest.raises(ValueError, match="included hunt workspaces"):
        manager._import_merge(
            non_workspace_dump, Mock(), Mock(), {}, "fixture",
            selected_tables={"missions", "hunt_operations", "mission_hunts", "board_channels"},
        )

    cursor = Mock()
    cursor.fetchone.return_value = None
    should_skip, existing_id = manager._check_merge_conflict(
        "board_channels", ["id", "name", "origin_mission_id"],
        ["9", "'Room'", "17"], cursor, id_maps={"missions": {17: 77}},
    )
    assert not should_skip and existing_id is None
    assert "origin_mission_id IS NOT DISTINCT FROM %s" in cursor.execute.call_args.args[0]
    assert cursor.execute.call_args.args[1] == ("Room", 77)


def test_restore_rejects_board_threads_without_a_channel():
    cursor = Mock()
    cursor.fetchone.return_value = {"id": 41}
    with pytest.raises(ValueError, match="Invalid Message Board mission origin"):
        _validate_restored_board_origins(cursor)
    assert "WHERE c.id IS NULL" in cursor.execute.call_args.args[0]


def test_board_migration_preserves_legacy_rows_as_global_and_guards_provenance():
    migration = (Path(__file__).resolve().parents[1] / "migrations" /
                 "0031_board_hunt_workspace_scope.sql").read_text(encoding="utf-8")
    database_source = (Path(__file__).resolve().parents[1] / "database.py").read_text(encoding="utf-8")
    board_channel_schema = database_source.split(
        "CREATE TABLE IF NOT EXISTS board_channels", 1
    )[1].split("# Threads / posts", 1)[0]
    assert "ON CONFLICT DO NOTHING" in board_channel_schema
    assert "UPDATE board_threads AS thread" in migration
    assert "board_channels_name_key" in migration
    assert "NEW.origin_mission_id IS DISTINCT FROM channel_origin" in migration
    assert "Message Board origins require a hunt workspace" in migration
    assert "Mission with Message Board origins must remain shared" in migration


def test_board_ui_accepts_workspace_navigation_and_notification_scope_parameters():
    source = (Path(__file__).resolve().parents[2] /
              "frontend/src/components/collaboration/MessageBoard.jsx").read_text(encoding="utf-8")
    assert "searchParams.get('mission') || searchParams.get('mission_id')" in source
    assert "setSearchParams(missionId ? { mission: missionId } : {}" in source
    assert "setSearchParams(nextMissionId ? { mission: nextMissionId } : {})" in source
    assert "const threadScopeId = thread?.origin_mission_id ?? missionId" in source
    assert "boardApiUrl('/board/reactions', threadScopeId)" in source
    assert "Workspace #{thread.origin_mission_id}" in source


@pytest.mark.skipif(
    os.getenv("METIS_DISPOSABLE_BOARD_TEST") != "1",
    reason="Requires explicit disposable PostgreSQL opt-in",
)
class BoardWorkspacePostgresTests(unittest.TestCase):
    """Real PostgreSQL regressions restricted to a per-test schema on the named disposable DB."""

    def setUp(self):
        expected = {
            "DATABASE_HOST": "127.0.0.1",
            "DATABASE_PORT": "1978",
            "DATABASE_NAME": "resource_scope_disposable",
            "DATABASE_USER": "postgres",
            "DATABASE_PASSWORD": "synthetic-test-password",
        }
        for key, value in expected.items():
            if os.environ.get(key) != value:
                raise RuntimeError(f"{key} must point to the explicitly authorized disposable database")
        self.config = {
            "host": expected["DATABASE_HOST"],
            "port": int(expected["DATABASE_PORT"]),
            "dbname": expected["DATABASE_NAME"],
            "user": expected["DATABASE_USER"],
            "password": expected["DATABASE_PASSWORD"],
            "connect_timeout": 5,
        }
        self.schema = "board_scope_test_" + uuid.uuid4().hex
        self.root = psycopg2.connect(**self.config)
        self.root.autocommit = True
        self.addCleanup(self.cleanup_schema)
        with self.root.cursor() as cursor:
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(self.schema)))

        self.db = DatabaseHandler.__new__(DatabaseHandler)
        self.db.get_connection = self.connect
        self.db.return_connection = lambda conn: conn.close()
        self.create_legacy_schema_and_apply_migration()

    @contextmanager
    def connection(self):
        conn = self.connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def connect(self):
        return psycopg2.connect(
            **self.config,
            options=f"-c search_path={self.schema}",
        )

    def cleanup_schema(self):
        try:
            with self.root.cursor() as cursor:
                cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(
                    sql.Identifier(self.schema)
                ))
        finally:
            self.root.close()

    def create_legacy_schema_and_apply_migration(self):
        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    CREATE TABLE analyst_profiles (
                        id INTEGER PRIMARY KEY, first_name TEXT NOT NULL, last_name TEXT NOT NULL,
                        team_name TEXT NOT NULL DEFAULT 'Synthetic', location TEXT NOT NULL DEFAULT 'Synthetic',
                        email TEXT UNIQUE, password_hash TEXT, is_active BOOLEAN DEFAULT TRUE,
                        is_admin BOOLEAN DEFAULT FALSE, must_change_password BOOLEAN DEFAULT FALSE,
                        registration_status TEXT, inactivity_timeout INTEGER, deactivation_reason TEXT,
                        disapproval_reason TEXT, approved_by INTEGER, approved_at TIMESTAMP,
                        requested_at TIMESTAMP, last_login_at TIMESTAMP,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        imported_from TEXT, imported_at TIMESTAMP
                    );
                    CREATE TABLE missions (
                        id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'threat_hunt',
                        visibility TEXT NOT NULL, owner_id INTEGER NOT NULL REFERENCES analyst_profiles(id),
                        archived_at TIMESTAMPTZ
                    );
                    CREATE TABLE hunt_operations (
                        id INTEGER PRIMARY KEY, title TEXT NOT NULL, created_by INTEGER REFERENCES analyst_profiles(id)
                    );
                    CREATE TABLE mission_members (mission_id INTEGER, analyst_id INTEGER);
                    CREATE TABLE hunt_team_members (hunt_id INTEGER, analyst_id INTEGER);
                    CREATE TABLE mission_hunts (
                        mission_id INTEGER REFERENCES missions(id), hunt_id INTEGER REFERENCES hunt_operations(id),
                        is_workspace BOOLEAN NOT NULL DEFAULT FALSE
                    );
                    CREATE TABLE board_channels (
                        id SERIAL PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT,
                        icon TEXT DEFAULT 'general', color TEXT DEFAULT '#14B8A6',
                        created_by INTEGER REFERENCES analyst_profiles(id) ON DELETE SET NULL,
                        is_default BOOLEAN DEFAULT FALSE, sort_order INTEGER DEFAULT 0,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE board_threads (
                        id SERIAL PRIMARY KEY, channel_id INTEGER NOT NULL REFERENCES board_channels(id) ON DELETE CASCADE,
                        author_id INTEGER NOT NULL REFERENCES analyst_profiles(id) ON DELETE CASCADE,
                        title TEXT NOT NULL, content TEXT NOT NULL, is_pinned BOOLEAN DEFAULT FALSE,
                        is_resolved BOOLEAN DEFAULT FALSE, reply_count INTEGER DEFAULT 0,
                        last_activity_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, imported_from TEXT,
                        imported_at TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE board_replies (
                        id SERIAL PRIMARY KEY, thread_id INTEGER NOT NULL REFERENCES board_threads(id) ON DELETE CASCADE,
                        author_id INTEGER NOT NULL REFERENCES analyst_profiles(id) ON DELETE CASCADE,
                        content TEXT NOT NULL, parent_reply_id INTEGER REFERENCES board_replies(id) ON DELETE CASCADE,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE board_thread_tags (
                        id SERIAL PRIMARY KEY, thread_id INTEGER NOT NULL REFERENCES board_threads(id) ON DELETE CASCADE,
                        tag TEXT NOT NULL, UNIQUE (thread_id, tag)
                    );
                    CREATE TABLE board_reactions (
                        id SERIAL PRIMARY KEY, thread_id INTEGER REFERENCES board_threads(id) ON DELETE CASCADE,
                        reply_id INTEGER REFERENCES board_replies(id) ON DELETE CASCADE,
                        user_id INTEGER NOT NULL REFERENCES analyst_profiles(id), emoji TEXT NOT NULL
                    );
                    CREATE TABLE board_attachments (
                        id SERIAL PRIMARY KEY, thread_id INTEGER REFERENCES board_threads(id) ON DELETE CASCADE,
                        reply_id INTEGER REFERENCES board_replies(id) ON DELETE CASCADE,
                        file_name TEXT, mime_type TEXT, file_size INTEGER, file_data BYTEA,
                        uploaded_by INTEGER REFERENCES analyst_profiles(id), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE thread_bookmarks (
                        thread_id INTEGER REFERENCES board_threads(id) ON DELETE CASCADE,
                        user_id INTEGER REFERENCES analyst_profiles(id), created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (thread_id, user_id)
                    );
                    CREATE TABLE thread_reads (
                        thread_id INTEGER REFERENCES board_threads(id) ON DELETE CASCADE,
                        user_id INTEGER REFERENCES analyst_profiles(id), last_read_at TIMESTAMP,
                        last_reply_count INTEGER DEFAULT 0, PRIMARY KEY (thread_id, user_id)
                    );
                    CREATE TABLE thread_subscriptions (
                        thread_id INTEGER REFERENCES board_threads(id) ON DELETE CASCADE,
                        user_id INTEGER REFERENCES analyst_profiles(id), notify_email BOOLEAN DEFAULT FALSE,
                        notify_browser BOOLEAN DEFAULT TRUE, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        PRIMARY KEY (thread_id, user_id)
                    );
                    CREATE TABLE reply_edit_history (
                        id SERIAL PRIMARY KEY, reply_id INTEGER NOT NULL REFERENCES board_replies(id) ON DELETE CASCADE,
                        previous_content TEXT NOT NULL, edited_by INTEGER REFERENCES analyst_profiles(id),
                        edited_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE TABLE user_notifications (
                        id SERIAL PRIMARY KEY, user_id INTEGER NOT NULL, notification_type TEXT NOT NULL,
                        title TEXT NOT NULL, message TEXT, data JSONB DEFAULT '{}'::jsonb, link TEXT,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, is_read BOOLEAN DEFAULT FALSE
                    );
                    CREATE TABLE schema_migrations (
                        version INTEGER PRIMARY KEY, description TEXT, applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    INSERT INTO schema_migrations (version, description) VALUES (6, 'synthetic baseline');
                    INSERT INTO analyst_profiles (id, first_name, last_name, email, is_admin) VALUES
                        (1, 'Owner', 'One', 'owner@example.invalid', TRUE),
                        (2, 'Member', 'Two', 'member@example.invalid', FALSE),
                        (3, 'Other', 'Three', 'other@example.invalid', FALSE),
                        (4, 'Outside', 'Four', 'outside@example.invalid', FALSE);
                    INSERT INTO missions (id, name, visibility, owner_id) VALUES
                        (11, 'Synthetic Hunt A', 'shared', 1),
                        (12, 'Shared Without Workspace', 'shared', 1),
                        (13, 'Synthetic Restricted', 'restricted', 1),
                        (14, 'Synthetic Hunt B', 'shared', 1);
                    INSERT INTO hunt_operations (id, title, created_by) VALUES
                        (101, 'Synthetic Hunt A', 1), (104, 'Synthetic Hunt B', 1);
                    INSERT INTO mission_hunts (mission_id, hunt_id, is_workspace) VALUES
                        (11, 101, TRUE), (14, 104, TRUE);
                    INSERT INTO hunt_team_members (hunt_id, analyst_id) VALUES (101, 2);
                    INSERT INTO board_channels (name, is_default, sort_order)
                        VALUES ('General', TRUE, 0), ('Legacy', FALSE, 1);
                    INSERT INTO board_threads (channel_id, author_id, title, content)
                        VALUES (1, 1, 'Legacy global thread', 'Synthetic legacy content');
                """)

        migration_source = (
            Path(__file__).resolve().parents[1] / "migrations" /
            "0031_board_hunt_workspace_scope.sql"
        ).read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory(prefix="board-migration-") as directory:
            Path(directory, "0031_board_hunt_workspace_scope.sql").write_text(
                migration_source, encoding="utf-8"
            )
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    self.applied_migrations = apply_pending_migrations(cursor, Path(directory))

    def test_postgres_migration_upgrades_legacy_rows_and_runs_once(self):
        self.assertEqual(self.applied_migrations, [31])
        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT c.origin_mission_id, t.origin_mission_id
                    FROM board_channels c JOIN board_threads t ON t.channel_id = c.id
                    WHERE c.name = 'General'
                """)
                self.assertEqual(cursor.fetchone(), (None, None))
                cursor.execute("SELECT version FROM schema_migrations WHERE version = 31")
                self.assertEqual(cursor.fetchone(), (31,))

        with tempfile.TemporaryDirectory(prefix="board-migration-rerun-") as directory:
            Path(directory, "0031_board_hunt_workspace_scope.sql").write_text(
                (Path(__file__).resolve().parents[1] / "migrations" /
                 "0031_board_hunt_workspace_scope.sql").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    self.assertEqual(apply_pending_migrations(cursor, Path(directory)), [])

        workspace_general = self.db.create_board_channel(
            "General", created_by=1, mission_id=11, analyst_id=1
        )
        self.assertEqual(workspace_general["origin_mission_id"], 11)

    def test_postgres_scope_permissions_and_reply_history(self):
        workspace_channel = self.db.create_board_channel(
            "Synthetic Room", created_by=1, mission_id=11, analyst_id=1
        )
        other_workspace_channel = self.db.create_board_channel(
            "Synthetic Room", created_by=1, mission_id=14, analyst_id=1
        )
        self.assertIsNotNone(workspace_channel)
        self.assertIsNotNone(other_workspace_channel)

        global_channels = self.db.get_board_channels(analyst_id=3)
        scoped_channels = self.db.get_board_channels(mission_id=11, analyst_id=3)
        self.assertEqual(
            {row["name"] for row in global_channels},
            {"General", "Legacy", "Synthetic Room"},
        )
        self.assertEqual([row["id"] for row in scoped_channels], [workspace_channel["id"]])

        with self.assertRaises(HTTPException) as denied:
            self.db.create_board_channel(
                "Denied Room", created_by=3, mission_id=11, analyst_id=3
            )
        self.assertEqual(denied.exception.status_code, 403)
        with self.assertRaises(HTTPException) as not_workspace:
            self.db.create_board_channel(
                "Not A Workspace", created_by=1, mission_id=12, analyst_id=1
            )
        self.assertEqual(not_workspace.exception.status_code, 404)

        thread = self.db.create_board_thread(
            workspace_channel["id"], 2, "Workspace-only", "Synthetic body",
            tags=["synthetic"], mission_id=11, analyst_id=2,
        )
        other_thread = self.db.create_board_thread(
            other_workspace_channel["id"], 1, "Other workspace", "Synthetic body",
            mission_id=14, analyst_id=1,
        )
        self.assertEqual(thread["origin_mission_id"], 11)
        self.assertIsNone(self.db.get_board_thread(thread["id"], mission_id=14, analyst_id=1))
        global_read = self.db.get_board_thread(thread["id"], analyst_id=3)
        self.assertEqual(global_read["origin_mission_id"], 11)
        global_threads = self.db.get_board_threads(workspace_channel["id"], analyst_id=3)
        self.assertEqual([row["id"] for row in global_threads["threads"]], [thread["id"]])
        scoped_threads = self.db.get_board_threads(
            workspace_channel["id"], mission_id=11, analyst_id=3
        )
        self.assertEqual([row["id"] for row in scoped_threads["threads"]], [thread["id"]])
        wrong_scope = self.db.get_board_threads(
            workspace_channel["id"], mission_id=14, analyst_id=1
        )
        self.assertEqual(wrong_scope["total"], 0)
        self.assertEqual(
            [row["id"] for row in self.db.search_board_global(
                "Workspace-only", mission_id=11, analyst_id=3
            )],
            [thread["id"]],
        )
        self.assertEqual(
            [row["id"] for row in self.db.search_board_global("Workspace-only", analyst_id=3)],
            [thread["id"]],
        )
        self.assertEqual(
            self.db.get_board_thread(1, analyst_id=3)["title"],
            "Legacy global thread",
        )

        reply = self.db.create_board_reply(
            thread["id"], 2, "Before edit", mission_id=11, analyst_id=2
        )
        updated = self.db.update_board_reply(
            reply["id"], 2, "After edit", edited_by=2, mission_id=11, analyst_id=2
        )
        self.assertEqual(updated["content"], "After edit")
        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute(
                    "SELECT previous_content, edited_by FROM reply_edit_history WHERE reply_id = %s",
                    (reply["id"],),
                )
                self.assertEqual(cursor.fetchone(), ("Before edit", 2))
                cursor.execute("SELECT origin_mission_id FROM board_threads WHERE id = %s",
                               (other_thread["id"],))
                self.assertEqual(cursor.fetchone(), (14,))

    def test_global_context_cannot_write_to_a_scoped_thread_without_explicit_origin(self):
        channel = self.db.create_board_channel(
            "Global-view safety", created_by=1, mission_id=11, analyst_id=1
        )
        thread = self.db.create_board_thread(
            channel["id"], 2, "Scoped from global", "Synthetic body",
            mission_id=11, analyst_id=2,
        )

        async def payload():
            return {"tags": ["must-not-write"]}

        actor = SimpleNamespace(analyst_id=2, is_admin=False)
        with patch.object(main, "db", self.db), \
             patch.object(main, "get_current_user", return_value=actor):
            response = asyncio.run(main.set_thread_tags(
                thread["id"], SimpleNamespace(json=payload), session_token="synthetic-session"
            ))
        self.assertEqual(response, {"success": False})

        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) FROM board_thread_tags WHERE thread_id = %s",
                               (thread["id"],))
                self.assertEqual(cursor.fetchone(), (0,))

    def test_postgres_global_aggregates_and_user_lists_keep_workspace_provenance(self):
        channel = self.db.create_board_channel(
            "Global aggregate workspace", created_by=1, mission_id=11, analyst_id=1
        )
        thread = self.db.create_board_thread(
            channel["id"], 2, "Global aggregate thread", "Synthetic body",
            mission_id=11, analyst_id=2,
        )
        self.db.create_board_reply(
            thread["id"], 2, "Synthetic unread reply", mission_id=11, analyst_id=2
        )
        self.assertTrue(self.db.bookmark_thread(
            thread["id"], 2, mission_id=11, analyst_id=2
        ))
        self.assertTrue(self.db.subscribe_to_thread(
            thread["id"], 2, mission_id=11, analyst_id=2
        ))

        stats = self.db.get_board_stats(analyst_id=3)
        self.assertEqual(stats["total_channels"], 3)
        self.assertEqual(stats["total_threads"], 2)
        self.assertEqual(stats["total_replies"], 1)
        self.assertEqual(self.db.get_unread_count(3, analyst_id=3), 1)
        unread = self.db.get_unread_threads(3, analyst_id=3)
        self.assertEqual(unread[0]["origin_mission_id"], 11)
        bookmarks = self.db.get_user_bookmarks(2, analyst_id=3)
        self.assertEqual(bookmarks[0]["origin_mission_id"], 11)
        subscriptions = self.db.get_user_subscriptions(2, analyst_id=3)
        self.assertEqual(subscriptions[0]["origin_mission_id"], 11)

    def test_postgres_reply_parent_must_be_in_same_thread_and_origin(self):
        parent = self.db.create_board_reply(1, 1, "Global parent")
        channel = self.db.create_board_channel(
            "Parent scope", created_by=1, mission_id=11, analyst_id=1
        )
        thread = self.db.create_board_thread(
            channel["id"], 2, "Workspace thread", "Synthetic body",
            mission_id=11, analyst_id=2,
        )

        async def payload():
            return {
                "thread_id": thread["id"],
                "content": "Cross-scope child",
                "parent_reply_id": parent["id"],
            }

        actor = SimpleNamespace(
            analyst_id=2, analyst_name="Member Two", email="member@example.invalid", is_admin=False
        )
        with patch.object(main, "db", self.db), \
             patch.object(main, "get_current_user", return_value=actor), \
             patch.object(main, "broadcast_targeted_notification"):
            with self.assertRaises(HTTPException) as error:
                asyncio.run(main.create_board_reply(
                    SimpleNamespace(json=payload), mission_id=11, session_token="synthetic-session"
                ))
        self.assertEqual(error.exception.status_code, 404)
        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT COUNT(*) FROM board_replies
                    WHERE thread_id = %s AND parent_reply_id = %s
                """, (thread["id"], parent["id"]))
                self.assertEqual(cursor.fetchone(), (0,))

    def test_postgres_attachment_upload_rechecks_access_after_file_read(self):
        channel = self.db.create_board_channel(
            "Attachment race", created_by=1, mission_id=11, analyst_id=1
        )
        thread = self.db.create_board_thread(
            channel["id"], 2, "Upload thread", "Synthetic body",
            mission_id=11, analyst_id=2,
        )
        actor = SimpleNamespace(
            analyst_id=2, analyst_name="Member Two", email="member@example.invalid", is_admin=False
        )

        class RevokingFile:
            filename = "synthetic.txt"
            content_type = "text/plain"

            async def read(self):
                with self.connection() as conn:
                    with conn.cursor() as cursor:
                        cursor.execute(
                            "DELETE FROM hunt_team_members WHERE hunt_id = 101 AND analyst_id = 2"
                        )
                return b"synthetic attachment"

        uploaded_file = RevokingFile()
        uploaded_file.connection = self.connection
        with patch.object(main, "db", self.db), \
             patch.object(main, "get_current_user", return_value=actor):
            with self.assertRaises(HTTPException) as error:
                asyncio.run(main.upload_thread_attachment(
                    thread["id"], mission_id=11, file=uploaded_file, session_token="synthetic-session"
                ))
        self.assertIn(error.exception.status_code, (403, 404))
        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) FROM board_attachments WHERE thread_id = %s",
                               (thread["id"],))
                self.assertEqual(cursor.fetchone(), (0,))

    def test_postgres_reply_attachment_upload_rechecks_access_after_file_read(self):
        channel = self.db.create_board_channel(
            "Reply attachment race", created_by=1, mission_id=11, analyst_id=1
        )
        thread = self.db.create_board_thread(
            channel["id"], 2, "Reply attachment thread", "Synthetic body",
            mission_id=11, analyst_id=2,
        )
        reply = self.db.create_board_reply(
            thread["id"], 2, "Synthetic reply", mission_id=11, analyst_id=2
        )
        actor = SimpleNamespace(
            analyst_id=2, analyst_name="Member Two", email="member@example.invalid", is_admin=False
        )

        class RevokingFile:
            filename = "synthetic-reply.txt"
            content_type = "text/plain"

            async def read(self):
                with self.connection() as conn:
                    with conn.cursor() as cursor:
                        cursor.execute(
                            "DELETE FROM hunt_team_members WHERE hunt_id = 101 AND analyst_id = 2"
                        )
                return b"synthetic reply attachment"

        uploaded_file = RevokingFile()
        uploaded_file.connection = self.connection
        with patch.object(main, "db", self.db), \
             patch.object(main, "get_current_user", return_value=actor):
            with self.assertRaises(HTTPException) as error:
                asyncio.run(main.upload_reply_attachment(
                    reply["id"], mission_id=11, file=uploaded_file, session_token="synthetic-session"
                ))
        self.assertIn(error.exception.status_code, (403, 404))
        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) FROM board_attachments WHERE reply_id = %s",
                               (reply["id"],))
                self.assertEqual(cursor.fetchone(), (0,))

    def test_postgres_mutations_recheck_workspace_permission_in_the_write_transaction(self):
        operations = (
            "tags", "bookmark", "unbookmark", "reaction", "remove-reaction", "read",
            "subscribe", "unsubscribe", "pin", "read-all", "attachment-delete",
        )
        for operation in operations:
            with self.subTest(operation=operation):
                with self.connection() as conn:
                    with conn.cursor() as cursor:
                        cursor.execute(
                            "INSERT INTO hunt_team_members (hunt_id, analyst_id) VALUES (101, 2) "
                            "ON CONFLICT DO NOTHING"
                        )
                channel = self.db.create_board_channel(
                    f"Race {operation}", created_by=1, mission_id=11, analyst_id=1
                )
                thread = self.db.create_board_thread(
                    channel["id"], 1, f"Race thread {operation}", "Synthetic body",
                    mission_id=11, analyst_id=1,
                )
                attachment_id = None
                if operation == "unbookmark":
                    self.db.bookmark_thread(thread["id"], 2, mission_id=11, analyst_id=2)
                elif operation == "remove-reaction":
                    self.db.add_reaction(2, "👍", thread_id=thread["id"],
                                         mission_id=11, analyst_id=2)
                elif operation == "unsubscribe":
                    self.db.subscribe_to_thread(thread["id"], 2, mission_id=11, analyst_id=2)
                if operation == "attachment-delete":
                    with self.connection() as conn:
                        with conn.cursor() as cursor:
                            cursor.execute("""
                                INSERT INTO board_attachments (thread_id, file_name, uploaded_by)
                                VALUES (%s, 'synthetic.txt', 2) RETURNING id
                            """, (thread["id"],))
                            attachment_id = cursor.fetchone()[0]

                real_authorize = self.db.authorize_board_workspace

                def authorize_then_revoke(mission_id=None, analyst_id=None, write=False):
                    result = real_authorize(mission_id, analyst_id, write)
                    if write:
                        with self.connection() as conn:
                            with conn.cursor() as cursor:
                                cursor.execute(
                                    "DELETE FROM hunt_team_members WHERE hunt_id = 101 AND analyst_id = 2"
                                )
                    return result

                async def json_request(data):
                    async def json_body():
                        return data
                    return SimpleNamespace(json=json_body)

                actor = SimpleNamespace(
                    analyst_id=2, analyst_name="Member Two", email="member@example.invalid",
                    is_admin=(operation == "pin"),
                )
                with patch.object(self.db, "authorize_board_workspace", side_effect=authorize_then_revoke), \
                     patch.object(main, "db", self.db), \
                     patch.object(main, "get_current_user", return_value=actor):
                    with self.assertRaises(HTTPException) as denied:
                        if operation == "tags":
                            request = asyncio.run(json_request({"tags": ["synthetic"]}))
                            asyncio.run(main.set_thread_tags(
                                thread["id"], request, mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "bookmark":
                            asyncio.run(main.bookmark_thread(
                                thread["id"], mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "unbookmark":
                            asyncio.run(main.unbookmark_thread(
                                thread["id"], mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "reaction":
                            request = asyncio.run(json_request({"emoji": "👍", "thread_id": thread["id"]}))
                            asyncio.run(main.add_reaction(
                                request, mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "remove-reaction":
                            request = asyncio.run(json_request({"emoji": "👍", "thread_id": thread["id"]}))
                            asyncio.run(main.remove_reaction(
                                request, mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "read":
                            asyncio.run(main.mark_thread_read(
                                thread["id"], mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "subscribe":
                            request = asyncio.run(json_request({"notify_browser": True}))
                            asyncio.run(main.subscribe_to_thread(
                                thread["id"], request, mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "unsubscribe":
                            asyncio.run(main.unsubscribe_from_thread(
                                thread["id"], mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "pin":
                            request = asyncio.run(json_request({"is_pinned": True}))
                            asyncio.run(main.pin_thread(
                                thread["id"], request, mission_id=11, session_token="synthetic"
                            ))
                        elif operation == "read-all":
                            asyncio.run(main.mark_channel_all_read(
                                channel["id"], mission_id=11, session_token="synthetic"
                            ))
                        else:
                            asyncio.run(main.delete_board_attachment(
                                attachment_id, mission_id=11, session_token="synthetic"
                            ))
                    self.assertEqual(denied.exception.status_code, 403)

                with self.connection() as conn:
                    with conn.cursor() as cursor:
                        if operation == "tags":
                            cursor.execute("SELECT COUNT(*) FROM board_thread_tags WHERE thread_id = %s",
                                           (thread["id"],))
                            expected_count = 0
                        elif operation in ("bookmark", "unbookmark"):
                            cursor.execute("SELECT COUNT(*) FROM thread_bookmarks WHERE thread_id = %s",
                                           (thread["id"],))
                            expected_count = 0 if operation == "bookmark" else 1
                        elif operation in ("reaction", "remove-reaction"):
                            cursor.execute("SELECT COUNT(*) FROM board_reactions WHERE thread_id = %s",
                                           (thread["id"],))
                            expected_count = 0 if operation == "reaction" else 1
                        elif operation == "read":
                            cursor.execute("SELECT COUNT(*) FROM thread_reads WHERE thread_id = %s",
                                           (thread["id"],))
                            expected_count = 0
                        elif operation in ("subscribe", "unsubscribe"):
                            cursor.execute("SELECT COUNT(*) FROM thread_subscriptions WHERE thread_id = %s",
                                           (thread["id"],))
                            expected_count = 0 if operation == "subscribe" else 1
                        elif operation == "pin":
                            cursor.execute("SELECT is_pinned FROM board_threads WHERE id = %s",
                                           (thread["id"],))
                            self.assertFalse(cursor.fetchone()[0])
                            continue
                        elif operation == "read-all":
                            cursor.execute("SELECT COUNT(*) FROM thread_reads WHERE thread_id = %s",
                                           (thread["id"],))
                            expected_count = 0
                        else:
                            cursor.execute("SELECT COUNT(*) FROM board_attachments WHERE id = %s",
                                           (attachment_id,))
                            self.assertEqual(cursor.fetchone(), (1,))
                            continue
                        self.assertEqual(cursor.fetchone(), (expected_count,))

    def test_postgres_route_admin_permission_and_targeted_sse_event(self):
        request = SimpleNamespace()

        async def channel_payload():
            return {"name": "Unauthorized", "mission_id": 11}

        request.json = channel_payload
        non_admin = SimpleNamespace(analyst_id=2, is_admin=False)
        with patch.object(main, "db", self.db), \
             patch.object(main, "get_current_user", return_value=non_admin):
            with self.assertRaises(HTTPException) as denied:
                asyncio.run(main.create_board_channel(request, "synthetic-session"))
        self.assertEqual(denied.exception.status_code, 403)
        self.assertEqual(len(self.db.get_board_channels(mission_id=11, analyst_id=2)), 0)

        owner = SimpleNamespace(
            analyst_id=1, analyst_name="Owner One", email="owner@example.invalid", is_admin=True
        )
        member = SimpleNamespace(
            analyst_id=2, analyst_name="Member Two", email="member@example.invalid", is_admin=False
        )
        channel = self.db.create_board_channel(
            "SSE workspace", created_by=1, mission_id=11, analyst_id=1
        )

        class FakeRequest:
            async def is_disconnected(self):
                return False

        async def run_event_flow():
            stream = await main.notification_stream(FakeRequest(), "synthetic-member-session")

            async def thread_payload():
                return {
                    "channel_id": channel["id"],
                    "title": "Synthetic SSE thread",
                    "content": "Synthetic event body",
                    "mission_id": 11,
                }

            thread_request = SimpleNamespace(json=thread_payload)
            thread = await main.create_board_thread(
                thread_request, mission_id=11, session_token="synthetic-owner-session"
            )
            event = await stream.body_iterator.__anext__()
            await stream.body_iterator.aclose()
            return thread, event

        clients = []
        with patch.object(main, "db", self.db), \
             patch.object(main, "notification_clients", clients), \
             patch.object(main, "get_current_user", side_effect=[member, owner]):
            thread, event = asyncio.run(run_event_flow())

        self.assertEqual(thread["origin_mission_id"], 11)
        self.assertIn("data: ", event)
        payload = json.loads(event.removeprefix("data: ").strip())
        self.assertEqual(payload["type"], "thread_created")
        self.assertIn("mission_id=11", payload["link"])
        self.assertEqual(clients, [])
        with self.connection() as conn:
            with conn.cursor() as cursor:
                cursor.execute("""
                    SELECT notification_type, link FROM user_notifications WHERE user_id = 2
                """)
                self.assertEqual(cursor.fetchone(), ("thread_created", payload["link"]))
                cursor.execute("SELECT COUNT(*) FROM user_notifications WHERE user_id = 3")
                self.assertEqual(cursor.fetchone(), (0,))

    def test_postgres_restore_guard_rejects_non_workspace_origin(self):
        conn = self.connect()
        try:
            with conn.cursor() as cursor:
                cursor.execute("SET LOCAL session_replication_role = 'replica'")
                cursor.execute("""
                    INSERT INTO board_channels (name, origin_mission_id)
                    VALUES ('Synthetic invalid import', 12)
                """)
            conn.commit()
        finally:
            conn.close()

        with self.connection() as conn:
            with conn.cursor() as cursor:
                with self.assertRaisesRegex(ValueError, "Invalid Message Board mission origin"):
                    _validate_restored_board_origins(cursor)

"""Resources scope regressions. Optional SQL tests require an explicitly disposable DB."""
import asyncio
from contextlib import closing
import os
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import uuid

import psycopg2
import pytest
from fastapi import HTTPException

import main
from database import DatabaseHandler
from db_management import DatabaseManager, FK_REMAP_CONFIG
from models import SecurityResourceCreate


def test_routes_keep_resource_permissions_and_propagate_mission_errors():
    user = SimpleNamespace(analyst_id=7, email="synthetic@example.invalid")
    with mock.patch.object(main, "get_current_user", return_value=user), \
         mock.patch.object(main.db, "get_all_security_resources", side_effect=HTTPException(404, "Mission not found")):
        with pytest.raises(HTTPException) as error:
            asyncio.run(main.get_security_resources(None, None, None, True, 8, "test"))
        assert error.value.status_code == 404
    with mock.patch.object(main, "get_current_user", return_value=user), \
         mock.patch.object(main.db, "get_analyst_by_email", return_value={"id": 7, "is_admin": False}), \
         mock.patch.object(main.db, "create_security_resource") as create:
        with pytest.raises(HTTPException) as error:
            asyncio.run(main.create_security_resource(SecurityResourceCreate(name="x", origin_mission_id=8), "test"))
        assert error.value.status_code == 403
        create.assert_not_called()


def test_resource_origin_is_import_dependency():
    assert FK_REMAP_CONFIG["security_resources"]["origin_mission_id"] == "missions"
    with pytest.raises(ValueError, match="mission dependencies: missions"):
        DatabaseManager({})._import_merge(
            "INSERT INTO security_resources (id, origin_mission_id) VALUES (10, 20);",
            mock.Mock(), mock.Mock(), {}, "fixture", selected_tables={"security_resources"},
        )


def test_routes_forward_scope_and_fail_failed_writes():
    user = SimpleNamespace(analyst_id=7, email="synthetic@example.invalid")
    profile = {"id": 7, "is_admin": True, "first_name": "Test"}
    with mock.patch.object(main, "get_current_user", return_value=user), \
         mock.patch.object(main.db, "get_all_security_resources", return_value=[{"id": 1}]) as listing:
        result = asyncio.run(main.get_security_resources(None, None, None, True, 8, "test"))
        assert result == {"resources": [{"id": 1}], "total": 1}
        assert listing.call_args.kwargs["mission_id"] == 8
        assert listing.call_args.kwargs["analyst_id"] == 7
    with mock.patch.object(main, "get_current_user", return_value=user), \
         mock.patch.object(main.db, "get_analyst_by_email", return_value=profile), \
         mock.patch.object(main.db, "create_security_resource", return_value={"id": 1}) as create:
        asyncio.run(main.create_security_resource(SecurityResourceCreate(name="x", origin_mission_id=8), "test"))
        assert create.call_args.args[0]["origin_mission_id"] == 8
        assert create.call_args.args[0]["created_by"] == 7
    with mock.patch.object(main, "get_current_user", return_value=user), \
         mock.patch.object(main.db, "get_analyst_by_email", return_value=profile), \
         mock.patch.object(main.db, "delete_security_resource", side_effect=RuntimeError("write failed")):
        with pytest.raises(HTTPException) as error:
            asyncio.run(main.delete_security_resource(1, "test"))
        assert error.value.status_code == 500


@pytest.fixture
def disposable_resources():
    port = os.getenv("METIS_DISPOSABLE_RESOURCE_DB_PORT")
    if not port:
        pytest.skip("set METIS_DISPOSABLE_RESOURCE_DB_PORT for isolated SQL verification")
    # This fixture deliberately only connects to the named disposable local database.
    config = dict(host="127.0.0.1", port=int(port), dbname="resource_scope_disposable",
                  user="postgres", password="synthetic-test-password")
    root = psycopg2.connect(**config)
    root.autocommit = True
    schema = "resource_test_" + uuid.uuid4().hex
    with root.cursor() as cursor:
        cursor.execute(f'CREATE SCHEMA "{schema}"')
        cursor.execute(f'SET search_path TO "{schema}"')
        cursor.execute("""
            CREATE TABLE analyst_profiles (id integer primary key);
            CREATE TABLE missions (id integer primary key, owner_id integer, visibility text, archived_at timestamptz);
            CREATE TABLE mission_members (mission_id integer, analyst_id integer);
            CREATE TABLE mission_hunts (mission_id integer, hunt_id integer, is_workspace boolean);
            CREATE TABLE hunt_operations (id integer, created_by integer);
            CREATE TABLE hunt_team_members (hunt_id integer, analyst_id integer);
            CREATE TABLE security_resources (
                id serial primary key, name text not null, category text, description text,
                ip_address text, port integer, protocol text, username text, password text,
                notes text, url text, tags text[], icon text, environment text,
                is_active boolean, created_by integer, created_by_name text,
                contact_name text, contact_role text, contact_title text,
                contact_email text, contact_phone text, contact_responsibility text,
                updated_at timestamp default current_timestamp
            );
            INSERT INTO missions VALUES (1, 7, 'shared', NULL), (2, 7, 'restricted', NULL),
                (3, 7, 'shared', CURRENT_TIMESTAMP), (4, 7, 'shared', NULL);
            INSERT INTO security_resources (name, category, is_active)
                VALUES ('pre-upgrade', 'Legacy', TRUE);
        """)
        migration = Path(__file__).resolve().parents[1] / "migrations/0028_resource_mission_origin.sql"
        cursor.execute(migration.read_text(encoding="utf-8"))
        # Verify the upgrade is safe to reapply to an existing schema.
        cursor.execute(migration.read_text(encoding="utf-8"))
        guard = Path(__file__).resolve().parents[1] / "migrations/0029_resource_shared_origin_guard.sql"
        cursor.execute(guard.read_text(encoding="utf-8"))

    handler = DatabaseHandler.__new__(DatabaseHandler)

    def connect():
        return psycopg2.connect(**config, options=f"-c search_path={schema}")

    handler.get_connection = connect
    handler.return_connection = lambda conn: conn.close()
    yield handler
    with root.cursor() as cursor:
        cursor.execute(f'DROP SCHEMA "{schema}" CASCADE')
    root.close()


def test_real_sql_scope_legacy_restricted_archived_and_failed_writes(disposable_resources):
    db = disposable_resources
    legacy = db.get_all_security_resources()[0]
    one = db.create_security_resource({"name": "one", "category": "One", "created_by": 7, "origin_mission_id": 1})
    two = db.create_security_resource({"name": "two", "category": "Two", "created_by": 7, "origin_mission_id": 4})
    assert legacy["origin_mission_id"] is None
    assert {r["id"] for r in db.get_all_security_resources()} == {legacy["id"], one["id"], two["id"]}
    assert [r["id"] for r in db.get_all_security_resources(mission_id=1, analyst_id=7)] == [one["id"]]
    assert db.get_security_resource_categories(mission_id=4, analyst_id=7) == ["Two"]
    with pytest.raises(HTTPException) as inaccessible:
        db.get_all_security_resources(mission_id=2, analyst_id=99)
    assert inaccessible.value.status_code == 404
    for mission, actor, status in [(1, 99, 403), (2, 99, 404), (2, 7, 409), (3, 7, 409), (99, 7, 404)]:
        with pytest.raises(HTTPException) as error:
            db.create_security_resource({"name": "blocked", "created_by": actor, "origin_mission_id": mission})
        assert error.value.status_code == status
    with pytest.raises(Exception):
        db.update_security_resource(one["id"], {"name": None})
    assert db.get_security_resource(one["id"])["name"] == "one"
    with pytest.raises(Exception):
        db.create_security_resource({"name": None, "created_by": 7, "origin_mission_id": 1})
    assert len(db.get_all_security_resources()) == 3


def test_resource_origin_trigger_and_upgrade_guard(disposable_resources):
    db = disposable_resources
    with closing(db.get_connection()) as conn, conn:
        with conn.cursor() as cursor:
            cursor.execute("INSERT INTO security_resources (name, origin_mission_id) VALUES ('shared', 1)")
    for sql in (
        "INSERT INTO security_resources (name, origin_mission_id) VALUES ('blocked', 2)",
        "UPDATE security_resources SET origin_mission_id = 2 WHERE name = 'shared'",
        "UPDATE missions SET visibility = 'restricted' WHERE id = 1",
    ):
        with pytest.raises(psycopg2.Error):
            with closing(db.get_connection()) as conn, conn:
                with conn.cursor() as cursor:
                    cursor.execute(sql)
    # Simulate a pre-guard database: upgrade must fail and retain the row.
    with closing(db.get_connection()) as conn, conn:
        with conn.cursor() as cursor:
            cursor.execute("DROP TRIGGER check_security_resource_mission_origin ON security_resources")
            cursor.execute("INSERT INTO security_resources (name, origin_mission_id) VALUES ('pre-guard', 2)")
    guard = Path(__file__).resolve().parents[1] / "migrations/0029_resource_shared_origin_guard.sql"
    with pytest.raises(psycopg2.Error):
        with closing(db.get_connection()) as conn, conn:
            with conn.cursor() as cursor:
                cursor.execute(guard.read_text(encoding="utf-8"))
    with closing(db.get_connection()) as conn, conn:
        with conn.cursor() as cursor:
            cursor.execute("SELECT origin_mission_id FROM security_resources WHERE name = 'pre-guard'")
            assert cursor.fetchone() == (2,)

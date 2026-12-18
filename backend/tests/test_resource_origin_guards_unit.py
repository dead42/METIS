"""Non-database tests for resource origin checks and import validation."""
from pathlib import Path
from unittest import mock

import pytest
from fastapi import HTTPException

import database
from db_management import DatabaseManager, _validate_restored_resource_origins


def test_resource_create_checks_actor_and_origin_in_write_transaction():
    handler = database.DatabaseHandler.__new__(database.DatabaseHandler)
    conn = mock.Mock()
    cursor = conn.cursor.return_value
    cursor.fetchone.return_value = {"id": 42, "password": None}
    handler.get_connection = mock.Mock(return_value=conn)
    handler.return_connection = mock.Mock()
    with mock.patch.object(database, "require_shared_origin") as require:
        result = handler.create_security_resource({"name": "synthetic", "created_by": 7, "origin_mission_id": 8})
    require.assert_called_once_with(cursor, 8, 7)
    assert result["id"] == 42
    conn.commit.assert_called_once()

    conn.reset_mock()
    with mock.patch.object(database, "require_shared_origin", side_effect=HTTPException(409, "restricted")):
        with pytest.raises(HTTPException) as error:
            handler.create_security_resource({"name": "synthetic", "created_by": 7, "origin_mission_id": 8})
    assert error.value.status_code == 409
    cursor.execute.assert_not_called()
    conn.rollback.assert_called_once()
    conn.commit.assert_not_called()


def test_legacy_resource_creation_does_not_require_mission():
    handler = database.DatabaseHandler.__new__(database.DatabaseHandler)
    conn = mock.Mock()
    conn.cursor.return_value.fetchone.return_value = {"id": 42, "password": None}
    handler.get_connection = mock.Mock(return_value=conn)
    handler.return_connection = mock.Mock()
    with mock.patch.object(database, "require_shared_origin") as require:
        handler.create_security_resource({"name": "legacy", "created_by": 7})
    require.assert_not_called()
    conn.commit.assert_called_once()


def test_restore_validation_checks_visibility_and_rejects_bad_origin():
    cursor = mock.Mock()
    cursor.fetchone.return_value = None
    _validate_restored_resource_origins(cursor)
    query = cursor.execute.call_args.args[0]
    assert "LEFT JOIN missions" in query
    assert "m.visibility IS DISTINCT FROM 'shared'" in query
    cursor.fetchone.return_value = (1,)
    with pytest.raises(ValueError, match="restore was rolled back"):
        _validate_restored_resource_origins(cursor)


@pytest.mark.parametrize("visibility", ["restricted", None])
def test_merge_rejects_unsafe_resource_origin_before_writes(visibility):
    mission = "" if visibility is None else (
        f"INSERT INTO missions (id, visibility) VALUES (9, '{visibility}');"
    )
    dump = mission + "INSERT INTO security_resources (id, origin_mission_id) VALUES (2, 9);"
    cursor = mock.Mock()
    with pytest.raises(ValueError, match="included shared missions"):
        DatabaseManager({})._import_merge(dump, cursor, mock.Mock(), {}, "fixture")
    cursor.execute.assert_not_called()


@pytest.mark.parametrize("dump", [
    "INSERT INTO missions (id, visibility) VALUES (9, 'shared');"
    "INSERT INTO security_resources (id, origin_mission_id) VALUES (2, 9);",
    "INSERT INTO security_resources (id, origin_mission_id) VALUES (2, NULL);",
    "INSERT INTO security_resources (id, name) VALUES (2, 'legacy');",
])
def test_merge_allows_shared_and_legacy_resources_past_preflight(dump):
    cursor = mock.Mock()
    cursor.execute.side_effect = RuntimeError("reached import")
    with pytest.raises(RuntimeError, match="reached import"):
        DatabaseManager({})._import_merge(dump, cursor, mock.Mock(), {}, "fixture")


def test_guard_migration_preserves_data_and_checks_both_directions():
    migration = (Path(__file__).resolve().parents[1] /
                 "migrations/0029_resource_shared_origin_guard.sql").read_text(encoding="utf-8")
    assert "m.visibility IS DISTINCT FROM 'shared'" in migration
    assert "BEFORE INSERT OR UPDATE OF origin_mission_id ON security_resources" in migration
    assert "BEFORE UPDATE OF visibility ON missions" in migration
    assert "FOR SHARE" in migration
    assert "DELETE FROM" not in migration.upper()

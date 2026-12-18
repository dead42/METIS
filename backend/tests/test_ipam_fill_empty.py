import ast
import asyncio
import logging
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import psycopg2
import pytest
from fastapi import Cookie, HTTPException
from psycopg2 import sql

from ipam_fill_empty import fill_empty_ipam_entries
from ipam_clear_field import StaleIPAMFieldError, clear_ipam_field


@pytest.fixture
def inventory():
    dsn = os.environ.get("IPAM_INVENTORY_TEST_DSN")
    if not dsn:
        pytest.skip("requires a disposable PostgreSQL database")
    schema = "fill_test_" + uuid.uuid4().hex
    admin = psycopg2.connect(dsn)
    admin.autocommit = True
    with admin.cursor() as cur:
        cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            CREATE TABLE {}.ipam_entries (
                id integer PRIMARY KEY, system_name text, description text, vlan integer,
                device_type text, has_elastic boolean, has_hx boolean, has_sysmon boolean,
                comments jsonb DEFAULT '[]', updated_by text, updated_at timestamp
            )
        """).format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            INSERT INTO {}.ipam_entries(id, system_name, description, vlan, has_elastic)
            VALUES (1, NULL, '', 0, false), (2, NULL, NULL, NULL, NULL)
        """).format(sql.Identifier(schema)))

    class DB:
        def get_connection(self):
            return psycopg2.connect(dsn, options=f"-c search_path={schema}")

        def return_connection(self, conn):
            conn.close()

    yield DB()
    with admin.cursor() as cur:
        cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
    admin.close()


def item(id, **changes):
    return SimpleNamespace(id=id, changes=changes)


def test_fills_only_null_and_empty_and_reports_missing(inventory):
    result = fill_empty_ipam_entries(inventory, [
        item(1, system_name="new", description="filled", vlan=22, has_elastic=True),
        item(2, system_name="second"),
        item(999, system_name="missing"),
    ], {"id": 7, "name": "Analyst", "email": "analyst@example.test"})
    assert result["success"] == [1, 2]
    assert result["failed"] == [{"id": 999, "error": "Entry not found"}]
    conn = inventory.get_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT system_name, description, vlan, has_elastic, comments, updated_by FROM ipam_entries WHERE id=1")
        name, description, vlan, elastic, comments, updated_by = cur.fetchone()
    conn.close()
    assert (name, description, vlan, elastic, updated_by) == ("new", "filled", 0, False, "Analyst")
    assert comments[0]["analyst"] == "Analyst"
    assert "System Name" in comments[0]["text"] and "Description" in comments[0]["text"]
    skipped = fill_empty_ipam_entries(inventory, [item(1, system_name="overwrite")], {"name": "Analyst"})
    assert skipped["skipped"] == [1]


def test_waits_for_concurrent_writer_before_checking_empty(inventory):
    writer = inventory.get_connection()
    with writer.cursor() as cur:
        cur.execute("UPDATE ipam_entries SET system_name='concurrent' WHERE id=2")
    started = threading.Event()

    def run():
        started.set()
        return fill_empty_ipam_entries(inventory, [item(2, system_name="must-not-overwrite")], {"name": "Analyst"})

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(run)
        try:
            assert started.wait(5)
            time.sleep(0.25)
            assert not future.done()
        finally:
            writer.commit()
        assert future.result(timeout=5)["skipped"] == [2]
    writer.close()
    conn = inventory.get_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT system_name FROM ipam_entries WHERE id=2")
        assert cur.fetchone()[0] == "concurrent"
    conn.close()


def test_explicit_clear_updates_only_requested_field_and_tracks_change(inventory):
    conn = inventory.get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET system_name='previous', description='keep' WHERE id=2")
    conn.close()
    assert clear_ipam_field(inventory, 2, "system_name", "previous", {"id": 7, "name": "Analyst"})
    assert not clear_ipam_field(inventory, 999, "system_name", "previous", {"id": 7, "name": "Analyst"})
    with pytest.raises(ValueError):
        clear_ipam_field(inventory, 2, "network", "previous", {"id": 7, "name": "Analyst"})
    conn = inventory.get_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT system_name, description, comments FROM ipam_entries WHERE id=2")
        name, description, comments = cur.fetchone()
        assert name is None and description == "keep"
        assert "previous" in comments[0]["text"] and comments[0]["analyst"] == "Analyst"
    conn.close()


def test_network_device_rule_and_partial_failure(inventory):
    conn = inventory.get_connection()
    with conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE ipam_entries SET device_type='Router', has_hx=true, has_sysmon=true WHERE id=2")
    conn.close()
    result = fill_empty_ipam_entries(inventory, [
        item(2, system_name="router", has_elastic=True),
        item(999, system_name="missing"),
    ], {"name": "Analyst"})
    assert result["success"] == [2]
    assert [failure["id"] for failure in result["failed"]] == [999]
    conn = inventory.get_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT system_name, has_elastic, has_hx, has_sysmon FROM ipam_entries WHERE id=2")
        assert cur.fetchone() == ("router", False, True, True)
    conn.close()


def test_bulk_endpoint_requires_auth_and_audits_fill_empty():
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    function = next(node for node in ast.parse(source).body
                    if isinstance(node, ast.AsyncFunctionDef) and node.name == "bulk_update_ipam_entries")
    function.decorator_list = []
    audit = []
    calls = []
    namespace = {
        "IPAMBulkUpdateRequest": object, "Optional": Optional, "Cookie": Cookie,
        "HTTPException": HTTPException, "logger": logging.getLogger(__name__),
        "db": SimpleNamespace(add_audit_log=lambda **kwargs: audit.append(kwargs)),
        "get_current_user": lambda token: None,
        "fill_empty_ipam_entries": lambda db, updates, actor, **kwargs: (
            calls.append((updates, actor, kwargs)) or {"success": [1], "failed": [], "skipped": [2]}),
    }
    exec(compile(ast.Module(body=[function], type_ignores=[]), "<bulk-route>", "exec"), namespace)
    endpoint = namespace["bulk_update_ipam_entries"]
    request = SimpleNamespace(fill_empty_only=True, updates=[item(1, system_name="new")])
    with pytest.raises(HTTPException) as error:
        asyncio.run(endpoint(request, session_token=None))
    assert error.value.status_code == 401
    assert not calls and not audit
    namespace["get_current_user"] = lambda token: SimpleNamespace(
        analyst_id=7, analyst_name="Analyst", email="analyst@example.test")
    duplicate = SimpleNamespace(fill_empty_only=True, updates=[item(1), item(1)])
    with pytest.raises(HTTPException) as error:
        asyncio.run(endpoint(duplicate, session_token="authenticated"))
    assert error.value.status_code == 400
    assert not calls and not audit
    result = asyncio.run(endpoint(request, session_token="authenticated"))
    assert result == {"success": [1], "failed": [], "skipped": [2]}
    assert calls[0][1] == {"id": 7, "name": "Analyst", "email": "analyst@example.test"}
    assert calls[0][2] == {"audit_action": True}
    assert audit[0]["action"] == "bulk_update_ipam"
    assert audit[0]["details"]["entry_ids"] == [1]
    assert audit[0]["details"]["skipped_count"] == 1


@pytest.mark.parametrize("existing_type", ["Router", "router", " SWITCH ", "fIrEwAlL"])
def test_fill_empty_does_not_clear_populated_network_device_flags(existing_type):
    executed = []
    old = {"origin": None, "id": 2, "system_name": None, "device_type": existing_type, "has_elastic": None,
           "has_hx": True, "has_sysmon": True, "comments": []}

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query, values=None):
            executed.append((query, values))

        def fetchone(self):
            return old

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    conn = Connection()
    db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
    result = fill_empty_ipam_entries(db, [item(2, system_name="router", has_elastic=True)], {"name": "Analyst"})
    assert result["success"] == [2]
    update = next(str(query) for query, _ in executed if "UPDATE ipam_entries SET" in str(query))
    assert "system_name" in update and "has_elastic" in update
    assert "has_hx" not in update and "has_sysmon" not in update
    update_values = next(values for query, values in executed if "UPDATE ipam_entries SET" in str(query))
    assert update_values[1] is False


def test_clear_locks_row_and_only_clears_the_requested_field():
    executed = []
    old = {"origin": None, "system_name": "old", "comments": [], "description": "keep"}

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query, values=None):
            executed.append((str(query), values))

        def fetchone(self):
            return old

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    conn = Connection()
    db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
    assert clear_ipam_field(db, 2, "system_name", "old", {"name": "Analyst"})
    assert any("FOR UPDATE" in query for query, _ in executed)
    update = next(query for query, _ in executed if "UPDATE ipam_entries SET" in query)
    assert "system_name" in update and "NULL" in update and "description" not in update
    with pytest.raises(ValueError):
        clear_ipam_field(db, 2, "network", "old", {"name": "Analyst"})

    executed.clear()
    with pytest.raises(StaleIPAMFieldError):
        clear_ipam_field(db, 2, "system_name", "stale", {"name": "Analyst"})
    assert any("FOR UPDATE" in query for query, _ in executed)
    assert not any("UPDATE ipam_entries SET" in query for query, _ in executed)


@pytest.mark.parametrize("agent", ["has_elastic", "has_hx", "has_sysmon"])
@pytest.mark.parametrize("incoming_type", ["Router", "router", " SWITCH ", "fIrEwAlL"])
def test_fill_empty_rejects_network_type_when_agent_is_enabled(agent, incoming_type):
    executed = []
    old = {"origin": None, "device_type": None, "system_name": None, "has_elastic": False,
           "has_hx": False, "has_sysmon": False}
    old[agent] = True

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query, values=None):
            executed.append(str(query))

        def fetchone(self):
            return old

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def commit(self):
            raise AssertionError("conflicting changes must not commit")

        def rollback(self):
            pass

    conn = Connection()
    db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
    result = fill_empty_ipam_entries(db, [item(2, device_type=incoming_type, system_name="new")], {"name": "Analyst"})
    assert result["success"] == [] and result["failed"][0]["id"] == 2
    assert "endpoint-agent" in result["failed"][0]["error"]
    assert not any("UPDATE ipam_entries SET" in query for query in executed)


@pytest.mark.parametrize("incoming_type,canonical,expected_agent", [
    (" switch ", "Switch", False),
    ("client", "Client", True),
])
def test_fill_empty_canonicalizes_type_and_preserves_coverage_policy(incoming_type, canonical, expected_agent):
    executed = []
    old = {"origin": None, "device_type": "", "has_elastic": False, "has_hx": None, "has_sysmon": False}

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query, values=None):
            executed.append((str(query), values))

        def fetchone(self):
            return old

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    conn = Connection()
    db = SimpleNamespace(get_connection=lambda: conn, return_connection=lambda _: None)
    result = fill_empty_ipam_entries(db, [item(2, device_type=incoming_type, has_hx=True)], {})
    assert result["success"] == [2]
    query, values = next(call for call in executed if "UPDATE ipam_entries SET" in call[0])
    assert "device_type" in query and "has_hx" in query
    assert values[:2] == [canonical, expected_agent]

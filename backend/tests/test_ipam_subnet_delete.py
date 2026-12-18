import ast
import asyncio
import logging
import os
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

import psycopg2
import pytest
from fastapi import Cookie, HTTPException, Query
from psycopg2 import sql

from ipam_subnet_delete import AmbiguousSubnetError, delete_subnet_entries_by_identity
from models import IPAMSubnetDeleteRequest


@pytest.fixture
def inventory():
    dsn = os.environ.get("IPAM_INVENTORY_TEST_DSN")
    if not dsn:
        pytest.skip("requires a disposable PostgreSQL database")
    schema = "subnet_delete_" + uuid.uuid4().hex
    admin = psycopg2.connect(dsn)
    admin.autocommit = True
    with admin.cursor() as cur:
        cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        cur.execute(sql.SQL("CREATE TABLE {}.ipam_entries (id integer PRIMARY KEY, network text, network_location text)")
                    .format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            INSERT INTO {}.ipam_entries VALUES
            (1, '10.1.1.2/24', 'A'), (2, '10.1.1.0/24', 'A'),
            (3, '10.1.1.1', 'A'), (4, '10.1.1.0', 'A'), (5, '10.1.1.255', 'A'),
            (6, '10.1.1.15', 'B'), (7, '10.1.1.999', 'A'),
            (8, '2001:db8::1/64', 'V'), (9, '2001:db8::2', 'V'),
            (10, '2001:db8::', 'V'), (11, '2001:db8::/64', 'V')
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


def test_delete_is_identity_bound_and_does_not_enumerate_ipv6_hosts(inventory):
    assert delete_subnet_entries_by_identity(inventory, "10.1.1.0/24", "A", 1) is None
    assert delete_subnet_entries_by_identity(inventory, "10.1.1.2/24", "A", 1) == 2
    assert delete_subnet_entries_by_identity(inventory, "2001:db8::1/64", "V", 8) == 2
    conn = inventory.get_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT id FROM ipam_entries ORDER BY id")
        assert [row[0] for row in cur.fetchall()] == [2, 4, 5, 6, 7, 10, 11]
    conn.close()


def test_delete_passes_only_stored_subnet_and_boundaries_to_database():
    calls = []

    class Cursor:
        rowcount = 2

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query, values=None):
            calls.append((query, values))

        def fetchone(self):
            return {"id": 8, "network": "2001:db8::1/64", "network_location": "V", "origin": None}

        def fetchall(self):
            return [{"id": 8, "network": "2001:db8::1/64", "network_location": "V"}]

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    conn = Connection()
    db = type("DB", (), {"get_connection": lambda self: conn, "return_connection": lambda self, value: None})()
    assert delete_subnet_entries_by_identity(db, "2001:db8::1/64", "V", 8) == 2
    select_values = next(values for query, values in calls if "pg_temp.ipam_host_address(e.network)" in query)
    assert select_values == (None, 8, "V", "2001:db8::/64", True, "2001:db8::", False,
                             "2001:db8::ffff:ffff:ffff:ffff")
    assert next(values for query, values in calls if "DELETE FROM ipam_entries" in query) == ([8],)


def test_legacy_subnet_deletion_accepts_network_and_location_only():
    request = IPAMSubnetDeleteRequest(network="10.1.1.0/24", network_location="A")
    assert request.entry_id is None


@pytest.mark.parametrize("entries,expected", [
    ([], None),
    ([{"id": 8, "network": "2001:db8::1/64", "network_location": "V"}], 2),
    ([{"id": 8, "network": "2001:db8::1/64", "network_location": "V"},
      {"id": 9, "network": "2001:db8::1/64", "network_location": "V"}], "ambiguous"),
])
def test_legacy_lookup_locks_exact_identity_and_rejects_ambiguous(entries, expected):
    calls = []

    class Cursor:
        rowcount = 2

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query, values=None):
            calls.append((query, values))
            self.query = query

        def fetchall(self):
            if "FOR UPDATE" in self.query:
                return entries[:1]
            return [{**entry, "origin": None} for entry in entries]

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def commit(self):
            pass

        def rollback(self):
            pass

    conn = Connection()
    db = type("DB", (), {"get_connection": lambda self: conn, "return_connection": lambda self, value: None})()
    if expected == "ambiguous":
        with pytest.raises(AmbiguousSubnetError):
            delete_subnet_entries_by_identity(db, "2001:db8::1/64", "V")
    else:
        assert delete_subnet_entries_by_identity(db, "2001:db8::1/64", "V") == expected
    assert calls[0][1] == ("2001:db8::1/64", "V")
    deletes = [values for query, values in calls if "DELETE FROM ipam_entries" in query]
    if expected == 2:
        assert deletes[0][0] == [8]
        assert any("FOR UPDATE" in query for query, _ in calls)
    else:
        assert not deletes


def test_identity_mismatch_never_deletes_any_rows():
    calls = []

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def execute(self, query, values=None):
            calls.append((query, values))

        def fetchone(self):
            return None

    class Connection:
        def cursor(self, **_):
            return Cursor()

        def rollback(self):
            calls.append(("rollback", None))

    conn = Connection()
    db = type("DB", (), {"get_connection": lambda self: conn, "return_connection": lambda self, value: None})()
    assert delete_subnet_entries_by_identity(db, "10.1.1.0/24", "A", 8) is None
    assert calls[0][1] == ("10.1.1.0/24", "A", 8)
    assert len(calls) == 2 and calls[1][0] == "rollback"


def test_legacy_subnet_route_resolves_without_id_and_reports_ambiguity():
    source = Path(__file__).resolve().parents[1].joinpath("main.py").read_text(encoding="utf-8")
    endpoint = next(node for node in ast.parse(source).body
                    if isinstance(node, ast.AsyncFunctionDef) and node.name == "delete_subnet_entries")
    endpoint.decorator_list = []
    calls = []
    namespace = {
        "IPAMSubnetDeleteRequest": IPAMSubnetDeleteRequest, "Optional": Optional, "Cookie": Cookie, "Query": Query,
        "HTTPException": HTTPException, "AmbiguousSubnetError": AmbiguousSubnetError,
        "logger": logging.getLogger(__name__),
        "get_current_user": lambda token: SimpleNamespace(
            is_admin=True, analyst_id=7, analyst_name="Analyst", email="analyst@example.test"),
        "db": SimpleNamespace(add_audit_log=lambda **kwargs: None),
        "delete_subnet_entries_by_identity": lambda db, network, location, entry_id, **kwargs: (
            calls.append((network, location, entry_id)) or 1),
    }
    exec(compile(ast.Module(body=[endpoint], type_ignores=[]), "<subnet-route>", "exec"), namespace)
    request = IPAMSubnetDeleteRequest(network="10.1.1.2/24", network_location="A")
    assert asyncio.run(namespace["delete_subnet_entries"](request, session_token="test", mission_id=None))["deleted"] == 1
    assert calls == [("10.1.1.2/24", "A", None)]

    def ambiguous(*_, **kwargs):
        raise AmbiguousSubnetError()

    namespace["delete_subnet_entries_by_identity"] = ambiguous
    with pytest.raises(HTTPException) as error:
        asyncio.run(namespace["delete_subnet_entries"](request, session_token="test", mission_id=None))
    assert error.value.status_code == 409

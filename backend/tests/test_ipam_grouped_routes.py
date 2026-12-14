"""Grouped inventory integration tests using an explicitly disposable database."""

import os
import uuid
from io import BytesIO

import openpyxl
import psycopg2
import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from psycopg2 import sql

from ipam_grouped_routes import build_grouped_inventory_router
from ipam_inventory_routes import _conditions, build_ipam_inventory_router


def test_grouped_routes_require_authentication_without_database_access():
    def deny():
        raise HTTPException(401, "Not authenticated")

    app = FastAPI()
    app.include_router(build_grouped_inventory_router(object(), deny, _conditions))
    with TestClient(app) as client:
        assert client.get("/api/ipam/inventory/grouped").status_code == 401
        assert client.get("/api/ipam/inventory/grouped/export").status_code == 401


@pytest.fixture
def grouped():
    dsn = os.environ.get("IPAM_INVENTORY_TEST_DSN")
    if not dsn:
        pytest.skip("requires a disposable PostgreSQL database")
    schema = "grouped_test_" + uuid.uuid4().hex
    admin = psycopg2.connect(dsn)
    admin.autocommit = True
    with admin.cursor() as cur:
        cur.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            CREATE TABLE {}.ipam_entries (
                id integer PRIMARY KEY, network text NOT NULL, network_location text,
                system_name text, vlan integer, device_type text, os text, description text,
                criticality text, security_zone text, owner_analyst_id integer,
                last_observed_at timestamptz
            )
        """).format(sql.Identifier(schema)))
        cur.execute(sql.SQL("CREATE TABLE {}.analyst_profiles (id integer PRIMARY KEY, email text)")
                    .format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            CREATE TABLE {}.ipam_device_interfaces (
                id integer PRIMARY KEY, parent_entry_id integer, interface_name text, sub_interface text,
                ip_address text, subnet_mask text, vlan integer, description text,
                admin_status text, created_at timestamp
            )
        """).format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            CREATE TABLE {}.ipam_device_interfaces_enriched (
                id integer PRIMARY KEY, ipam_entry_id integer, interface_name text,
                ip_address text, subnet_mask text, vlan integer, native_vlan integer,
                description text, admin_status text, oper_status text, mac_address text, last_seen timestamp
            )
        """).format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            INSERT INTO {}.ipam_entries(id, network, network_location, device_type)
            VALUES (1, '10.1.0.0/16', 'A', NULL),
                   (2, '10.1.1.0/24', 'A', NULL),
                   (3, '10.1.1.5', 'A', 'Server'),
                   (4, '10.1.1.5', 'B', 'Server'),
                   (5, '10.2.0.1', 'A', 'Router'),
                   (6, '10.2.0.2', 'A', 'Server')
        """).format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            INSERT INTO {}.ipam_device_interfaces(id,parent_entry_id,interface_name,ip_address)
            VALUES (1,5,'eth0','10.2.0.0/24')
        """).format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""
            INSERT INTO {}.ipam_entries(id, network, network_location, device_type)
            SELECT 1000+n, '10.1.2.' || n, 'A', 'Server' FROM generate_series(1,220) n
        """).format(sql.Identifier(schema)))

    class DB:
        def get_connection(self):
            return psycopg2.connect(dsn, options=f"-c search_path={schema}")

        def return_connection(self, conn):
            conn.close()

    def auth(request: Request):
        if request.headers.get("authorization") != "test":
            raise HTTPException(401, "Not authenticated")

    app = FastAPI()
    app.state.test_dsn = dsn
    app.state.test_schema = schema
    app.include_router(build_grouped_inventory_router(DB(), auth, _conditions))
    app.include_router(build_ipam_inventory_router(DB(), auth))
    with TestClient(app, headers={"authorization": "test"}) as client:
        yield client
    with admin.cursor() as cur:
        cur.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
    admin.close()


def test_group_pagination_overlap_and_interface_children(grouped):
    root = grouped.get("/api/ipam/inventory/grouped", params={"limit": 1})
    assert root.status_code == 200, root.text
    result = root.json()
    assert result["total_entries"] == 226
    assert result["total_groups"] == 4
    assert result["groups"][0]["id"] == 1
    assert result["groups"][0]["child_count"] == 221
    first = grouped.get("/api/ipam/inventory/grouped", params={"parent_id": 1, "limit": 100}).json()
    second = grouped.get("/api/ipam/inventory/grouped", params={"parent_id": 1, "limit": 100, "offset": 100}).json()
    third = grouped.get("/api/ipam/inventory/grouped", params={"parent_id": 1, "limit": 100, "offset": 200}).json()
    ids = [row["id"] for page in (first, second, third) for row in page["entries"]]
    assert len(ids) == len(set(ids)) == 221
    assert 3 in ids
    assert grouped.get("/api/ipam/inventory/grouped", params={"parent_id": 2}).json()["total"] == 0
    ifaces = grouped.get("/api/ipam/inventory/grouped", params={"parent_id": 5, "list_interfaces": True}).json()
    assert ifaces["interfaces"][0]["child_count"] == 1
    children = grouped.get("/api/ipam/inventory/grouped", params={"parent_id": 5, "interface_id": 1}).json()
    assert [row["id"] for row in children["entries"]] == [6]
    assert grouped.get("/api/ipam/inventory/grouped", headers={"authorization": ""}).status_code == 401


def test_filters_rebuild_groups_without_dropping_entries(grouped):
    params = {"location": "A", "device_type": "Server", "limit": 200}
    first = grouped.get("/api/ipam/inventory/grouped", params=params)
    assert first.status_code == 200, first.text
    result = first.json()
    assert result["total_entries"] == result["total_groups"] == 222
    second = grouped.get("/api/ipam/inventory/grouped", params={**params, "offset": 200}).json()
    ids = [row["id"] for page in (result, second) for row in page["groups"]]
    assert set(ids) == {3, 6, *range(1001, 1221)}
    assert grouped.get("/api/ipam/inventory/grouped", params={"vlan": "invalid"}).status_code == 422
    assert grouped.get("/api/ipam/inventory/grouped", params={"parent_id": 999}).status_code == 404
    assert grouped.get("/api/ipam/inventory/grouped", params={"list_interfaces": True}).status_code == 422


def test_column_filters_sort_full_rows_and_id_enumeration(grouped):
    endpoint = "/api/ipam/inventory/grouped"
    filters = '{"device_type":"Server","network_location":"A"}'
    params = {"column_filters": filters, "sort_by": "id", "sort_order": "desc", "limit": 2}
    page = grouped.get(endpoint, params=params)
    assert page.status_code == 200, page.text
    result = page.json()
    assert [row["id"] for row in result["groups"]] == [1220, 1219]
    assert "description" in result["groups"][0]
    assert result["groups"][0]["freshness_status"] == "unknown"
    assert grouped.get(endpoint, params={"sort_by": "freshness_status"}).status_code == 200
    assert grouped.get(endpoint, params={"column_filters": '{"id":"1"}'}).status_code == 422
    assert grouped.get(endpoint, params={"sort_by": "id;DROP TABLE ipam_entries"}).status_code == 422
    first = grouped.get(endpoint, params={"column_filters": filters, "ids_after": 0, "limit": 2}).json()
    assert first["ids"] == [3, 6]
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("INSERT INTO {}.ipam_entries(id, network, network_location, device_type) "
                                "VALUES (2000, '10.3.0.1', 'A', 'Server')")
                        .format(sql.Identifier(grouped.app.state.test_schema)))
    conn.close()
    rest = grouped.get(endpoint, params={"column_filters": filters, "ids_after": 6,
                                          "ids_until": first["ids_until"], "limit": 200}).json()
    assert 2000 not in rest["ids"]


def test_paging_is_explicitly_live_across_requests(grouped):
    endpoint = "/api/ipam/inventory/grouped"
    first = grouped.get(endpoint, params={"limit": 1}).json()
    assert first["consistency"] == "live"
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("INSERT INTO {}.ipam_entries(id, network, network_location) "
                                "VALUES (7, '10.0.0.0/8', 'A')")
                        .format(sql.Identifier(grouped.app.state.test_schema)))
    conn.close()
    updated = grouped.get(endpoint, params={"limit": 1}).json()
    assert updated["consistency"] == "live"
    assert updated["total_entries"] == first["total_entries"] + 1
    assert updated["groups"][0]["id"] == 7


def test_export_respects_full_grouped_filters_without_page_limit(grouped):
    response = grouped.get("/api/ipam/inventory/grouped/export", params={
        "location": "A", "column_filters": '{"device_type":"Server"}',
    })
    assert response.status_code == 200, response.text
    workbook = openpyxl.load_workbook(BytesIO(response.content), read_only=True)
    rows = list(workbook.active.values)
    assert len(rows) == 223
    assert all(row[1] == "A" and row[6] == "Server" for row in rows[1:])
    workbook.close()
    assert grouped.get("/api/ipam/inventory/grouped/export", headers={"authorization": ""}).status_code == 401


def test_setwise_device_resolution_preserves_greedy_roots(grouped):
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("""
                INSERT INTO {}.ipam_entries(id, network, network_location, device_type)
                VALUES (7, '10.2.0.4', 'A', 'Router'), (8, '10.3.0.1', 'A', 'Router'),
                       (9, '10.3.0.2', 'A', 'Server')
            """).format(sql.Identifier(grouped.app.state.test_schema)))
            cur.execute(sql.SQL("""
                INSERT INTO {}.ipam_device_interfaces(id,parent_entry_id,interface_name,ip_address)
                VALUES (2,7,'eth0','10.3.0.0/24'), (3,8,'eth0','10.3.0.0/24')
            """).format(sql.Identifier(grouped.app.state.test_schema)))
    conn.close()
    endpoint = "/api/ipam/inventory/grouped"
    response = grouped.get(endpoint, params={"limit": 200})
    assert response.status_code == 200, response.text
    roots = {row["id"] for row in response.json()["groups"]}
    assert 5 in roots and 8 in roots and 7 not in roots and 9 not in roots
    first = grouped.get(endpoint, params={"parent_id": 5, "interface_id": 1}).json()
    second = grouped.get(endpoint, params={"parent_id": 8, "interface_id": 3}).json()
    assert {row["id"] for row in first["entries"]} == {6, 7}
    assert {row["id"] for row in second["entries"]} == {9}

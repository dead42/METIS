"""Grouped inventory integration tests using an explicitly disposable database."""

import os
import uuid
from io import BytesIO
from types import SimpleNamespace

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
        cur.execute(sql.SQL("""CREATE TABLE {}.missions (
            id integer PRIMARY KEY, owner_id integer, visibility text, archived_at timestamptz
        )""").format(sql.Identifier(schema)))
        cur.execute(sql.SQL("CREATE TABLE {}.mission_members (mission_id integer, analyst_id integer)")
                    .format(sql.Identifier(schema)))
        cur.execute(sql.SQL("INSERT INTO {}.missions(id, owner_id, visibility) VALUES (7, 10, 'shared'), (8, 10, 'shared')")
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
        return SimpleNamespace(analyst_id=int(request.headers.get("x-test-analyst", "10")))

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


def test_grouped_workspace_interfaces_and_export_preserve_origin(grouped):
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            schema = sql.Identifier(grouped.app.state.test_schema)
            cur.execute(sql.SQL("ALTER TABLE {}.ipam_entries ADD origin_mission_id integer").format(schema))
            cur.execute(sql.SQL("UPDATE {}.ipam_entries SET origin_mission_id=7, system_name='hunt-secret' WHERE id=5").format(schema))
            cur.execute(sql.SQL("""INSERT INTO {}.ipam_device_interfaces_enriched
                (id,ipam_entry_id,interface_name) VALUES (10,5,'hunt-enriched')""").format(schema))
    conn.close()
    endpoint = "/api/ipam/inventory/grouped"
    result = grouped.get(endpoint, params={"parent_id": 5, "list_interfaces": True})
    assert result.status_code == 200
    assert {row["id"] for row in result.json()["interfaces"]} == {1, -10}
    roots = grouped.get(endpoint, params={"limit": 200}).json()
    assert next(row for row in roots["groups"] if row["id"] == 5)["origin_mission_id"] == 7
    ids = grouped.get(endpoint, params={"ids_after": 0, "limit": 200}).json()
    assert 5 in ids["ids"]
    for iface in (1, -10):
        response = grouped.get(endpoint, params={"parent_id": 5, "interface_id": iface})
        assert response.status_code == 200
        assert response.json()["entries"] == []  # Global host 6 cannot join a workspace interface.
    response = grouped.get(endpoint + "/export")
    assert response.status_code == 200
    workbook = openpyxl.load_workbook(BytesIO(response.content), read_only=True)
    rows = list(workbook.active.values)
    interface_rows = list(workbook["Device Interfaces"].values)
    workbook.close()
    headers = rows[0]
    mission_entry = next(row for row in rows[1:] if row[2] == "hunt-secret")
    assert mission_entry[headers.index("Entry ID")] == 5
    assert mission_entry[headers.index("Origin Mission ID")] == 7
    headers = interface_rows[0]
    assert {row[headers.index("Interface Name")] for row in interface_rows[1:]} == {"eth0", "hunt-enriched"}
    assert all(row[headers.index("Origin Mission ID")] == 7 for row in interface_rows[1:])
    assert all(row[headers.index("Entry ID")] == 5 for row in interface_rows[1:])


def test_grouping_does_not_assign_across_origins(grouped):
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            schema = sql.Identifier(grouped.app.state.test_schema)
            cur.execute(sql.SQL("ALTER TABLE {}.ipam_entries ADD origin_mission_id integer").format(schema))
            cur.execute(sql.SQL("""
                INSERT INTO {}.ipam_entries(id, network, network_location, origin_mission_id)
                VALUES (7, '10.1.1.6', 'A', 7), (8, '10.1.0.0/16', 'A', 7),
                       (9, '10.1.1.7', 'A', 8), (10, '10.2.0.3', 'A', 7)
            """).format(schema))
    conn.close()
    endpoint = "/api/ipam/inventory/grouped"
    response = grouped.get(endpoint, params={"parent_id": 8})
    assert response.status_code == 200, response.text
    assert [row["id"] for row in response.json()["entries"]] == [7]
    assert response.json()["entries"][0]["origin_mission_id"] == 7
    root = grouped.get(endpoint, params={"limit": 200}).json()
    assert 9 in [row["id"] for row in root["groups"]]
    ids = grouped.get(endpoint, params={"group_ids": "[8,9]", "ids_after": 0}).json()
    assert ids["ids"] == [7, 8, 9]
    assert 7 not in [row["id"] for row in grouped.get(endpoint, params={"parent_id": 1, "limit": 200}).json()["entries"]]
    children = grouped.get(endpoint, params={"parent_id": 5, "interface_id": 1}).json()["entries"]
    assert [row["id"] for row in children] == [6]


def test_visibility_matches_across_groups_ids_children_and_export(grouped):
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            schema = sql.Identifier(grouped.app.state.test_schema)
            cur.execute(sql.SQL("ALTER TABLE {}.ipam_entries ADD origin_mission_id integer").format(schema))
            cur.execute(sql.SQL("""
                INSERT INTO {}.missions(id, owner_id, visibility, archived_at)
                VALUES (9, 20, 'restricted', NULL), (10, 10, 'restricted', NULL),
                       (11, 20, 'shared', CURRENT_TIMESTAMP)
            """).format(schema))
            cur.execute(sql.SQL("INSERT INTO {}.mission_members VALUES (9, 11)").format(schema))
            cur.execute(sql.SQL("""
                INSERT INTO {}.ipam_entries(id, network, network_location, system_name, origin_mission_id)
                VALUES (7, '192.0.2.7', 'Z', 'scope-global', NULL),
                       (8, '192.0.2.8', 'Z', 'scope-shared', 7),
                       (9, '10.77.0.0/24', 'Z', 'scope-private', 9),
                       (10, '192.0.2.10', 'Z', 'scope-owned', 10),
                       (11, '192.0.2.11', 'Z', 'scope-archived', 11),
                       (12, '192.0.2.12', 'Z', 'scope-orphan', 12),
                       (13, '10.77.0.4', 'Z', 'scope-child', 9)
            """).format(schema))
            cur.execute(sql.SQL("""
                UPDATE {}.ipam_entries SET device_type = 'Router' WHERE id IN (8, 9, 10, 11)
            """).format(schema))
            cur.execute(sql.SQL("""
                INSERT INTO {}.ipam_device_interfaces(id,parent_entry_id,interface_name)
                VALUES (8,8,'shared'), (9,9,'private'), (10,10,'owned'), (11,11,'archived')
            """).format(schema))
    conn.close()
    endpoint = "/api/ipam/inventory/grouped"
    params = {"search": "scope-", "location": "Z", "limit": 200}
    expected = {7, 8, 9, 10, 11, 12, 13}
    for analyst in (10, 11, 20):
        headers = {"x-test-analyst": str(analyst)}
        ids = grouped.get(endpoint, params={**params, "ids_after": 0}, headers=headers)
        assert ids.status_code == 200, ids.text
        assert set(ids.json()["ids"]) == expected
        root = grouped.get(endpoint, params=params, headers=headers)
        assert root.status_code == 200, root.text
        assert root.json()["total_entries"] == len(expected)
        exported = grouped.get(endpoint + "/export", params=params, headers=headers)
        assert exported.status_code == 200, exported.text
        workbook = openpyxl.load_workbook(BytesIO(exported.content), read_only=True)
        rows = list(workbook.active.values)
        interfaces = list(workbook["Device Interfaces"].values)
        workbook.close()
        names = rows[0]
        assert {row[names.index("Entry ID")] for row in rows[1:]} == expected
        assert next(row for row in rows[1:] if row[names.index("Entry ID")] == 7)[names.index("Origin Mission ID")] is None
        assert next(row for row in rows[1:] if row[names.index("Entry ID")] == 8)[names.index("Origin Mission ID")] == 7
        interface_headers = interfaces[0]
        assert {row[interface_headers.index("Entry ID")] for row in interfaces[1:]} == expected & {8, 9, 10, 11}
        for parent_id in (8, 9, 10, 11):
            page = grouped.get(endpoint, params={**params, "parent_id": parent_id, "list_interfaces": True}, headers=headers)
            assert page.status_code == 200
            assert [iface["id"] for iface in page.json()["interfaces"]] == [parent_id]
    assert grouped.get(endpoint, params={**params, "parent_id": 9}, headers={"x-test-analyst": "10"}).status_code == 200
    assert grouped.get(endpoint, params={**params, "group_ids": "[9]", "ids_after": 0},
                       headers={"x-test-analyst": "10"}).json()["ids"] == [9, 13]
    children = grouped.get(endpoint, params={**params, "parent_id": 9}, headers={"x-test-analyst": "11"})
    assert [row["id"] for row in children.json()["entries"]] == [13]
    assert grouped.get(endpoint, params={**params, "group_ids": "[9]", "ids_after": 0},
                       headers={"x-test-analyst": "11"}).json()["ids"] == [9, 13]


def test_global_inventory_does_not_depend_on_mission_members(grouped):
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            schema = sql.Identifier(grouped.app.state.test_schema)
            cur.execute(sql.SQL("ALTER TABLE {}.ipam_entries ADD origin_mission_id integer").format(schema))
            cur.execute(sql.SQL("DROP TABLE {}.mission_members").format(schema))
    conn.close()
    endpoint = "/api/ipam/inventory/grouped"
    assert grouped.get(endpoint).status_code == 200
    assert grouped.get(endpoint, params={"ids_after": 0}).status_code == 200
    assert grouped.get(endpoint + "/export").status_code == 200


def test_pre_migration_inventory_needs_no_mission_tables(grouped):
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            schema = sql.Identifier(grouped.app.state.test_schema)
            cur.execute(sql.SQL("DROP TABLE {}.mission_members, {}.missions").format(schema, schema))
    conn.close()
    endpoint = "/api/ipam/inventory/grouped"
    ids = grouped.get(endpoint, params={"ids_after": 0, "limit": 200})
    assert ids.status_code == 200 and 1 in ids.json()["ids"]
    exported = grouped.get(endpoint + "/export")
    assert exported.status_code == 200
    workbook = openpyxl.load_workbook(BytesIO(exported.content), read_only=True)
    rows = list(workbook.active.values)
    workbook.close()
    assert all(row[rows[0].index("Origin Mission ID")] is None for row in rows[1:])


def test_group_selection_enumerates_all_descendants_and_rejects_stale_roots(grouped):
    endpoint = "/api/ipam/inventory/grouped"
    params = {"group_ids": "[1,5]", "ids_after": 0, "limit": 200}
    first = grouped.get(endpoint, params=params)
    assert first.status_code == 200, first.text
    first = first.json()
    second = grouped.get(endpoint, params={**params, "ids_after": first["ids"][-1],
                                           "ids_until": first["ids_until"]}).json()
    assert set(first["ids"] + second["ids"]) == {1, 3, 5, 6, *range(1001, 1221)}
    assert grouped.get(endpoint, params={"group_ids": "[2,3]", "ids_after": 0}).status_code == 409
    assert grouped.get(endpoint, params={"group_ids": "[1,1]", "ids_after": 0}).status_code == 422
    assert grouped.get(endpoint, params={"group_ids": "[true]", "ids_after": 0}).status_code == 422
    assert grouped.get(endpoint, params={"group_ids": "[2147483648]", "ids_after": 0}).status_code == 422
    assert grouped.get(endpoint, params={"group_ids": "[1]"}).status_code == 422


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


def test_same_address_subnets_claim_hosts_from_most_specific_first(grouped):
    conn = psycopg2.connect(grouped.app.state.test_dsn)
    with conn:
        with conn.cursor() as cur:
            cur.execute(sql.SQL("""
                INSERT INTO {}.ipam_entries(id, network, network_location)
                VALUES (10, '192.0.2.0/24', 'A'), (11, '192.0.2.0/25', 'A'),
                       (12, '192.0.2.5', 'A')
            """).format(sql.Identifier(grouped.app.state.test_schema)))
    conn.close()
    endpoint = "/api/ipam/inventory/grouped"
    assert [row["id"] for row in grouped.get(endpoint, params={"parent_id": 11}).json()["entries"]] == [12]
    assert grouped.get(endpoint, params={"parent_id": 10}).json()["total"] == 0

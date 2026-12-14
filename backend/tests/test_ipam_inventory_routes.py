"""Integration tests; set IPAM_INVENTORY_TEST_DSN to an isolated PostgreSQL database."""

import os
import uuid

import psycopg2
import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from psycopg2 import sql

from ipam_inventory_routes import build_ipam_inventory_router


@pytest.fixture
def inventory():
    dsn = os.environ.get("IPAM_INVENTORY_TEST_DSN")
    if not dsn:
        pytest.skip("requires a disposable PostgreSQL database")
    schema = "inventory_test_" + uuid.uuid4().hex
    admin = psycopg2.connect(dsn)
    admin.autocommit = True
    with admin.cursor() as cursor:
        cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            CREATE TABLE {}.ipam_entries (
                id integer PRIMARY KEY, network text, network_location text, system_name text,
                vlan integer, device_type text, os text, description text, criticality text,
                security_zone text, owner_analyst_id integer, last_observed_at timestamptz, updated_at timestamp,
                interface text, has_elastic boolean, has_hx boolean, has_sysmon boolean,
                has_vuln_scan boolean, has_ktc boolean, mac_address text, gateway text,
                dhcp_enabled boolean, dhcp_range_start text, dhcp_range_end text,
                dns_primary text, dns_secondary text, os_hash text, baseline_os_hash text,
                last_active_scan_at timestamp, discovered_open_ports jsonb, scan_confidence_summary jsonb,
                do_not_scan boolean, comments jsonb, created_at timestamp, entry_origin text,
                origin_metadata jsonb, first_observed_at timestamptz
            )
        """).format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("CREATE TABLE {}.analyst_profiles (id integer PRIMARY KEY, email text)").format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            CREATE TABLE {}.ipam_locations (
                id integer PRIMARY KEY, name text UNIQUE, description text, site_type text, contact text
            )
        """).format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            CREATE TABLE {}.ipam_device_interfaces (
                id integer PRIMARY KEY, parent_entry_id integer, interface_name text
            )
        """).format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            CREATE TABLE {}.ipam_device_interfaces_enriched (
                id integer PRIMARY KEY, ipam_entry_id integer, interface_name text
            )
        """).format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("INSERT INTO {}.analyst_profiles VALUES (2, 'owner@example.test')").format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            INSERT INTO {}.ipam_entries
                (id, network, network_location, system_name, vlan, device_type, os,
                 description, criticality, security_zone, owner_analyst_id, last_observed_at)
            SELECT n, CASE WHEN n = 1 THEN '10.0.0.0/24' WHEN n = 2 THEN 'imported-token'
                           ELSE '10.0.0.' || n END,
                   CASE WHEN n <= 201 THEN 'A' ELSE 'B' END,
                   CASE WHEN n = 3 THEN NULL ELSE 'same' END,
                   CASE WHEN n % 2 = 0 THEN 10 ELSE NULL END,
                   'Server', 'Linux', CASE WHEN n = 4 THEN 'literal 100%_value' ELSE '' END,
                   CASE WHEN n = 5 THEN NULL ELSE 'high' END, 'internal',
                   CASE WHEN n % 2 = 0 THEN n ELSE NULL END,
                   CASE WHEN n = 1 THEN NULL WHEN n = 2 THEN now() - interval '100 days'
                        WHEN n = 3 THEN now() + interval '1 day' ELSE now() END
            FROM generate_series(1, 405) n
        """).format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            UPDATE {}.ipam_entries SET interface = 'eth0', mac_address = 'AA:BB:CC:DD:EE:FF',
                gateway = '10.0.0.1', has_elastic = true, comments = '[{{"comment":"note"}}]'::jsonb,
                entry_origin = 'import', origin_metadata = '{{"data_source_name":"source"}}'::jsonb
            WHERE id = 2
        """).format(sql.Identifier(schema)))

    class DB:
        def get_connection(self):
            return psycopg2.connect(dsn, options=f"-c search_path={schema}")

        def return_connection(self, conn):
            conn.close()

    def require_auth(request: Request):
        if request.headers.get("authorization") != "test":
            raise HTTPException(401, "Not authenticated")

    app = FastAPI()
    app.include_router(build_ipam_inventory_router(DB(), require_auth))
    with TestClient(app, headers={"authorization": "test"}) as client:
        yield client, admin, schema
    with admin.cursor() as cursor:
        cursor.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))
    admin.close()


def test_pages_are_bounded_complete_and_stably_ordered(inventory):
    client, _, _ = inventory
    ids = []
    for offset in range(0, 405, 100):
        response = client.get("/api/ipam/inventory", params={
            "limit": 100, "offset": offset, "sort_by": "system_name",
        })
        assert response.status_code == 200
        result = response.json()
        assert result["total"] == 405
        assert len(result["entries"]) <= 100
        ids.extend(row["id"] for row in result["entries"])
    assert ids == [n for n in range(1, 406) if n != 3] + [3]
    assert client.get("/api/ipam/inventory", params={"limit": 201}).status_code == 422
    assert client.get("/api/ipam/inventory", params={"sort_by": "id; DROP TABLE ipam_entries"}).status_code == 422
    assert client.get("/api/ipam/inventory", headers={"authorization": ""}).status_code == 401


def test_filters_literal_search_and_freshness(inventory):
    client, _, _ = inventory
    response = client.get("/api/ipam/inventory", params={"search": "%_"})
    assert [row["id"] for row in response.json()["entries"]] == [4]
    response = client.get("/api/ipam/inventory", params={"location": "A", "vlan": "none", "owner": "unassigned"})
    assert response.json()["total"] == 101
    assert client.get("/api/ipam/inventory", params={"criticality": "medium"}).json()["total"] == 1
    for freshness, expected in (("unknown", 2), ("stale", 1), ("fresh", 402)):
        assert client.get("/api/ipam/inventory", params={"freshness": freshness}).json()["total"] == expected
    assert client.get("/api/ipam/inventory", params={"vlan": "invalid"}).status_code == 422


def test_entry_detail_is_authenticated_complete_and_future_is_unknown(inventory):
    client, _, _ = inventory
    response = client.get("/api/ipam/inventory/2")
    assert response.status_code == 200
    entry = response.json()
    assert entry["interface"] == "eth0"
    assert entry["mac_address"] == "AA:BB:CC:DD:EE:FF"
    assert entry["gateway"] == "10.0.0.1"
    assert entry["has_elastic"] is True
    assert entry["comments"] == [{"comment": "note"}]
    assert entry["owner_analyst_email"] == "owner@example.test"
    assert entry["origin_metadata"]["data_source_name"] == "source"
    assert entry["freshness_status"] == "stale"
    assert client.get("/api/ipam/inventory/3").json()["freshness_status"] == "unknown"
    assert client.get("/api/ipam/inventory/9999").status_code == 404
    assert client.get("/api/ipam/inventory/0").status_code == 422
    assert client.get("/api/ipam/inventory/2", headers={"authorization": ""}).status_code == 401
    matching = client.get("/api/ipam/inventory", params={"freshness": "unknown", "ids_after": 0}).json()["ids"]
    assert matching == [1, 3]
    unknown_rows = client.get("/api/ipam/inventory", params={"freshness": "unknown"}).json()["entries"]
    assert {row["id"]: row["freshness_status"] for row in unknown_rows} == {1: "unknown", 3: "unknown"}


def test_matching_id_enumeration_is_bounded_and_excludes_later_inserts(inventory):
    client, admin, schema = inventory
    first = client.get("/api/ipam/inventory", params={"location": "A", "ids_after": 0, "limit": 100}).json()
    assert len(first["ids"]) == 100
    assert first["ids_until"] == 201
    with admin.cursor() as cursor:
        cursor.execute(sql.SQL("INSERT INTO {}.ipam_entries (id, network, network_location) VALUES (500, 'new', 'A')").format(sql.Identifier(schema)))
    ids = first["ids"]
    while True:
        result = client.get("/api/ipam/inventory", params={
            "location": "A", "ids_after": ids[-1], "ids_until": first["ids_until"], "limit": 100,
        }).json()
        ids.extend(result["ids"])
        if len(result["ids"]) < 100:
            break
    assert ids == list(range(1, 202))


def test_dashboard_summary_counts_and_bounded_locations(inventory):
    client, admin, schema = inventory
    with admin.cursor() as cursor:
        cursor.execute(sql.SQL("INSERT INTO {}.ipam_locations (id, name) VALUES (1, 'A'), (2, 'Empty')").format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            UPDATE {}.ipam_entries SET device_type = 'Router', has_elastic = true WHERE id = 3
        """).format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            UPDATE {}.ipam_entries SET device_type = 'Switch', has_vuln_scan = true WHERE id = 4
        """).format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("INSERT INTO {}.ipam_device_interfaces VALUES (1, 2, 'eth0')").format(sql.Identifier(schema)))
        cursor.execute(sql.SQL("""
            INSERT INTO {}.ipam_device_interfaces_enriched VALUES
                (1, 2, 'eth0'), (2, 2, 'eth1'), (3, 9999, 'orphan')
        """).format(sql.Identifier(schema)))

    response = client.get("/api/ipam/inventory/dashboard/summary", params={"limit": 1})
    assert response.status_code == 200
    result = response.json()
    assert result["summary"] == {
        "total_entries": 405, "inventory_locations": 2, "total_subnets": 1, "total_devices": 404,
        "covered_devices": 2, "critical": 0, "high": 404, "medium": 1, "low": 0,
        "total_interfaces": 2,
    }
    assert result["total_locations"] == 3
    assert len(result["locations"]) == 1
    assert result["locations"][0]["name"] == "A"
    assert result["locations"][0]["entries"] == 201
    assert result["locations"][0]["covered_devices"] == 2
    last = client.get("/api/ipam/inventory/dashboard/summary", params={"limit": 1, "offset": 2}).json()
    assert last["locations"][0]["name"] == "Empty"
    assert last["locations"][0]["entries"] == 0
    assert client.get("/api/ipam/inventory/dashboard/summary", params={"limit": 201}).status_code == 422
    assert client.get("/api/ipam/inventory/dashboard/summary", headers={"authorization": ""}).status_code == 401


def test_dashboard_summary_empty_and_unknown_location(inventory):
    client, admin, schema = inventory
    with admin.cursor() as cursor:
        cursor.execute(sql.SQL("DELETE FROM {}.ipam_entries").format(sql.Identifier(schema)))
    empty = client.get("/api/ipam/inventory/dashboard/summary").json()
    assert empty["summary"]["total_entries"] == 0
    assert empty["summary"]["total_interfaces"] == 0
    assert empty["locations"] == []
    with admin.cursor() as cursor:
        cursor.execute(sql.SQL("""
            INSERT INTO {}.ipam_entries (id, network, network_location, criticality)
            VALUES (1, 'bad/cidr', '', NULL), (2, 'invalid-import', '', 'critical')
        """).format(sql.Identifier(schema)))
    result = client.get("/api/ipam/inventory/dashboard/summary").json()
    assert result["summary"]["total_subnets"] == 1
    assert result["summary"]["total_devices"] == 1
    assert result["summary"]["medium"] == 1
    assert result["summary"]["critical"] == 1
    assert result["locations"][0]["name"] == "Unknown"
    assert result["locations"][0]["entries"] == 2

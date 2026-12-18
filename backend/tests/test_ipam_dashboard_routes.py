"""Explorer integration tests; use a disposable PostgreSQL database."""

from pathlib import Path
import os

import psycopg2
import pytest
from fastapi import HTTPException, Request
from psycopg2 import sql

from ipam_dashboard_routes import build_ipam_dashboard_router
from test_ipam_inventory_routes import inventory


@pytest.fixture
def explorer(inventory):
    client, admin, schema = inventory
    with admin.cursor() as cur:
        cur.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(schema)))
        cur.execute(Path("backend/migrations/0021_ipam_safe_network.sql").read_text())
        cur.execute("""ALTER TABLE ipam_device_interfaces ADD COLUMN sub_interface text, ADD COLUMN ip_address text,
            ADD COLUMN subnet_mask text, ADD COLUMN vlan integer, ADD COLUMN description text,
            ADD COLUMN admin_status text""")
        cur.execute("""ALTER TABLE ipam_device_interfaces_enriched ADD COLUMN ip_address text,
            ADD COLUMN subnet_mask text, ADD COLUMN vlan integer, ADD COLUMN native_vlan integer,
            ADD COLUMN description text, ADD COLUMN admin_status text, ADD COLUMN oper_status text,
            ADD COLUMN mac_address text""")
        cur.execute("""INSERT INTO ipam_locations (id, name) VALUES (1, 'A'), (2, 'Empty')""")
        cur.execute("""UPDATE ipam_entries SET network = '10.0.0.0/24', entry_origin = 'subnet_expansion'
                       WHERE id = 1""")
        cur.execute("""UPDATE ipam_entries SET network = '10.0.1.0/24', entry_origin = 'passive_discovery'
                       WHERE id = 2""")
        cur.execute("""UPDATE ipam_entries SET network = 'invalid', entry_origin = 'import' WHERE id = 3""")
        cur.execute("""UPDATE ipam_entries SET device_type = 'Router', has_elastic = true WHERE id = 4""")
        cur.execute("""UPDATE ipam_entries SET device_type = 'Switch', has_vuln_scan = true WHERE id = 5""")
        cur.execute("""UPDATE ipam_entries SET network = '10.0.1.40' WHERE id = 400""")
        cur.execute("""INSERT INTO ipam_device_interfaces (id, parent_entry_id, interface_name, ip_address)
                       VALUES (1, 1, 'eth0', '10.0.1.1/24')""")

    dsn = os.environ["IPAM_INVENTORY_TEST_DSN"]
    class DB:
        def get_connection(self):
            return psycopg2.connect(dsn, options=f"-c search_path={schema}")

        def return_connection(self, conn):
            conn.close()

    def require_auth(request: Request):
        if request.headers.get("authorization") != "test":
            raise HTTPException(401, "Not authenticated")

    client.app.include_router(build_ipam_dashboard_router(DB(), require_auth))
    return client


def subnet_identity(client, network="10.0.0.0/24", location="A"):
    subnet = client.get("/api/ipam/explorer/resolve-subnet", params={"network": network, "name": location}).json()
    return {"expected_network": network, "expected_location": location,
            "expected_subnet_version": subnet["subnet_version"]}


def test_interface_counts_and_subnet_reads_exclude_hunt_origins(explorer, inventory):
    _, admin, schema = inventory
    with admin.cursor() as cur:
        cur.execute(sql.SQL("ALTER TABLE {}.ipam_entries ADD origin_mission_id integer").format(sql.Identifier(schema)))
        cur.execute(sql.SQL("UPDATE {}.ipam_entries SET origin_mission_id=7 WHERE id=1").format(sql.Identifier(schema)))
        cur.execute(sql.SQL("""INSERT INTO {}.ipam_device_interfaces_enriched
                    (id,ipam_entry_id,interface_name) VALUES (2,1,'private'),(3,2,'global')""")
                    .format(sql.Identifier(schema)))
    assert explorer.get("/api/ipam/explorer/summary").json()["summary"]["total_interfaces"] == 1
    assert explorer.get("/api/ipam/inventory/dashboard/summary").json()["summary"]["total_interfaces"] == 1
    result = explorer.get("/api/ipam/explorer/subnet/1", params=subnet_identity(explorer)).json()
    assert result["interfaces"] == []
    assert result["interface_total"] == 0


def test_location_pages_counts_and_literal_search(explorer):
    first = explorer.get("/api/ipam/explorer/locations", params={"limit": 1}).json()
    assert first["total"] == 3
    a = first["locations"][0]
    assert (a["name"], a["entries"], a["subnets"], a["devices"]) == ("A", 201, 2, 199)
    assert a["standalone"] == 1
    assert a["covered_devices"] == 1
    second = explorer.get("/api/ipam/explorer/locations", params={"limit": 1, "offset": 2}).json()
    assert second["locations"][0]["name"] == "Empty"
    assert explorer.get("/api/ipam/explorer/locations", params={"search": "%"}).json()["total"] == 0
    assert explorer.get("/api/ipam/explorer/locations", params={"limit": 201}).status_code == 422
    assert explorer.get("/api/ipam/explorer/locations", headers={"authorization": ""}).status_code == 401


def test_location_details_subnet_overlap_and_invalid_hosts(explorer):
    result = explorer.get("/api/ipam/explorer/location", params={"name": "A", "limit": 1}).json()
    assert result["overview"]["standalone"] == 1
    assert result["overview"]["type_total"] == 3
    assert len(result["overview"]["types"]) == 1
    next_type = explorer.get("/api/ipam/explorer/location", params={"name": "A", "limit": 1, "type_offset": 1}).json()
    assert set(result["overview"]["types"]).isdisjoint(next_type["overview"]["types"])
    assert result["overview"]["origins"] == {"manual": 1, "passive_discovery": 1, "import": 1, "legacy": 198}
    assert result["subnet_total"] == 2
    assert result["subnets"][0]["child_count"] == 198
    assert result["subnets"][0]["covered_count"] == 1
    assert result["device_total"] == 1
    assert result["devices"][0]["network"] == "invalid"
    assert explorer.get("/api/ipam/explorer/location", params={"name": "A", "search": "invalid"}).json()["device_total"] == 1
    assert explorer.get("/api/ipam/explorer/location", params={"name": "Empty"}).json()["overview"]["entries"] == 0


def test_subnet_membership_is_location_scoped_and_excludes_interface_ranges(explorer, inventory):
    _, admin, schema = inventory
    with admin.cursor() as cur:
        cur.execute(sql.SQL("""INSERT INTO {}.ipam_entries (id, network, network_location)
            VALUES (500, '10.0.1.41', 'A'), (501, '10.0.0.50', 'B')""").format(sql.Identifier(schema)))
    existing = explorer.post("/api/ipam/explorer/existing-addresses", json=["10.0.0.4", "10.0.0.0/24", "10.99.0.1"])
    assert existing.json()["addresses"] == ["10.0.0.4"]
    assert explorer.post("/api/ipam/explorer/existing-addresses", json=["x"] * 501).status_code == 422
    resolved = explorer.get("/api/ipam/explorer/resolve-subnet", params={"network": "10.0.0.0/24", "name": "A"})
    assert resolved.json()["id"] == 1
    assert explorer.get("/api/ipam/explorer/resolve-subnet", params={"network": "10.0.0.0/24", "name": "B"}).status_code == 404
    identity = subnet_identity(explorer)
    result = explorer.get("/api/ipam/explorer/subnet/1", params={**identity, "limit": 10}).json()
    assert result["overview"]["total"] == 198
    assert result["total"] == 198
    assert len(result["entries"]) == 10
    assert result["interfaces"][0]["ip_address"] == "10.0.1.1/24"
    via_interface = explorer.get("/api/ipam/explorer/subnet/1", params={**identity, "search": "10.0.1.41"}).json()
    assert via_interface["entries"] == []
    cross_location = explorer.get("/api/ipam/explorer/subnet/1", params={**identity, "search": "10.0.0.250"}).json()
    assert cross_location["entries"] == []
    same_ip = explorer.get("/api/ipam/explorer/subnet/1", params={**identity, "search": "10.0.0.50"}).json()
    assert [row["id"] for row in same_ip["entries"]] == [50]
    first = {e["id"] for e in result["entries"]}
    next_page = explorer.get("/api/ipam/explorer/subnet/1", params={**identity, "limit": 10, "offset": 10}).json()
    assert first.isdisjoint({e["id"] for e in next_page["entries"]})
    assert explorer.get("/api/ipam/explorer/subnet/9999", params=identity).status_code == 409
    assert explorer.get("/api/ipam/explorer/subnet/1", params={**identity, "sort_by": "id; drop table ipam_entries"}).status_code == 422


def test_summary_counts_null_and_malformed_as_original_dashboard(explorer, inventory):
    _, admin, schema = inventory
    with admin.cursor() as cur:
        cur.execute(sql.SQL("""INSERT INTO {}.ipam_entries (id, network, network_location, has_elastic)
            VALUES (500, NULL, 'A', true), (501, 'not/a/network', 'A', false),
                   (502, '10.1', 'A', false)""").format(sql.Identifier(schema)))
    summary = explorer.get("/api/ipam/explorer/summary").json()["summary"]
    assert (summary["total_entries"], summary["total_devices"], summary["total_subnets"]) == (408, 405, 3)
    assert summary["covered_devices"] == 2
    assert summary["total_interfaces"] == 1
    location = explorer.get("/api/ipam/explorer/location", params={"name": "A", "limit": 10}).json()
    assert (location["overview"]["devices"], location["overview"]["subnets"]) == (201, 3)
    assert location["overview"]["standalone"] == 3
    assert {row["network"] for row in location["devices"]} == {None, "invalid", "10.1"}


def test_dashboard_subnets_order_by_child_count_before_pagination(explorer, inventory):
    _, admin, schema = inventory
    with admin.cursor() as cur:
        cur.execute(sql.SQL("""INSERT INTO {}.ipam_entries (id, network, network_location)
            VALUES (500, '1.1.1.0/24', 'A'), (501, '2.2.2.0/24', 'A')""").format(sql.Identifier(schema)))
    params = {"name": "A", "limit": 1, "subnet_sort": "children"}
    first = explorer.get("/api/ipam/explorer/location", params=params).json()
    assert first["subnets"][0]["id"] == 1
    assert first["subnets"][0]["child_count"] == 198
    second = explorer.get("/api/ipam/explorer/location", params={**params, "subnet_offset": 1}).json()
    assert second["subnets"][0]["id"] == 500
    address_order = explorer.get("/api/ipam/explorer/location", params={"name": "A", "limit": 1}).json()
    assert address_order["subnets"][0]["id"] == 500


def test_subnet_matching_id_pages_use_filters_and_high_water_mark(explorer, inventory):
    _, admin, schema = inventory
    with admin.cursor() as cur:
        cur.execute(sql.SQL("""INSERT INTO {}.ipam_entries (id, network, network_location, system_name)
            SELECT n, '10.0.0.10', 'A', 'selection target'
            FROM generate_series(600, 809) n""").format(sql.Identifier(schema)))
    params = {**subnet_identity(explorer), "search": "selection target", "ids_after": 0, "limit": 200}
    first = explorer.get("/api/ipam/explorer/subnet/1", params=params).json()
    assert first["ids"] == list(range(600, 800))
    assert first["ids_until"] == 809
    with admin.cursor() as cur:
        cur.execute(sql.SQL("""INSERT INTO {}.ipam_entries (id, network, network_location, system_name)
            VALUES (900, '10.0.0.10', 'A', 'selection target')""").format(sql.Identifier(schema)))
    second = explorer.get("/api/ipam/explorer/subnet/1", params={
        **params, "ids_after": first["ids"][-1], "ids_until": first["ids_until"],
    }).json()
    assert second["ids"] == list(range(800, 810))
    assert explorer.get("/api/ipam/explorer/subnet/1", params={**params, "limit": 201}).status_code == 422


def test_changed_subnet_conflicts_before_and_between_id_pages(explorer, inventory):
    _, admin, schema = inventory
    params = {**subnet_identity(explorer), "ids_after": 0, "limit": 1}
    first = explorer.get("/api/ipam/explorer/subnet/1", params=params)
    assert first.status_code == 200 and first.json()["ids"]
    with admin.cursor() as cur:
        cur.execute(sql.SQL("UPDATE {}.ipam_entries SET network = '10.0.1.0/24' WHERE id = 1").format(sql.Identifier(schema)))
    assert explorer.get("/api/ipam/explorer/subnet/1", params=params).status_code == 409
    next_page = {**params, "ids_after": first.json()["ids"][-1], "ids_until": first.json()["ids_until"]}
    assert explorer.get("/api/ipam/explorer/subnet/1", params=next_page).status_code == 409
    with admin.cursor() as cur:
        cur.execute(sql.SQL("UPDATE {}.ipam_entries SET network = '10.0.0.0/24' WHERE id = 1").format(sql.Identifier(schema)))
    assert explorer.get("/api/ipam/explorer/subnet/1", params=params).status_code == 409


def test_overlaps_ipv6_and_malformed_hosts(explorer, inventory):
    _, admin, schema = inventory
    with admin.cursor() as cur:
        cur.execute(sql.SQL("""INSERT INTO {}.ipam_entries (id, network, network_location)
            VALUES (500, '10.0.0.0/25', 'A'), (501, '2001:db8::/64', 'A'),
                   (502, '2001:db8::5', 'A'), (503, '10.1', 'A')""").format(sql.Identifier(schema)))
    result = explorer.get("/api/ipam/explorer/location", params={"name": "A", "limit": 10}).json()
    assert result["overview"]["standalone"] == 2
    rows = {row["network"]: row["child_count"] for row in result["subnets"]}
    assert rows["10.0.0.0/24"] == 198
    assert rows["10.0.0.0/25"] == 124
    assert rows["2001:db8::/64"] == 1
    devices = explorer.get("/api/ipam/explorer/subnet/501", params=subnet_identity(explorer, "2001:db8::/64")).json()
    assert devices["overview"]["total"] == 1
    assert devices["entries"][0]["id"] == 502

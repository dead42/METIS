"""Read-only, native-workspace topology inventory and interface projection.

This service does not collect, adopt, or interpret discovery/scan evidence.
It is deliberately separate from Global topology and its cached snapshots.
"""

from fastapi import HTTPException
from psycopg2.extras import RealDictCursor

from database import _require_ipam_scope_schema
from missions import get_mission


def build_workspace_inventory_topology(db, mission_id, analyst_id, *,
                                       max_nodes=500, max_interfaces=5000):
    """Return one authorized inventory snapshot; no adjacency is inferred.

    Interface provenance means only that the row is currently attached to the
    workspace-origin entry. It does not assert how or where it was collected.
    """
    for name, value, maximum in (
        ("mission_id", mission_id, None), ("analyst_id", analyst_id, None),
        ("max_nodes", max_nodes, 2000), ("max_interfaces", max_interfaces, 10000),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1 or (
                maximum is not None and value > maximum):
            raise ValueError(f"Invalid {name}")

    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _require_ipam_scope_schema(cur)
            mission = get_mission(cur, mission_id, analyst_id)
            if mission["workspace_hunt_id"] is None:
                raise HTTPException(404, "Hunt workspace not found")

            # One statement gives inventory and attachments the same MVCC
            # snapshot. Never query physical links, enriched discovery,
            # candidates, scan results, or traffic with ambiguous origin.
            cur.execute("""
                WITH selected AS MATERIALIZED (
                    SELECT id, network, network_location, system_name, vlan,
                           device_type, os, origin_mission_id
                    FROM ipam_entries WHERE origin_mission_id = %s
                    ORDER BY id LIMIT %s
                ),
                nodes AS MATERIALIZED (
                    SELECT * FROM selected ORDER BY id LIMIT %s
                ),
                selected_interfaces AS MATERIALIZED (
                    SELECT i.id, i.parent_entry_id, i.interface_name,
                           i.sub_interface, i.ip_address, i.subnet_mask,
                           i.vlan, i.description, i.admin_status
                    FROM ipam_device_interfaces i
                    JOIN nodes n ON n.id = i.parent_entry_id
                    ORDER BY i.parent_entry_id, i.id LIMIT %s
                ),
                interfaces AS (
                    SELECT * FROM selected_interfaces
                    ORDER BY parent_entry_id, id LIMIT %s
                )
                SELECT COALESCE((SELECT jsonb_agg(to_jsonb(n) ORDER BY n.id)
                                 FROM nodes n), '[]'::jsonb) AS nodes,
                       COALESCE((SELECT jsonb_agg(to_jsonb(i) ORDER BY i.parent_entry_id, i.id)
                                 FROM interfaces i), '[]'::jsonb) AS interfaces,
                       (SELECT count(*) > %s FROM selected) AS nodes_truncated,
                       (SELECT count(*) > %s FROM selected_interfaces) AS interfaces_truncated
            """, (mission_id, max_nodes + 1, max_nodes, max_interfaces + 1,
                  max_interfaces, max_nodes, max_interfaces))
            result = cur.fetchone()

        interfaces_by_entry = {}
        for interface in result["interfaces"]:
            interface["provenance"] = "inventory_interface_attachment"
            interface["origin_mission_id"] = mission_id
            interfaces_by_entry.setdefault(interface["parent_entry_id"], []).append(interface)
        nodes = []
        for entry in result["nodes"]:
            entry_id = entry["id"]
            nodes.append({
                "id": f"entry:{entry_id}",
                "ipam_entry_id": entry_id,
                "origin_mission_id": entry["origin_mission_id"],
                "label": entry["system_name"] or entry["network"],
                "network": entry["network"],
                "network_location": entry["network_location"],
                "vlan": entry["vlan"],
                "device_type": entry["device_type"],
                "os": entry["os"],
                "provenance": "workspace_ipam_inventory",
                "interfaces": interfaces_by_entry.get(entry_id, []),
            })
        return {
            "mission_id": mission_id,
            "scope": "workspace_inventory_interfaces_only",
            "nodes": nodes,
            "links": [],
            "nodes_truncated": result["nodes_truncated"],
            "interfaces_truncated": result["interfaces_truncated"],
            "warning": ("Inventory and attached interfaces only; collection provenance, "
                        "traffic, discovery, scans, and adjacency are not included."),
        }
    finally:
        # Release mission locks and leave pooled connections clean, including
        # when validation, authorization, or SQL raises.
        try:
            conn.rollback()
        finally:
            db.return_connection(conn)

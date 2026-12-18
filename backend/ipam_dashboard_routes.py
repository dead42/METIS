"""Bounded location and subnet queries for the IPAM explorer."""

import logging
from typing import Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from psycopg2.extras import RealDictCursor

logger = logging.getLogger(__name__)

LOCATION = "COALESCE(NULLIF(e.network_location, ''), 'Unknown')"
DEVICE = "position('/' in COALESCE(e.network, '')) = 0"
COVERED = """(COALESCE(e.has_vuln_scan, false) OR COALESCE(e.has_ktc, false)
    OR (COALESCE(e.device_type, '') NOT IN ('Router', 'Switch', 'Firewall')
        AND (COALESCE(e.has_elastic, false) OR COALESCE(e.has_hx, false)
             OR COALESCE(e.has_sysmon, false))))"""
ORPHAN = """NOT EXISTS (
    SELECT 1 FROM ipam_entries s
    WHERE COALESCE(NULLIF(s.network_location, ''), 'Unknown') =
          COALESCE(NULLIF(e.network_location, ''), 'Unknown')
      AND position('/' in COALESCE(s.network, '')) > 0
      AND ipam_safe_inet(e.network) <<= ipam_safe_inet(s.network)
)"""


def build_ipam_dashboard_router(db, require_auth):
    router = APIRouter(prefix="/api/ipam/explorer", dependencies=[Depends(require_auth)])

    def run(callback):
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                return callback(cur)
        except HTTPException:
            raise
        except Exception:
            logger.exception("IPAM explorer query failed")
            raise HTTPException(500, "Failed to query IPAM explorer")
        finally:
            conn.rollback()
            db.return_connection(conn)

    @router.get("/summary")
    def summary():
        def query(cur):
            cur.execute(f"""SELECT count(*) AS total_entries,
                count(DISTINCT {LOCATION}) AS inventory_locations,
                count(*) FILTER (WHERE {DEVICE}) AS total_devices,
                count(*) FILTER (WHERE NOT ({DEVICE})) AS total_subnets,
                count(*) FILTER (WHERE {DEVICE} AND {COVERED}) AS covered_devices,
                count(*) FILTER (WHERE criticality = 'critical') AS critical,
                count(*) FILTER (WHERE criticality = 'high') AS high,
                count(*) FILTER (WHERE COALESCE(NULLIF(criticality, ''), 'medium') = 'medium') AS medium,
                count(*) FILTER (WHERE criticality = 'low') AS low
                FROM ipam_entries e""")
            result = dict(cur.fetchone())
            cur.execute("""SELECT
                (SELECT count(*) FROM ipam_device_interfaces l
                 JOIN ipam_entries p ON p.id = l.parent_entry_id) +
                (SELECT count(*) FROM ipam_device_interfaces_enriched i
                 JOIN ipam_entries p ON p.id = i.ipam_entry_id
                 WHERE NOT EXISTS (SELECT 1 FROM ipam_device_interfaces l
                     WHERE l.parent_entry_id = i.ipam_entry_id
                       AND l.interface_name = i.interface_name)) AS total_interfaces""")
            result.update(cur.fetchone())
            return {"summary": result}
        return run(query)

    @router.get("/locations")
    def locations(search: str = Query("", max_length=200),
                  limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        term = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        def query(cur):
            names = """WITH names AS (
                SELECT name FROM ipam_locations
                UNION SELECT COALESCE(NULLIF(network_location, ''), 'Unknown') FROM ipam_entries
            )"""
            cur.execute(names + " SELECT count(*) AS total FROM names WHERE name ILIKE %s", (f"%{term}%",))
            total = cur.fetchone()["total"]
            cur.execute(names + f"""
                SELECT n.name, l.id, l.description, l.site_type, l.contact,
                       count(e.id) AS entries,
                       count(e.id) FILTER (WHERE {DEVICE}) AS devices,
                       count(e.id) FILTER (WHERE NOT ({DEVICE})) AS subnets,
                       count(e.id) FILTER (WHERE {DEVICE} AND {COVERED}) AS covered_devices,
                       count(e.id) FILTER (WHERE {DEVICE} AND {ORPHAN}) AS standalone
                FROM (SELECT name FROM names WHERE name ILIKE %s
                      ORDER BY lower(name), name LIMIT %s OFFSET %s) n
                LEFT JOIN ipam_locations l ON l.name = n.name
                LEFT JOIN ipam_entries e ON {LOCATION} = n.name
                GROUP BY n.name, l.id, l.description, l.site_type, l.contact
                ORDER BY lower(n.name), n.name
            """, (f"%{term}%", limit, offset))
            return {"locations": list(cur.fetchall()), "total": total, "limit": limit, "offset": offset}
        return run(query)

    @router.get("/location")
    def location(name: str = Query(..., max_length=200),
                 search: str = Query("", max_length=200),
                 subnet_sort: Literal["network", "children"] = "network",
                 limit: int = Query(50, ge=1, le=200),
                 type_offset: int = Query(0, ge=0),
                 subnet_offset: int = Query(0, ge=0), device_offset: int = Query(0, ge=0)):
        term = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        def query(cur):
            cur.execute(f"""SELECT count(*) AS entries, count(*) FILTER (WHERE {DEVICE}) AS devices,
                count(*) FILTER (WHERE NOT ({DEVICE})) AS subnets,
                count(*) FILTER (WHERE {DEVICE} AND {COVERED}) AS covered,
                count(*) FILTER (WHERE criticality = 'critical') AS critical,
                count(*) FILTER (WHERE {DEVICE} AND {ORPHAN}) AS standalone
                FROM ipam_entries e WHERE {LOCATION} = %s""", (name,))
            overview = dict(cur.fetchone())
            cur.execute(f"""SELECT CASE WHEN entry_origin IN ('manual','clone','subnet_expansion') THEN 'manual'
                    WHEN entry_origin IN ('passive_discovery','active_scan','import') THEN entry_origin
                    ELSE 'legacy' END AS origin, count(*) AS count
                FROM ipam_entries e WHERE {LOCATION} = %s GROUP BY 1 ORDER BY min(e.id)""", (name,))
            overview["origins"] = {r["origin"]: r["count"] for r in cur.fetchall()}
            cur.execute(f"""SELECT count(DISTINCT COALESCE(NULLIF(device_type, ''), 'Unknown')) AS total
                FROM ipam_entries e WHERE {LOCATION} = %s AND {DEVICE}""", (name,))
            overview["type_total"] = cur.fetchone()["total"]
            cur.execute(f"""SELECT COALESCE(NULLIF(device_type, ''), 'Unknown') AS type, count(*) AS count
                FROM ipam_entries e WHERE {LOCATION} = %s AND {DEVICE} GROUP BY 1
                ORDER BY count(*) DESC, 1 LIMIT %s OFFSET %s""", (name, limit, type_offset))
            overview["types"] = {r["type"]: r["count"] for r in cur.fetchall()}
            search_clause = "(COALESCE(e.network, '') ILIKE %s OR COALESCE(e.system_name, '') ILIKE %s OR COALESCE(e.description, '') ILIKE %s)"
            match = f"%{term}%"
            cur.execute(f"""SELECT count(*) AS total FROM ipam_entries e WHERE {LOCATION} = %s
                AND NOT ({DEVICE}) AND {search_clause}""", (name, match, match, match))
            subnet_total = cur.fetchone()["total"]
            subnet_order = ("child_count DESC, e.network ASC, e.id ASC" if subnet_sort == "children"
                            else "ipam_safe_inet(e.network) NULLS LAST, e.network, e.id")
            cur.execute(f"""SELECT e.*, e.xmin::text AS subnet_version,
                (SELECT count(*) FROM ipam_entries d
                 WHERE COALESCE(NULLIF(d.network_location, ''), 'Unknown') = %s
                   AND position('/' in COALESCE(d.network, '')) = 0
                   AND ipam_safe_inet(d.network) <<= ipam_safe_inet(e.network)) AS child_count,
                (SELECT count(*) FROM ipam_entries d
                 WHERE COALESCE(NULLIF(d.network_location, ''), 'Unknown') = %s
                   AND position('/' in COALESCE(d.network, '')) = 0
                   AND ipam_safe_inet(d.network) <<= ipam_safe_inet(e.network)
                   AND (COALESCE(d.has_vuln_scan, false) OR COALESCE(d.has_ktc, false)
                     OR (COALESCE(d.device_type, '') NOT IN ('Router','Switch','Firewall')
                         AND (COALESCE(d.has_elastic, false) OR COALESCE(d.has_hx, false) OR COALESCE(d.has_sysmon, false))))) AS covered_count
                FROM ipam_entries e WHERE {LOCATION} = %s AND NOT ({DEVICE}) AND {search_clause}
                ORDER BY {subnet_order} LIMIT %s OFFSET %s""",
                (name, name, name, match, match, match, limit, subnet_offset))
            subnets = list(cur.fetchall())
            cur.execute(f"""SELECT count(*) AS total FROM ipam_entries e WHERE {LOCATION} = %s
                AND {DEVICE} AND {ORPHAN} AND ({search_clause} OR COALESCE(e.device_type, '') ILIKE %s)""",
                (name, match, match, match, match))
            device_total = cur.fetchone()["total"]
            cur.execute(f"""SELECT e.* FROM ipam_entries e WHERE {LOCATION} = %s
                AND {DEVICE} AND {ORPHAN} AND ({search_clause} OR COALESCE(e.device_type, '') ILIKE %s)
                ORDER BY ipam_safe_inet(e.network) NULLS LAST, e.network, e.id LIMIT %s OFFSET %s""",
                (name, match, match, match, match, limit, device_offset))
            return {"overview": overview, "subnets": subnets, "subnet_total": subnet_total,
                    "devices": list(cur.fetchall()), "device_total": device_total}
        return run(query)

    @router.post("/existing-addresses")
    def existing_addresses(addresses: list[str] = Body(...)):
        if len(addresses) > 500 or any(len(value) > 200 for value in addresses):
            raise HTTPException(422, "At most 500 addresses are allowed")
        def query(cur):
            cur.execute("""SELECT DISTINCT network FROM ipam_entries
                WHERE network = ANY(%s) AND position('/' in network) = 0""", (addresses,))
            return {"addresses": [row["network"] for row in cur.fetchall()]}
        return run(query)

    @router.get("/resolve-subnet")
    def resolve_subnet(network: str = Query(..., max_length=200),
                       name: str = Query(..., max_length=200)):
        def query(cur):
            cur.execute(f"""SELECT e.*, e.xmin::text AS subnet_version FROM ipam_entries e
                WHERE e.network = %s AND {LOCATION} = %s ORDER BY e.id LIMIT 1""", (network, name))
            entry = cur.fetchone()
            if entry is None:
                raise HTTPException(404, "Subnet not found")
            return dict(entry)
        return run(query)

    @router.get("/subnet/{subnet_id}")
    def subnet(subnet_id: int,
               expected_network: str = Query(..., max_length=200),
               expected_location: str = Query(..., max_length=200),
               expected_subnet_version: str = Query(..., min_length=1, max_length=32),
               search: str = Query("", max_length=200),
               sort_by: Literal["network", "system_name", "device_type", "os", "mac_address", "criticality"] = "network",
               sort_order: Literal["asc", "desc"] = "asc",
               interface_offset: int = Query(0, ge=0),
               type_offset: int = Query(0, ge=0), os_offset: int = Query(0, ge=0),
               ids_after: int | None = Query(None, ge=0),
               ids_until: int | None = Query(None, ge=0),
               limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        term = search.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        def query(cur):
            cur.execute(f"""SELECT e.id, e.network, {LOCATION} AS location,
                e.xmin::text AS subnet_version FROM ipam_entries e WHERE e.id = %s""", (subnet_id,))
            selected = cur.fetchone()
            if (not selected or selected["network"] != expected_network
                    or selected["location"] != expected_location
                    or selected["subnet_version"] != expected_subnet_version):
                raise HTTPException(409, "Subnet changed or was deleted. Return to the dashboard and reopen it.")
            member = f"""{DEVICE} AND {LOCATION} = %s
                AND position('/' in COALESCE(%s, '')) > 0
                AND ipam_safe_inet(e.network) <<= ipam_safe_inet(%s)"""
            args = (selected["location"], selected["network"], selected["network"])
            match = f"%{term}%"
            filter_sql = """(COALESCE(e.network, '') ILIKE %s OR COALESCE(e.system_name, '') ILIKE %s
                             OR COALESCE(e.device_type, '') ILIKE %s OR COALESCE(e.os, '') ILIKE %s
                             OR COALESCE(e.description, '') ILIKE %s)"""
            if ids_after is not None:
                upper = ids_until
                if upper is None:
                    cur.execute(f"SELECT COALESCE(max(e.id), 0) AS max_id FROM ipam_entries e WHERE {member} AND {filter_sql}",
                                (*args, *([match] * 5)))
                    upper = cur.fetchone()["max_id"]
                cur.execute(f"""SELECT e.id FROM ipam_entries e WHERE {member} AND {filter_sql}
                    AND e.id > %s AND e.id <= %s ORDER BY e.id LIMIT %s""",
                    (*args, *([match] * 5), ids_after, upper, limit))
                return {"ids": [row["id"] for row in cur.fetchall()], "ids_until": upper}
            interfaces = """SELECT l.id, l.parent_entry_id, l.interface_name, l.sub_interface, l.ip_address,
                       l.subnet_mask, l.vlan, l.description, l.admin_status,
                       NULL::text AS oper_status, NULL::text AS mac_address,
                       NULLIF(to_jsonb(p)->>'origin_mission_id', '')::integer AS origin_mission_id
                FROM ipam_device_interfaces l
                JOIN ipam_entries p ON p.id = l.parent_entry_id
                WHERE l.parent_entry_id = %s
                UNION ALL
                SELECT -i.id, i.ipam_entry_id, i.interface_name, NULL::text, i.ip_address,
                       i.subnet_mask, COALESCE(i.vlan, i.native_vlan), i.description,
                       i.admin_status, i.oper_status, i.mac_address,
                       NULLIF(to_jsonb(p)->>'origin_mission_id', '')::integer
                FROM ipam_device_interfaces_enriched i
                JOIN ipam_entries p ON p.id = i.ipam_entry_id
                WHERE i.ipam_entry_id = %s
                  AND NOT EXISTS (SELECT 1 FROM ipam_device_interfaces l
                    WHERE l.parent_entry_id = i.ipam_entry_id AND l.interface_name = i.interface_name)"""
            cur.execute(f"SELECT count(*) AS total FROM ({interfaces}) i", (subnet_id, subnet_id))
            interface_total = cur.fetchone()["total"]
            cur.execute(f"SELECT * FROM ({interfaces}) i ORDER BY interface_name, id LIMIT %s OFFSET %s",
                        (subnet_id, subnet_id, limit, interface_offset))
            iface_rows = list(cur.fetchall())
            cur.execute(f"""SELECT count(*) AS total, count(*) FILTER (WHERE {COVERED}) AS covered,
                count(*) FILTER (WHERE criticality = 'critical') AS critical,
                count(*) FILTER (WHERE criticality = 'high') AS high,
                count(*) FILTER (WHERE COALESCE(NULLIF(criticality, ''), 'medium') = 'medium') AS medium,
                count(*) FILTER (WHERE criticality = 'low') AS low
                FROM ipam_entries e WHERE {member}""", args)
            overview = dict(cur.fetchone())
            for field, column in (("types", "device_type"), ("os", "os")):
                cur.execute(f"""SELECT count(DISTINCT COALESCE(NULLIF(e.{column}, ''), 'Unknown')) AS total
                    FROM ipam_entries e WHERE {member}""", args)
                overview[field + "_total"] = cur.fetchone()["total"]
                cur.execute(f"""SELECT COALESCE(NULLIF(e.{column}, ''), 'Unknown') AS name, count(*) AS count
                    FROM ipam_entries e WHERE {member} GROUP BY 1
                    ORDER BY count(*) DESC, 1 LIMIT %s OFFSET %s""", (*args, limit, type_offset if field == "types" else os_offset))
                overview[field] = {r["name"]: r["count"] for r in cur.fetchall()}
            cur.execute(f"SELECT count(*) AS total FROM ipam_entries e WHERE {member} AND {filter_sql}",
                        (*args, *([match] * 5)))
            total = cur.fetchone()["total"]
            order = "ipam_safe_inet(e.network)" if sort_by == "network" else f"lower(COALESCE(e.{sort_by}, ''))"
            direction = "DESC" if sort_order == "desc" else "ASC"
            cur.execute(f"""SELECT e.* FROM ipam_entries e WHERE {member} AND {filter_sql}
                ORDER BY {order} {direction} NULLS LAST, e.network, e.id LIMIT %s OFFSET %s""",
                (*args, *([match] * 5), limit, offset))
            return {"overview": overview, "interfaces": iface_rows, "interface_total": interface_total,
                    "entries": list(cur.fetchall()), "total": total}
        return run(query)

    return router

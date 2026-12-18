"""Authenticated, bounded grouped inventory queries.

Each request reads one repeatable-read snapshot. Pages are live, not a shared
snapshot: concurrent changes can move, duplicate or omit records across pages.
ID enumeration fixes an upper ID bound but later edits may change membership.
"""

import logging
import json
from io import BytesIO
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from psycopg2.extras import RealDictCursor

logger = logging.getLogger(__name__)

_TEXT_COLUMNS = {"network", "network_location", "system_name", "device_type", "os",
                 "description", "criticality", "security_zone"}
_FILTER_COLUMNS = {"device_type", "network_location", "vlan", "security_zone", "criticality", "os"}
_SORT_COLUMNS = _TEXT_COLUMNS | {"vlan", "id", "freshness_status"}


def _column_conditions(where, values, column_filters):
    if not column_filters:
        return where, values
    try:
        parsed_filters = json.loads(column_filters)
    except (TypeError, ValueError):
        raise HTTPException(422, "Invalid column filters")
    if not isinstance(parsed_filters, dict) or set(parsed_filters) - _FILTER_COLUMNS:
        raise HTTPException(422, "Unsupported column filters")
    for field, value in parsed_filters.items():
        if not isinstance(value, str) or len(value) > 200:
            raise HTTPException(422, "Invalid column filter value")
        if not value or value == "all":
            continue
        where += (" AND " if where else " WHERE ")
        if value == "__empty__":
            where += f"(e.{field} IS NULL OR e.{field}::text IN ('', '0'))"
        else:
            where += f"e.{field}::text = %s"
            values.append(value)
    return where, values


def build_grouped_inventory_router(db, require_auth, conditions):
    router = APIRouter(prefix="/api/ipam/inventory/grouped", dependencies=[Depends(require_auth)])

    @router.get("/export")
    def export_grouped_inventory(
        search: Optional[str] = Query(None, max_length=200),
        location: Optional[str] = Query(None, max_length=200),
        vlan: Optional[str] = Query(None, max_length=10),
        device_type: Optional[str] = Query(None, max_length=200),
        os_filter: Optional[str] = Query(None, max_length=200),
        criticality: Optional[str] = Query(None, max_length=100),
        security_zone: Optional[str] = Query(None, max_length=100),
        owner: Optional[Literal["assigned", "unassigned"]] = None,
        freshness: Optional[Literal["fresh", "stale", "unknown"]] = None,
        missing_location: bool = False,
        column_filters: Optional[str] = Query(None, max_length=4000),
    ):
        import openpyxl

        where, values = conditions(search, location, vlan, device_type, os_filter,
                                   criticality, security_zone, owner, freshness, missing_location)
        where, values = _column_conditions(where, values, column_filters)
        fields = [
            ("Network", "network"), ("Network Location", "network_location"), ("System Name", "system_name"),
            ("VLAN", "vlan"), ("Interface", "interface"), ("MAC Address", "mac_address"),
            ("Device Type", "device_type"), ("OS", "os"), ("OS/Firmware Hash", "os_hash"),
            ("Baseline Hash", "baseline_os_hash"), ("Description", "description"), ("Elastic", "has_elastic"),
            ("HX", "has_hx"), ("Sysmon", "has_sysmon"), ("Vuln Scan", "has_vuln_scan"),
            ("KTC", "has_ktc"), ("Criticality", "criticality"), ("Security Zone", "security_zone"),
            ("Gateway", "gateway"), ("DHCP", "dhcp_enabled"), ("DHCP Start", "dhcp_range_start"),
            ("DHCP End", "dhcp_range_end"), ("DNS Primary", "dns_primary"), ("DNS Secondary", "dns_secondary"),
            ("Comments", "comments"), ("Owner Analyst Email", "owner_analyst_email"),
            ("First Observed At", "first_observed_at"), ("Last Observed At", "last_observed_at"),
            ("Freshness Status", "freshness_status"), ("Entry ID", "id"),
            ("Origin Mission ID", "origin_mission_id"),
        ]
        workbook = openpyxl.Workbook()
        sheet = workbook.active
        sheet.title = "IPAM Entries"
        sheet.append([label for label, _ in fields])
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as setup:
                setup.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            with conn.cursor(name="ipam_grouped_export", cursor_factory=RealDictCursor) as cur:
                cur.itersize = 500
                cur.execute(f"""SELECT e.*, owner.email AS owner_analyst_email,
                    CASE WHEN e.last_observed_at IS NULL OR e.last_observed_at > CURRENT_TIMESTAMP
                        THEN 'unknown' WHEN e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days'
                        THEN 'stale' ELSE 'fresh' END AS freshness_status
                    FROM ipam_entries e LEFT JOIN analyst_profiles owner ON owner.id = e.owner_analyst_id
                    {where} ORDER BY e.id""", values)
                for entry in cur:
                    cells = []
                    for _, field in fields:
                        value = entry.get(field)
                        if field == "comments":
                            value = '; '.join(
                                f"{comment.get('text', '')} ({comment.get('analyst', 'Unknown')} - {comment.get('timestamp', '')})"
                                for comment in (value or []) if isinstance(comment, dict))
                        elif field == "owner_analyst_email" and not value and entry.get("owner_analyst_id"):
                            value = f"__MISSING_EMAIL_FOR_ANALYST_{entry['owner_analyst_id']}__"
                        elif isinstance(value, bool):
                            value = "Yes" if value else "No"
                        elif hasattr(value, "isoformat"):
                            value = value.isoformat()
                        if isinstance(value, str) and value.startswith("="):
                            value = "'" + value
                        cells.append(value)
                    sheet.append(cells)
            with conn.cursor(name="ipam_grouped_export_interfaces", cursor_factory=RealDictCursor) as cur:
                cur.itersize = 500
                cur.execute(f"""
                    WITH matched AS (
                        SELECT e.id, e.network,
                               NULLIF(to_jsonb(e)->>'origin_mission_id', '')::integer AS origin
                        FROM ipam_entries e {where}
                    )
                    SELECT p.id AS parent_id, p.network AS parent_network, p.origin,
                           i.interface_name, i.sub_interface, i.ip_address, i.subnet_mask,
                           i.vlan, i.description, i.admin_status
                    FROM matched p JOIN ipam_device_interfaces i ON i.parent_entry_id = p.id
                    UNION ALL
                    SELECT p.id, p.network, p.origin, i.interface_name, NULL::text,
                           i.ip_address, i.subnet_mask, COALESCE(i.vlan, i.native_vlan),
                           i.description, i.admin_status
                    FROM matched p JOIN ipam_device_interfaces_enriched i ON i.ipam_entry_id = p.id
                    WHERE NOT EXISTS (
                        SELECT 1 FROM ipam_device_interfaces manual
                        WHERE manual.parent_entry_id = i.ipam_entry_id
                          AND manual.interface_name = i.interface_name
                    )
                    ORDER BY parent_id, interface_name
                """, values)
                iface_sheet = None
                for interface in cur:
                    if iface_sheet is None:
                        iface_sheet = workbook.create_sheet("Device Interfaces")
                        iface_sheet.append(["Parent Network/IP", "Interface Name", "Sub-Interface",
                                            "IP Address", "Subnet Mask", "VLAN", "Description",
                                            "Admin Status", "Origin Mission ID", "Entry ID"])
                    cells = [interface[field] for field in (
                        "parent_network", "interface_name", "sub_interface", "ip_address",
                        "subnet_mask", "vlan", "description", "admin_status", "origin", "parent_id")]
                    iface_sheet.append(["'" + value if isinstance(value, str) and value.startswith("=")
                                        else value for value in cells])
            output = BytesIO()
            workbook.save(output)
            output.seek(0)
            return StreamingResponse(output, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                     headers={"Content-Disposition": "attachment; filename=ipam_export.xlsx"})
        except HTTPException:
            raise
        except Exception:
            logger.exception("Failed to export grouped IPAM inventory")
            raise HTTPException(500, "Failed to export inventory")
        finally:
            conn.rollback()
            db.return_connection(conn)
            workbook.close()

    @router.get("")
    def grouped_inventory(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        parent_id: Optional[int] = Query(None, gt=0),
        interface_id: Optional[int] = None,
        list_interfaces: bool = False,
        search: Optional[str] = Query(None, max_length=200),
        location: Optional[str] = Query(None, max_length=200),
        vlan: Optional[str] = Query(None, max_length=10),
        device_type: Optional[str] = Query(None, max_length=200),
        os_filter: Optional[str] = Query(None, max_length=200),
        criticality: Optional[str] = Query(None, max_length=100),
        security_zone: Optional[str] = Query(None, max_length=100),
        owner: Optional[Literal["assigned", "unassigned"]] = None,
        freshness: Optional[Literal["fresh", "stale", "unknown"]] = None,
        missing_location: bool = False,
        column_filters: Optional[str] = Query(None, max_length=4000),
        sort_by: str = "network",
        sort_order: Literal["asc", "desc"] = "asc",
        ids_after: Optional[int] = Query(None, ge=0),
        ids_until: Optional[int] = Query(None, ge=0),
        group_ids: Optional[str] = Query(None, max_length=600),
    ):
        if interface_id is not None and parent_id is None:
            raise HTTPException(422, "interface_id requires parent_id")
        if list_interfaces and (parent_id is None or interface_id is not None):
            raise HTTPException(422, "list_interfaces requires a parent without interface_id")
        if sort_by not in _SORT_COLUMNS:
            raise HTTPException(422, "Unsupported sort column")
        requested_groups = None
        if group_ids is not None:
            try:
                requested_groups = json.loads(group_ids)
            except (TypeError, ValueError):
                raise HTTPException(422, "Invalid group IDs")
            if (not isinstance(requested_groups, list) or not 1 <= len(requested_groups) <= 50
                    or any(type(value) is not int or not 1 <= value <= 2147483647
                           for value in requested_groups)
                    or len(set(requested_groups)) != len(requested_groups)
                    or ids_after is None or parent_id is not None or list_interfaces):
                raise HTTPException(422, "Invalid group ID enumeration")
        where, values = conditions(search, location, vlan, device_type, os_filter,
                                   criticality, security_zone, owner, freshness, missing_location)
        where, values = _column_conditions(where, values, column_filters)
        direction = "DESC" if sort_order == "desc" else "ASC"
        nulls = "FIRST" if sort_order == "desc" else "LAST"
        sort_expression = ("""CASE WHEN e.last_observed_at IS NULL OR e.last_observed_at > CURRENT_TIMESTAMP
                               THEN 'unknown' WHEN e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days'
                               THEN 'stale' ELSE 'fresh' END""" if sort_by == "freshness_status"
                           else f'e.{sort_by}' + (' COLLATE "C"' if sort_by in _TEXT_COLUMNS else ''))
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                if ids_after is not None and requested_groups is None:
                    if parent_id is not None or list_interfaces:
                        raise HTTPException(422, "ID enumeration cannot target a group")
                    if ids_until is None:
                        cur.execute(f"SELECT MAX(e.id) AS max_id FROM ipam_entries e{where}", values)
                        ids_until = cur.fetchone()["max_id"] or 0
                    conjunction = " AND " if where else " WHERE "
                    cur.execute(f"""SELECT e.id FROM ipam_entries e{where}{conjunction}
                                 e.id > %s AND e.id <= %s ORDER BY e.id LIMIT %s""",
                                [*values, ids_after, ids_until, limit])
                    return {"ids": [row["id"] for row in cur.fetchall()], "ids_until": ids_until,
                            "consistency": "live"}
                cur.execute("""
                    CREATE TEMP TABLE ipam_group_rows (
                        id integer PRIMARY KEY, network text, location text,
                        device_type text, address inet, is_subnet boolean, origin text
                    ) ON COMMIT DROP
                """)
                cur.execute("""
                    CREATE FUNCTION pg_temp.ipam_group_inet(value text) RETURNS inet
                    LANGUAGE plpgsql IMMUTABLE AS $$
                    BEGIN RETURN value::inet;
                    EXCEPTION WHEN invalid_text_representation OR invalid_parameter_value
                    THEN RETURN NULL;
                    END $$;
                """)
                cur.execute(f"""
                    INSERT INTO ipam_group_rows
                    SELECT e.id, e.network, COALESCE(NULLIF(e.network_location, ''), 'Unknown'),
                           e.device_type, pg_temp.ipam_group_inet(e.network),
                           position('/' in e.network) > 0,
                           NULLIF(to_jsonb(e)->>'origin_mission_id', '')
                    FROM ipam_entries e{where}
                """, values)
                cur.execute("CREATE INDEX ON ipam_group_rows(location, is_subnet)")
                cur.execute("CREATE INDEX ON ipam_group_rows USING gist(address inet_ops)")
                cur.execute("""
                    CREATE TEMP TABLE ipam_group_interfaces ON COMMIT DROP AS
                    SELECT l.id, l.parent_entry_id, l.interface_name, l.sub_interface,
                           l.ip_address, l.subnet_mask, l.vlan, l.description, l.admin_status,
                           NULL::text AS oper_status, NULL::text AS mac_address,
                           l.created_at, pg_temp.ipam_group_inet(l.ip_address) AS address
                    FROM ipam_device_interfaces l JOIN ipam_group_rows p ON p.id = l.parent_entry_id
                    UNION ALL
                    SELECT -i.id, i.ipam_entry_id, i.interface_name, NULL::text,
                           i.ip_address, i.subnet_mask, COALESCE(i.vlan, i.native_vlan),
                           i.description, i.admin_status, i.oper_status, i.mac_address,
                           i.last_seen, pg_temp.ipam_group_inet(i.ip_address)
                    FROM ipam_device_interfaces_enriched i
                    JOIN ipam_group_rows p ON p.id = i.ipam_entry_id
                    WHERE NOT EXISTS (
                        SELECT 1 FROM ipam_device_interfaces l
                        WHERE l.parent_entry_id = i.ipam_entry_id AND l.interface_name = i.interface_name
                    )
                """)
                cur.execute("CREATE INDEX ON ipam_group_interfaces(parent_entry_id)")
                cur.execute("""
                    CREATE TEMP TABLE ipam_group_assignments (
                        host_id integer PRIMARY KEY, parent_id integer NOT NULL, interface_id integer
                    ) ON COMMIT DROP
                """)
                cur.execute("CREATE INDEX ON ipam_group_assignments(parent_id, interface_id)")
                # All subnet roots are processed before standalone device roots.
                cur.execute("""
                    INSERT INTO ipam_group_assignments
                    SELECT DISTINCT ON (h.id) h.id, s.id, i.id
                    FROM ipam_group_rows s
                    JOIN ipam_group_rows h ON h.location = s.location
                        AND h.origin IS NOT DISTINCT FROM s.origin
                        AND NOT h.is_subnet AND h.address IS NOT NULL
                    LEFT JOIN ipam_group_interfaces i ON i.parent_entry_id = s.id
                        AND s.device_type IN ('Router', 'Switch', 'Firewall')
                        AND position('/' in COALESCE(i.ip_address, '')) > 0
                        AND h.address <<= i.address
                    WHERE s.is_subnet AND
                        (i.id IS NOT NULL OR (s.address IS NOT NULL AND h.address <<= s.address))
                    ORDER BY h.id, host(s.address)::inet NULLS LAST, masklen(s.address) DESC NULLS LAST,
                             s.network COLLATE "C", s.id,
                             CASE WHEN i.id IS NULL THEN 1 ELSE 0 END,
                             i.interface_name COLLATE "C", i.sub_interface COLLATE "C", i.id
                """)
                cur.execute("""
                    CREATE TEMP TABLE ipam_group_roots (
                        id integer PRIMARY KEY
                    ) ON COMMIT DROP
                """)
                cur.execute("INSERT INTO ipam_group_roots SELECT id FROM ipam_group_rows WHERE is_subnet")
                cur.execute("""
                    CREATE TEMP TABLE ipam_group_device_status ON COMMIT DROP AS
                    SELECT r.id, r.location, r.address, r.origin,
                           row_number() OVER (ORDER BY r.location COLLATE "C",
                               r.address NULLS LAST, r.network COLLATE "C", r.id) AS priority,
                           NULL::boolean AS is_root
                    FROM ipam_group_rows r
                    WHERE NOT r.is_subnet AND r.device_type IN ('Router', 'Switch', 'Firewall')
                      AND NOT EXISTS (SELECT 1 FROM ipam_group_assignments a WHERE a.host_id = r.id)
                """)
                cur.execute("CREATE UNIQUE INDEX ON ipam_group_device_status(id)")
                cur.execute("CREATE INDEX ON ipam_group_device_status(location, priority)")
                cur.execute("CREATE INDEX ON ipam_group_interfaces USING gist(address inet_ops)")
                # Resolve independent devices in parallel rounds. A device is claimed
                # by an earlier root, otherwise it becomes a root once all earlier
                # possible parents have been resolved. No per-device SQL round trips.
                cur.execute("""
                    DO $$
                    DECLARE remaining bigint; progressed bigint;
                    BEGIN
                        LOOP
                            UPDATE ipam_group_device_status child SET is_root = false
                            WHERE child.is_root IS NULL AND EXISTS (
                                SELECT 1 FROM ipam_group_device_status parent
                                JOIN ipam_group_interfaces i ON i.parent_entry_id = parent.id
                                WHERE parent.is_root AND parent.location = child.location
                                  AND parent.origin IS NOT DISTINCT FROM child.origin
                                  AND parent.priority < child.priority AND child.address <<= i.address
                                  AND position('/' in COALESCE(i.ip_address, '')) > 0
                            );
                            UPDATE ipam_group_device_status child SET is_root = true
                            WHERE child.is_root IS NULL AND NOT EXISTS (
                                SELECT 1 FROM ipam_group_device_status parent
                                JOIN ipam_group_interfaces i ON i.parent_entry_id = parent.id
                                WHERE parent.is_root IS NULL AND parent.location = child.location
                                  AND parent.origin IS NOT DISTINCT FROM child.origin
                                  AND parent.priority < child.priority AND child.address <<= i.address
                                  AND position('/' in COALESCE(i.ip_address, '')) > 0
                            );
                            GET DIAGNOSTICS progressed = ROW_COUNT;
                            SELECT COUNT(*) INTO remaining FROM ipam_group_device_status WHERE is_root IS NULL;
                            EXIT WHEN remaining = 0;
                            IF progressed = 0 THEN
                                RAISE EXCEPTION 'Unable to resolve grouped device ordering';
                            END IF;
                        END LOOP;
                    END $$;
                """)
                cur.execute("""
                    INSERT INTO ipam_group_roots
                    SELECT id FROM ipam_group_device_status WHERE is_root
                """)
                cur.execute("""
                    INSERT INTO ipam_group_assignments(host_id, parent_id, interface_id)
                    SELECT DISTINCT ON (h.id) h.id, parent.id, i.id
                    FROM ipam_group_device_status parent
                    JOIN ipam_group_interfaces i ON i.parent_entry_id = parent.id
                    JOIN ipam_group_rows h ON h.location = parent.location AND NOT h.is_subnet
                        AND h.origin IS NOT DISTINCT FROM parent.origin
                        AND h.address IS NOT NULL AND h.address <<= i.address
                    WHERE parent.is_root AND position('/' in COALESCE(i.ip_address, '')) > 0
                      AND NOT EXISTS (SELECT 1 FROM ipam_group_roots root WHERE root.id = h.id)
                      AND NOT EXISTS (SELECT 1 FROM ipam_group_assignments a WHERE a.host_id = h.id)
                    ORDER BY h.id, parent.priority, i.interface_name COLLATE "C",
                             i.sub_interface COLLATE "C", i.id
                """)
                cur.execute("""
                    INSERT INTO ipam_group_roots
                    SELECT r.id FROM ipam_group_rows r
                    WHERE NOT r.is_subnet
                      AND NOT EXISTS (SELECT 1 FROM ipam_group_assignments a WHERE a.host_id = r.id)
                    ON CONFLICT DO NOTHING
                """)
                if requested_groups is not None:
                    cur.execute("SELECT COUNT(*) AS count FROM ipam_group_roots WHERE id = ANY(%s)",
                                (requested_groups,))
                    if cur.fetchone()["count"] != len(requested_groups):
                        raise HTTPException(409, "Groups changed; reload the page before selecting")
                    if ids_until is None:
                        cur.execute("""SELECT MAX(id) AS max_id FROM (
                            SELECT id FROM ipam_group_roots WHERE id = ANY(%s)
                            UNION ALL SELECT host_id FROM ipam_group_assignments WHERE parent_id = ANY(%s)
                        ) selected""", (requested_groups, requested_groups))
                        ids_until = cur.fetchone()["max_id"] or 0
                    cur.execute("""SELECT id FROM (
                        SELECT id FROM ipam_group_roots WHERE id = ANY(%s)
                        UNION ALL SELECT host_id FROM ipam_group_assignments WHERE parent_id = ANY(%s)
                    ) selected WHERE id > %s AND id <= %s ORDER BY id LIMIT %s""",
                                (requested_groups, requested_groups, ids_after, ids_until, limit))
                    return {"ids": [row["id"] for row in cur.fetchall()], "ids_until": ids_until,
                            "consistency": "live"}
                cur.execute("SELECT COUNT(*) AS count FROM ipam_group_rows")
                total_entries = cur.fetchone()["count"]
                if parent_id is None:
                    cur.execute("SELECT COUNT(*) AS count FROM ipam_group_roots")
                    total = cur.fetchone()["count"]
                    cur.execute(f"""
                        SELECT e.*, owner.email AS owner_analyst_email,
                               CASE WHEN e.last_observed_at IS NULL OR e.last_observed_at > CURRENT_TIMESTAMP
                                    THEN 'unknown' WHEN e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days'
                                    THEN 'stale' ELSE 'fresh' END AS freshness_status,
                               r.is_subnet,
                               (SELECT COUNT(*) FROM ipam_group_assignments a
                                WHERE a.parent_id = e.id AND a.interface_id IS NULL) AS child_count,
                               (SELECT COUNT(*) FROM ipam_group_interfaces i
                                WHERE i.parent_entry_id = e.id
                                  AND r.device_type IN ('Router', 'Switch', 'Firewall')) AS interface_count
                        FROM ipam_group_roots root JOIN ipam_group_rows r ON r.id = root.id
                        JOIN ipam_entries e ON e.id = root.id
                        LEFT JOIN analyst_profiles owner ON owner.id = e.owner_analyst_id
                        ORDER BY r.location COLLATE "C", r.is_subnet DESC,
                                 (CASE WHEN r.device_type IN ('Router', 'Switch', 'Firewall') THEN 0 ELSE 1 END),
                                 {sort_expression} {direction} NULLS {nulls}, r.id LIMIT %s OFFSET %s
                    """, (limit, offset))
                    return {"groups": [dict(row) for row in cur.fetchall()], "total_groups": total,
                            "total_entries": total_entries, "limit": limit, "offset": offset,
                            "consistency": "live"}
                cur.execute("SELECT 1 FROM ipam_group_roots WHERE id = %s", (parent_id,))
                if not cur.fetchone():
                    raise HTTPException(404, "Group not found")
                if list_interfaces:
                    cur.execute("""
                        SELECT COUNT(*) AS count FROM ipam_group_interfaces i
                        JOIN ipam_group_rows r ON r.id = i.parent_entry_id
                        WHERE i.parent_entry_id = %s
                          AND r.device_type IN ('Router', 'Switch', 'Firewall')
                    """, (parent_id,))
                    total = cur.fetchone()["count"]
                    cur.execute("""
                        SELECT i.id, i.parent_entry_id, i.interface_name, i.sub_interface,
                               i.ip_address, i.subnet_mask, i.vlan, i.description, i.admin_status,
                               i.oper_status, i.mac_address, i.created_at,
                               (SELECT COUNT(*) FROM ipam_group_assignments a
                                WHERE a.parent_id = i.parent_entry_id AND a.interface_id = i.id) AS child_count
                        FROM ipam_group_interfaces i
                        JOIN ipam_group_rows r ON r.id = i.parent_entry_id
                        WHERE i.parent_entry_id = %s
                          AND r.device_type IN ('Router', 'Switch', 'Firewall')
                        ORDER BY i.interface_name COLLATE "C", i.sub_interface COLLATE "C", i.id
                        LIMIT %s OFFSET %s
                    """, (parent_id, limit, offset))
                    return {"interfaces": [dict(row) for row in cur.fetchall()], "total": total,
                            "limit": limit, "offset": offset, "parent_id": parent_id,
                            "consistency": "live"}
                if interface_id is not None:
                    cur.execute("""
                        SELECT 1 FROM ipam_group_interfaces
                        WHERE id = %s AND parent_entry_id = %s
                    """, (interface_id, parent_id))
                    if not cur.fetchone():
                        raise HTTPException(404, "Interface not found in group")
                cur.execute("""
                    SELECT COUNT(*) AS count FROM ipam_group_assignments
                    WHERE parent_id = %s AND interface_id IS NOT DISTINCT FROM %s
                """, (parent_id, interface_id))
                total = cur.fetchone()["count"]
                cur.execute(f"""
                    SELECT e.*, owner.email AS owner_analyst_email,
                           CASE WHEN e.last_observed_at IS NULL OR e.last_observed_at > CURRENT_TIMESTAMP
                                THEN 'unknown' WHEN e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days'
                                THEN 'stale' ELSE 'fresh' END AS freshness_status
                    FROM ipam_group_assignments a JOIN ipam_entries e ON e.id = a.host_id
                    LEFT JOIN analyst_profiles owner ON owner.id = e.owner_analyst_id
                    JOIN ipam_group_rows r ON r.id = e.id
                    WHERE a.parent_id = %s AND a.interface_id IS NOT DISTINCT FROM %s
                    ORDER BY {sort_expression} {direction} NULLS {nulls}, r.id
                    LIMIT %s OFFSET %s
                """, (parent_id, interface_id, limit, offset))
                return {"entries": [dict(row) for row in cur.fetchall()], "total": total,
                        "limit": limit, "offset": offset, "parent_id": parent_id,
                        "interface_id": interface_id, "consistency": "live"}
        except HTTPException:
            raise
        except Exception:
            logger.exception("Failed to query grouped IPAM inventory")
            raise HTTPException(500, "Failed to query grouped inventory")
        finally:
            conn.rollback()
            db.return_connection(conn)

    return router

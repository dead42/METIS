"""Bounded, flat IPAM inventory queries, independent of the legacy hierarchy."""

import logging
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, StrictInt, StrictStr
from psycopg2.extras import RealDictCursor

from ipam_clear_field import StaleIPAMFieldError, clear_ipam_field

logger = logging.getLogger(__name__)

SORT_COLUMNS = {
    name: f"e.{name}" for name in (
        "id", "network", "network_location", "system_name", "vlan", "device_type",
        "os", "description", "criticality", "security_zone", "updated_at",
    )
}
SORT_COLUMNS["freshness_status"] = """CASE WHEN e.last_observed_at IS NULL
    OR e.last_observed_at > CURRENT_TIMESTAMP THEN 'unknown'
    WHEN e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days' THEN 'stale'
    ELSE 'fresh' END"""


def _conditions(search, location, vlan, device_type, os_filter, criticality,
                security_zone, owner, freshness, missing_location):
    conditions, values = [], []
    if search:
        # Treat SQL LIKE metacharacters as literal search text.
        term = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions.append("""(e.network ILIKE %s OR e.system_name ILIKE %s
            OR e.device_type ILIKE %s OR e.os ILIKE %s OR e.description ILIKE %s
            OR e.vlan::text ILIKE %s)""")
        values.extend([f"%{term}%"] * 6)
    for column, value in (("network_location", location), ("device_type", device_type),
                          ("os", os_filter)):
        if value:
            conditions.append(f"e.{column} = %s")
            values.append(value)
    if vlan == "none":
        conditions.append("e.vlan IS NULL")
    elif vlan:
        try:
            number = int(vlan)
        except ValueError:
            raise HTTPException(422, "VLAN must be an integer or 'none'")
        if not 1 <= number <= 4094:
            raise HTTPException(422, "VLAN must be between 1 and 4094")
        conditions.append("e.vlan = %s")
        values.append(number)
    if criticality:
        conditions.append("COALESCE(NULLIF(e.criticality, ''), 'medium') = %s")
        values.append(criticality)
    if security_zone:
        conditions.append("COALESCE(NULLIF(e.security_zone, ''), 'internal') = %s")
        values.append(security_zone)
    if owner:
        conditions.append("e.owner_analyst_id IS NULL" if owner == "unassigned"
                          else "e.owner_analyst_id IS NOT NULL")
    if freshness:
        conditions.append({
            "unknown": "(e.last_observed_at IS NULL OR e.last_observed_at > CURRENT_TIMESTAMP)",
            "stale": "e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days'",
            "fresh": "(e.last_observed_at > CURRENT_TIMESTAMP - INTERVAL '90 days' AND e.last_observed_at <= CURRENT_TIMESTAMP)",
        }[freshness])
    if missing_location:
        conditions.append("NULLIF(BTRIM(e.network_location), '') IS NULL")
    return (" WHERE " + " AND ".join(conditions) if conditions else ""), values


def build_ipam_inventory_router(db, require_auth):
    router = APIRouter(prefix="/api/ipam/inventory", dependencies=[Depends(require_auth)])

    class ClearFieldRequest(BaseModel):
        field: Literal["system_name", "vlan", "device_type", "os", "description", "criticality", "security_zone"]
        expected_value: Optional[StrictStr | StrictInt] = Field(...)

    @router.post("/{entry_id}/clear-field")
    def clear_field(entry_id: int, request: ClearFieldRequest, user=Depends(require_auth)):
        if entry_id <= 0:
            raise HTTPException(422, "Invalid entry ID")
        actor = {"id": user.analyst_id, "name": user.analyst_name, "email": user.email}
        try:
            found = clear_ipam_field(db, entry_id, request.field, request.expected_value, actor)
        except StaleIPAMFieldError:
            raise HTTPException(409, "Field changed since editing began; reload and try again")
        if not found:
            raise HTTPException(404, "IPAM entry not found")
        db.add_audit_log(action="update_ipam_entry", category="ipam", actor_id=user.analyst_id,
                         actor_name=user.analyst_name, actor_email=user.email,
                         details={"entry_id": entry_id, "cleared_field": request.field})
        return {"id": entry_id, "cleared": request.field}

    @router.get("/dashboard/summary")
    def dashboard_summary(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        """Return aggregate cards and a bounded page of location summaries."""
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                cursor.execute("""
                    SELECT COUNT(*) AS total_entries,
                           COUNT(DISTINCT COALESCE(NULLIF(network_location, ''), 'Unknown')) AS inventory_locations,
                           COUNT(*) FILTER (WHERE position('/' in network) > 0) AS total_subnets,
                           COUNT(*) FILTER (WHERE position('/' in network) = 0) AS total_devices,
                           COUNT(*) FILTER (WHERE position('/' in network) = 0 AND
                               (COALESCE(has_vuln_scan, false) OR COALESCE(has_ktc, false) OR
                                (COALESCE(device_type, '') NOT IN ('Router', 'Switch', 'Firewall') AND
                                 (COALESCE(has_elastic, false) OR COALESCE(has_hx, false) OR COALESCE(has_sysmon, false)))))
                               AS covered_devices,
                           COUNT(*) FILTER (WHERE criticality = 'critical') AS critical,
                           COUNT(*) FILTER (WHERE criticality = 'high') AS high,
                           COUNT(*) FILTER (WHERE COALESCE(NULLIF(criticality, ''), 'medium') = 'medium') AS medium,
                           COUNT(*) FILTER (WHERE criticality = 'low') AS low
                    FROM ipam_entries
                """)
                summary = dict(cursor.fetchone())
                cursor.execute("""
                    SELECT
                      (SELECT COUNT(*) FROM ipam_device_interfaces l
                       JOIN ipam_entries p ON p.id = l.parent_entry_id)
                      +
                      (SELECT COUNT(*) FROM ipam_device_interfaces_enriched e
                       JOIN ipam_entries p ON p.id = e.ipam_entry_id
                       WHERE NOT EXISTS (
                         SELECT 1 FROM ipam_device_interfaces l
                         WHERE l.parent_entry_id = e.ipam_entry_id
                           AND l.interface_name = e.interface_name
                       )) AS total_interfaces
                """)
                summary.update(cursor.fetchone())
                cursor.execute("""
                    WITH names AS (
                        SELECT name FROM ipam_locations
                        UNION
                        SELECT COALESCE(NULLIF(network_location, ''), 'Unknown') FROM ipam_entries
                    )
                    SELECT COUNT(*) AS total FROM names
                """)
                total_locations = cursor.fetchone()["total"]
                cursor.execute("""
                    WITH names AS (
                        SELECT name FROM ipam_locations
                        UNION
                        SELECT COALESCE(NULLIF(network_location, ''), 'Unknown') FROM ipam_entries
                    ), counts AS (
                        SELECT COALESCE(NULLIF(network_location, ''), 'Unknown') AS name,
                               COUNT(*) AS entries,
                               COUNT(*) FILTER (WHERE position('/' in network) > 0) AS subnets,
                               COUNT(*) FILTER (WHERE position('/' in network) = 0) AS devices,
                               COUNT(*) FILTER (WHERE position('/' in network) = 0 AND
                                   (COALESCE(has_vuln_scan, false) OR COALESCE(has_ktc, false) OR
                                    (COALESCE(device_type, '') NOT IN ('Router', 'Switch', 'Firewall') AND
                                     (COALESCE(has_elastic, false) OR COALESCE(has_hx, false) OR COALESCE(has_sysmon, false)))))
                                   AS covered_devices,
                               COUNT(*) FILTER (WHERE criticality = 'critical') AS critical
                        FROM ipam_entries GROUP BY 1
                    )
                    SELECT n.name, l.id, l.description, l.site_type, l.contact,
                           COALESCE(c.entries, 0) AS entries, COALESCE(c.subnets, 0) AS subnets,
                           COALESCE(c.devices, 0) AS devices, COALESCE(c.covered_devices, 0) AS covered_devices,
                           COALESCE(c.critical, 0) AS critical
                    FROM names n LEFT JOIN counts c ON c.name = n.name
                    LEFT JOIN ipam_locations l ON l.name = n.name
                    ORDER BY lower(n.name), n.name LIMIT %s OFFSET %s
                """, (limit, offset))
                locations = [dict(row) for row in cursor.fetchall()]
                return {"summary": summary, "locations": locations, "total_locations": total_locations,
                        "limit": limit, "offset": offset}
        except Exception:
            logger.exception("Failed to query IPAM dashboard summary")
            raise HTTPException(500, "Failed to query dashboard summary")
        finally:
            conn.rollback()
            db.return_connection(conn)

    @router.get("/{entry_id}")
    def inventory_entry(entry_id: int):
        if entry_id <= 0:
            raise HTTPException(422, "Invalid entry ID")
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                cursor.execute(
                    f"""SELECT e.id, e.network, e.network_location, e.system_name, e.vlan,
                               e.interface, e.device_type, e.os, e.description, e.has_elastic,
                               e.has_hx, e.has_sysmon, e.has_vuln_scan, e.has_ktc,
                               e.mac_address, e.criticality, e.security_zone, e.gateway,
                               e.dhcp_enabled, e.dhcp_range_start, e.dhcp_range_end,
                               e.dns_primary, e.dns_secondary, e.os_hash, e.baseline_os_hash,
                               e.last_active_scan_at, e.discovered_open_ports,
                               e.scan_confidence_summary, e.do_not_scan, e.comments,
                               e.created_at, e.updated_at, e.entry_origin, e.origin_metadata,
                               e.owner_analyst_id, e.first_observed_at, e.last_observed_at,
                               a.email AS owner_analyst_email,
                               {SORT_COLUMNS['freshness_status']} AS freshness_status
                        FROM ipam_entries e
                        LEFT JOIN analyst_profiles a ON a.id = e.owner_analyst_id
                        WHERE e.id = %s""",
                    (entry_id,),
                )
                entry = cursor.fetchone()
                if entry is None:
                    raise HTTPException(404, "IPAM entry not found")
                return dict(entry)
        except HTTPException:
            raise
        except Exception:
            logger.exception("Failed to query IPAM inventory entry")
            raise HTTPException(500, "Failed to query inventory entry")
        finally:
            conn.rollback()
            db.return_connection(conn)

    @router.get("")
    def inventory(
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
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
        sort_by: str = "network",
        sort_order: Literal["asc", "desc"] = "asc",
        ids_after: Optional[int] = Query(None, ge=0),
        ids_until: Optional[int] = Query(None, ge=0),
    ):
        if sort_by not in SORT_COLUMNS:
            raise HTTPException(422, "Unsupported sort column")
        where, values = _conditions(search, location, vlan, device_type, os_filter,
                                    criticality, security_zone, owner, freshness,
                                    missing_location)
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                # Count and rows must describe the same database snapshot.
                cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                if ids_after is not None:
                    if ids_until is None:
                        cursor.execute(f"SELECT MAX(e.id) AS max_id FROM ipam_entries e{where}", values)
                        ids_until = cursor.fetchone()["max_id"] or 0
                    conjunction = " AND " if where else " WHERE "
                    cursor.execute(
                        f"SELECT e.id FROM ipam_entries e{where}{conjunction}e.id > %s AND e.id <= %s ORDER BY e.id LIMIT %s",
                        [*values, ids_after, ids_until, limit],
                    )
                    return {"ids": [row["id"] for row in cursor.fetchall()], "ids_until": ids_until}
                cursor.execute(f"SELECT COUNT(*) AS total FROM ipam_entries e{where}", values)
                total = cursor.fetchone()["total"]
                direction = "DESC" if sort_order == "desc" else "ASC"
                cursor.execute(
                    f"""SELECT e.id, e.network, e.network_location, e.system_name, e.vlan,
                               e.device_type, e.os, e.criticality, e.security_zone,
                               {SORT_COLUMNS['freshness_status']} AS freshness_status
                        FROM ipam_entries e{where}
                        ORDER BY {SORT_COLUMNS[sort_by]} {direction} NULLS LAST, e.id ASC
                        LIMIT %s OFFSET %s""",
                    [*values, limit, offset],
                )
                return {"entries": [dict(row) for row in cursor.fetchall()],
                        "total": total, "limit": limit, "offset": offset}
        except HTTPException:
            raise
        except Exception:
            logger.exception("Failed to query flat IPAM inventory")
            raise HTTPException(500, "Failed to query inventory")
        finally:
            conn.rollback()
            db.return_connection(conn)

    return router

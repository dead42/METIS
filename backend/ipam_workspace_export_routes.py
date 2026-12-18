"""Workspace-only spreadsheet export. Import requires separate provenance-safe plumbing."""

import csv
import io
import logging
from typing import Annotated, Literal, Optional

import openpyxl
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.responses import StreamingResponse
from psycopg2.extras import RealDictCursor

from database import _require_ipam_scope_schema
from missions import get_mission

logger = logging.getLogger(__name__)
_FIELDS = [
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
    ("Freshness Status", "freshness_status"), ("Origin Mission ID", "origin_mission_id"), ("Entry ID", "id"),
]
_BOOLS = {"has_elastic", "has_hx", "has_sysmon", "has_vuln_scan", "has_ktc", "dhcp_enabled"}
_IFIELDS = [
    ("Parent Network/IP", "parent_network"), ("Interface Name", "interface_name"),
    ("Sub-Interface", "sub_interface"), ("IP Address", "ip_address"), ("Subnet Mask", "subnet_mask"),
    ("VLAN", "vlan"), ("Description", "description"), ("Admin Status", "admin_status"),
    ("Origin Mission ID", "origin_mission_id"), ("Parent Entry ID", "parent_entry_id"),
    ("Network Location", "network_location"), ("Interface ID", "interface_id"),
]


def _cell(value):
    if value is None:
        return ""
    if hasattr(value, "isoformat"):
        value = value.isoformat()
    # Avoid interpreting untrusted inventory text as a spreadsheet formula.
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def _entry_cells(entry):
    result = []
    for _, field in _FIELDS:
        value = entry.get(field)
        if field in _BOOLS:
            value = "Yes" if value else "No"
        elif field == "comments":
            value = "; ".join(
                f"{item.get('text', '')} ({item.get('analyst', 'Unknown')} - {item.get('timestamp', '')})"
                for item in (value or []) if isinstance(item, dict))
        elif field == "owner_analyst_email" and not value and entry.get("owner_analyst_id"):
            value = f"__MISSING_EMAIL_FOR_ANALYST_{entry['owner_analyst_id']}__"
        result.append(_cell(value))
    return result


def export_workspace_ipam(db, mission_id, analyst_id, *, format="xlsx", search=None,
                          network_location=None, vlan=None, device_type=None, os_filter=None,
                          missing_owner=None, missing_location=None, freshness_status=None):
    """Produce one consistent, authorized snapshot; never silently truncate."""
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            _require_ipam_scope_schema(cur)
            mission = get_mission(cur, mission_id, analyst_id)
            if mission["workspace_hunt_id"] is None:
                raise HTTPException(404, "Hunt workspace not found")
            where = ["e.origin_mission_id = %s"]
            values = [mission_id]
            if search:
                fields = ("network", "system_name", "device_type", "os", "description", "network_location",
                          "interface", "security_zone", "criticality", "comments::text")
                where.append("(" + " OR ".join(f"e.{field} ILIKE %s" for field in fields) + ")")
                values.extend([f"%{search}%"] * len(fields))
            for value, condition in ((network_location, "e.network_location = %s"),
                                     (vlan, "e.vlan = %s"),
                                     (device_type, "e.device_type ILIKE %s"),
                                     (os_filter, "e.os ILIKE %s")):
                if value is not None and value != "":
                    where.append(condition)
                    values.append(f"%{value}%" if "ILIKE" in condition else value)
            if missing_owner is not None:
                where.append("e.owner_analyst_id IS NULL" if missing_owner else "e.owner_analyst_id IS NOT NULL")
            if missing_location is not None:
                where.append("NULLIF(BTRIM(e.network_location), '') IS NULL" if missing_location else
                             "NULLIF(BTRIM(e.network_location), '') IS NOT NULL")
            if freshness_status:
                where.append({
                    "unknown": "(e.last_observed_at IS NULL OR e.last_observed_at > CURRENT_TIMESTAMP)",
                    "stale": "e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days'",
                    "fresh": "(e.last_observed_at > CURRENT_TIMESTAMP - INTERVAL '90 days' AND e.last_observed_at <= CURRENT_TIMESTAMP)",
                }[freshness_status])
            cur.execute(f"""SELECT e.*, a.email AS owner_analyst_email,
                    CASE WHEN e.last_observed_at IS NULL OR e.last_observed_at > CURRENT_TIMESTAMP THEN 'unknown'
                         WHEN e.last_observed_at <= CURRENT_TIMESTAMP - INTERVAL '90 days' THEN 'stale'
                         ELSE 'fresh' END AS freshness_status
                FROM ipam_entries e LEFT JOIN analyst_profiles a ON a.id = e.owner_analyst_id
                WHERE {' AND '.join(where)} ORDER BY e.network_location, e.network, e.id LIMIT 50001""", values)
            entries = cur.fetchall()
            if len(entries) > 50000:
                raise HTTPException(413, "Workspace export exceeds 50000 entries; narrow the filters")
            interfaces = []
            if format == "xlsx" and entries:
                ids = [row["id"] for row in entries]
                cur.execute("""SELECT i.parent_entry_id, p.network AS parent_network, p.network_location,
                        i.interface_name, i.sub_interface, i.ip_address, i.subnet_mask, i.vlan,
                        i.description, i.admin_status, p.origin_mission_id, i.id AS interface_id
                    FROM ipam_device_interfaces i JOIN ipam_entries p ON p.id = i.parent_entry_id
                    WHERE p.origin_mission_id = %s AND p.id = ANY(%s)
                    UNION ALL
                    SELECT i.ipam_entry_id, p.network, p.network_location, i.interface_name,
                        NULL::text, i.ip_address, i.subnet_mask, COALESCE(i.vlan, i.native_vlan),
                        i.description, i.admin_status, p.origin_mission_id, -i.id
                    FROM ipam_device_interfaces_enriched i JOIN ipam_entries p ON p.id = i.ipam_entry_id
                    WHERE p.origin_mission_id = %s AND p.id = ANY(%s)
                      AND NOT EXISTS (SELECT 1 FROM ipam_device_interfaces l
                          WHERE l.parent_entry_id = i.ipam_entry_id AND l.interface_name = i.interface_name)
                    ORDER BY parent_network, interface_name LIMIT 50001""", (mission_id, ids, mission_id, ids))
                interfaces = cur.fetchall()
                if len(interfaces) > 50000:
                    raise HTTPException(413, "Workspace export exceeds 50000 interfaces; narrow the filters")
        if format == "csv":
            output = io.StringIO(newline="")
            writer = csv.writer(output)
            writer.writerow([header for header, _ in _FIELDS])
            writer.writerows(_entry_cells(entry) for entry in entries)
            return output.getvalue().encode("utf-8-sig"), "text/csv", "csv"
        workbook = openpyxl.Workbook()
        sheet = workbook.active
        sheet.title = "IPAM Entries"
        sheet.append([header for header, _ in _FIELDS])
        for entry in entries:
            sheet.append(_entry_cells(entry))
        if interfaces:
            sheet = workbook.create_sheet("Device Interfaces")
            sheet.append([header for header, _ in _IFIELDS])
            for item in interfaces:
                sheet.append([_cell(item.get(field)) for _, field in _IFIELDS])
        output = io.BytesIO()
        workbook.save(output)
        return output.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx"
    finally:
        try:
            conn.rollback()
        finally:
            db.return_connection(conn)


def build_ipam_workspace_export_router(db, require_auth):
    router = APIRouter(prefix="/api/ipam/workspaces/{mission_id}")

    @router.get("/export")
    def export(mission_id: Annotated[int, Path(gt=0, le=2147483647)],
               format: Literal["xlsx", "csv"] = "xlsx",
               search: Optional[str] = Query(None, max_length=200),
               network_location: Optional[str] = Query(None, max_length=200),
               vlan: Optional[int] = None, device_type: Optional[str] = None,
               os_filter: Optional[str] = None, missing_owner: Optional[bool] = None,
               missing_location: Optional[bool] = None,
               freshness_status: Optional[Literal["unknown", "fresh", "stale"]] = None,
               user=Depends(require_auth)):
        try:
            data, media_type, extension = export_workspace_ipam(
                db, mission_id, user.analyst_id, format=format, search=search,
                network_location=network_location, vlan=vlan, device_type=device_type,
                os_filter=os_filter, missing_owner=missing_owner, missing_location=missing_location,
                freshness_status=freshness_status)
            return StreamingResponse(iter([data]), media_type=media_type,
                                     headers={"Content-Disposition": f"attachment; filename=ipam_export.{extension}"})
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Workspace export failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to export workspace inventory") from exc

    return router

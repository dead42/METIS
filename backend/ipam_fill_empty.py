"""Atomic fill-empty-only updates for explicitly selected IPAM entries."""

import json
import logging
from datetime import datetime

from psycopg2.extras import RealDictCursor
from psycopg2 import sql

from ipam_identity_history import set_identity_history_actor
from database import _audit_ipam_mutation, _lock_ipam_entry_for_write
from models import VALID_DEVICE_TYPES, canonicalize_device_type

logger = logging.getLogger(__name__)

FIELD_LABELS = {
    "system_name": "System Name", "vlan": "VLAN", "interface": "Interface",
    "device_type": "Device Type", "os": "OS", "description": "Description",
    "has_elastic": "Elastic Agent", "has_hx": "HX Agent", "has_sysmon": "Sysmon",
    "has_vuln_scan": "Vuln Scan", "has_ktc": "KTC", "mac_address": "MAC Address",
    "criticality": "Criticality", "security_zone": "Security Zone", "gateway": "Gateway",
    "dhcp_enabled": "DHCP Enabled", "dhcp_range_start": "DHCP Range Start",
    "dhcp_range_end": "DHCP Range End", "dns_primary": "DNS Primary",
    "dns_secondary": "DNS Secondary", "os_hash": "OS/Firmware Hash",
}
NETWORK_DEVICE_TYPES = {"Router", "Switch", "Firewall"}
EMPTY_TO_NULL = {
    "system_name", "interface", "device_type", "os", "description", "mac_address",
    "gateway", "dhcp_range_start", "dhcp_range_end", "dns_primary", "dns_secondary", "os_hash",
}


def fill_empty_ipam_entries(db, updates, actor, *, audit_action=False):
    """Lock each row while evaluating eligibility, changing fields and tracking history."""
    results = {"success": [], "failed": [], "skipped": []}
    for item in updates:
        conn = None
        try:
            if set(item.changes) - FIELD_LABELS.keys():
                results["failed"].append({"id": item.id, "error": "Invalid fields"})
                continue
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                if not _lock_ipam_entry_for_write(cur, item.id, actor):
                    results["failed"].append({"id": item.id, "error": "Entry not found"})
                    conn.rollback()
                    continue
                set_identity_history_actor(cur, actor)
                cur.execute("SELECT * FROM ipam_entries WHERE id = %s FOR UPDATE", (item.id,))
                old = cur.fetchone()
                if old is None:
                    results["failed"].append({"id": item.id, "error": "Entry not found"})
                    conn.rollback()
                    continue
                changes = {
                    field: value for field, value in item.changes.items()
                    if value is not None and (old[field] is None or old[field] == "")
                }
                if not changes:
                    results["skipped"].append(item.id)
                    conn.rollback()
                    continue
                if "device_type" in changes:
                    supplied_type = changes["device_type"]
                    normalized_type = canonicalize_device_type(supplied_type)
                    if supplied_type != "" and (
                            not isinstance(normalized_type, str) or normalized_type not in VALID_DEVICE_TYPES):
                        results["failed"].append({"id": item.id, "error": "Invalid device type"})
                        conn.rollback()
                        continue
                    changes["device_type"] = normalized_type
                agent_fields = ("has_elastic", "has_hx", "has_sysmon")
                if (changes.get("device_type") in NETWORK_DEVICE_TYPES
                        and any(old[field] is True for field in agent_fields)):
                    results["failed"].append({
                        "id": item.id,
                        "error": "Cannot set network device type while endpoint-agent coverage is enabled",
                    })
                    conn.rollback()
                    continue
                device_type = changes.get("device_type") or canonicalize_device_type(old["device_type"])
                if device_type in NETWORK_DEVICE_TYPES:
                    for field in agent_fields:
                        if field in changes:
                            changes[field] = False

                descriptions = []
                values = []
                assignments = []
                for field, value in changes.items():
                    if field == "criticality" and value not in ("critical", "high", "medium", "low"):
                        continue
                    if field == "security_zone" and value not in ("dmz", "internal", "management", "guest", "external", "restricted"):
                        continue
                    if old[field] != value:
                        if isinstance(value, bool):
                            before, after = ("Yes" if old[field] else "No"), ("Yes" if value else "No")
                        else:
                            before, after = old[field] or "(empty)", value or "(empty)"
                        descriptions.append(f"{FIELD_LABELS[field]}: {before} → {after}")
                    assignments.append(sql.SQL("{} = %s").format(sql.Identifier(field)))
                    values.append((value or None) if field in EMPTY_TO_NULL else value)
                if not assignments:
                    results["skipped"].append(item.id)
                    conn.rollback()
                    continue
                name = actor.get("name")
                if descriptions and name:
                    comments = old["comments"] or []
                    if isinstance(comments, str):
                        comments = json.loads(comments)
                    if not isinstance(comments, list):
                        comments = []
                    comments.insert(0, {"text": "Updated: " + ", ".join(descriptions),
                                        "timestamp": datetime.now().isoformat(), "analyst": name})
                    assignments.append(sql.SQL("comments = %s::jsonb"))
                    values.append(json.dumps(comments))
                if name:
                    assignments.append(sql.SQL("updated_by = %s"))
                    values.append(name)
                assignments.append(sql.SQL("updated_at = CURRENT_TIMESTAMP"))
                values.append(item.id)
                cur.execute(sql.SQL("UPDATE ipam_entries SET {} WHERE id = %s")
                            .format(sql.SQL(", ").join(assignments)), values)
                if audit_action:
                    _audit_ipam_mutation(cur, "bulk_update_ipam", item.id, actor,
                                         {"fill_empty_only": True})
            conn.commit()
            results["success"].append(item.id)
        except Exception:
            logger.exception("Fill-empty update failed for IPAM entry %s", item.id)
            if conn:
                conn.rollback()
            results["failed"].append({"id": item.id, "error": "Update failed"})
        finally:
            if conn:
                db.return_connection(conn)
    return results

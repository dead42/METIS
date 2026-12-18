"""Workspace-scoped counterparts of the existing IPAM interface routes."""

import logging
from contextlib import contextmanager
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path
from psycopg2.extras import RealDictCursor

from database import (_audit_ipam_mutation, _is_duplicate_manual_interface, _lock_device_interface_for_write,
                      _lock_ipam_entry_for_write, _require_ipam_scope_schema)
from missions import get_mission
from models import DeviceInterfaceCreate, DeviceInterfaceUpdate

logger = logging.getLogger(__name__)
MissionID = Annotated[int, Path(gt=0, le=2147483647)]
EntryID = Annotated[int, Path(gt=0, le=2147483647)]
InterfaceID = Annotated[int, Path(ge=-2147483647, le=2147483647)]


@contextmanager
def _transaction(db, mission_id, analyst_id, *, write=False):
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _require_ipam_scope_schema(cur)
            mission = get_mission(cur, mission_id, analyst_id, write=write)
            if mission["workspace_hunt_id"] is None:
                raise HTTPException(404, "Hunt workspace not found")
            if write and mission["visibility"] != "shared":
                raise HTTPException(409, "A shared hunt workspace is required")
            yield cur
        if write:
            conn.commit()
        else:
            conn.rollback()
    except BaseException:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)


def list_workspace_interfaces(db, mission_id, analyst_id, *, entry_id=None, enriched=False):
    """Use the same projections and manual-over-enriched precedence as Global."""
    with _transaction(db, mission_id, analyst_id) as cur:
        if enriched:
            cur.execute("""SELECT i.*, p.origin_mission_id
                FROM ipam_device_interfaces_enriched i
                JOIN ipam_entries p ON p.id = i.ipam_entry_id
                WHERE p.origin_mission_id = %s AND i.ipam_entry_id = %s
                ORDER BY i.ifindex NULLS LAST, i.interface_name LIMIT 2000""",
                        (mission_id, entry_id))
        else:
            parent_field = "" if entry_id is not None else ", p.network AS parent_network"
            entry_filter = "AND p.id = %s" if entry_id is not None else ""
            params = (mission_id, entry_id, mission_id, entry_id) if entry_id is not None else (mission_id, mission_id)
            order = "interface_name" if entry_id is not None else "parent_network, interface_name"
            cur.execute(f"""SELECT l.id, l.parent_entry_id, l.interface_name, l.sub_interface,
                    l.ip_address, l.subnet_mask, l.vlan, l.description, l.admin_status,
                    NULL::TEXT AS oper_status, NULL::TEXT AS mac_address, l.created_at,
                    p.origin_mission_id {parent_field}
                FROM ipam_device_interfaces l JOIN ipam_entries p ON p.id = l.parent_entry_id
                WHERE p.origin_mission_id = %s {entry_filter}
                UNION ALL
                SELECT -e.id, e.ipam_entry_id, e.interface_name, NULL::TEXT,
                    e.ip_address, e.subnet_mask, COALESCE(e.vlan, e.native_vlan),
                    e.description, e.admin_status, e.oper_status, e.mac_address, e.last_seen,
                    p.origin_mission_id {parent_field}
                FROM ipam_device_interfaces_enriched e JOIN ipam_entries p ON p.id = e.ipam_entry_id
                WHERE p.origin_mission_id = %s {entry_filter}
                  AND NOT EXISTS (SELECT 1 FROM ipam_device_interfaces l
                    WHERE l.parent_entry_id = e.ipam_entry_id AND l.interface_name = e.interface_name)
                ORDER BY {order}""", params)
        return [dict(row) for row in cur.fetchall()]


def create_workspace_interface(db, mission_id, actor, entry_id, data):
    with _transaction(db, mission_id, actor["id"], write=True) as cur:
        if not _lock_ipam_entry_for_write(cur, entry_id, actor, mission_id):
            raise HTTPException(404, "Parent IPAM entry not found")
        cur.execute("""INSERT INTO ipam_device_interfaces
            (parent_entry_id, interface_name, sub_interface, ip_address, subnet_mask, vlan, description, admin_status)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
            (entry_id, data.interface_name, data.sub_interface, data.ip_address,
             data.subnet_mask, data.vlan, data.description, data.admin_status or "up"))
        iface_id = cur.fetchone()["id"]
        _audit_ipam_mutation(cur, "ipam_interface_created", entry_id, actor,
                             {"mission_id": mission_id, "interface_id": iface_id})
        return iface_id


def change_workspace_interface(db, mission_id, actor, iface_id, *, updates=None):
    if not iface_id:
        raise HTTPException(422, "Invalid interface ID")
    with _transaction(db, mission_id, actor["id"], write=True) as cur:
        if not _lock_device_interface_for_write(cur, iface_id, actor, mission_id):
            raise HTTPException(404, "Interface not found")
        table, parent = (("ipam_device_interfaces_enriched", "ipam_entry_id")
                         if iface_id < 0 else ("ipam_device_interfaces", "parent_entry_id"))
        cur.execute(f"SELECT {parent} FROM {table} WHERE id = %s", (abs(iface_id),))
        parent_id = cur.fetchone()[parent]
        if updates is None:
            cur.execute(f"DELETE FROM {table} WHERE id = %s", (abs(iface_id),))
            action = "ipam_interface_deleted"
        else:
            allowed = {"interface_name", "sub_interface", "ip_address", "subnet_mask",
                       "vlan", "description", "admin_status"}
            if iface_id < 0 and "sub_interface" in updates:
                raise HTTPException(422, "sub_interface is not supported for enriched interfaces")
            fields = [(key, value) for key, value in updates.items()
                      if key in allowed and (value is not None or key == "vlan")]
            if not fields:
                return
            assignments = ", ".join(f"{key} = %s" for key, _ in fields)
            if iface_id < 0 and "vlan" in updates and updates["vlan"] is None:
                # The displayed VLAN falls back to native_vlan for enriched interfaces.
                assignments += ", native_vlan = NULL"
            cur.execute(f"UPDATE {table} SET {assignments} WHERE id = %s",
                        [*(value for _, value in fields), abs(iface_id)])
            action = "ipam_interface_updated"
        if cur.rowcount != 1:
            raise HTTPException(409, "Interface changed; retry")
        _audit_ipam_mutation(cur, action, parent_id, actor,
                             {"mission_id": mission_id, "interface_id": iface_id})


def build_ipam_workspace_interface_router(db, require_auth):
    router = APIRouter(prefix="/api/ipam/workspaces/{mission_id}")

    def actor(user):
        return {"id": user.analyst_id, "name": user.analyst_name, "email": user.email}

    def call(function, *args, **kwargs):
        try:
            return function(*args, **kwargs)
        except HTTPException:
            raise
        except Exception as exc:
            if _is_duplicate_manual_interface(exc):
                raise HTTPException(409, "Interface name and sub-interface already exist for this device") from exc
            logger.error("Workspace interface operation failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to process workspace interface") from exc

    @router.get("/all-interfaces")
    def list_all(mission_id: MissionID, user=Depends(require_auth)):
        return call(list_workspace_interfaces, db, mission_id, user.analyst_id)

    @router.get("/{entry_id}/interfaces")
    def list_entry(mission_id: MissionID, entry_id: EntryID, user=Depends(require_auth)):
        return call(list_workspace_interfaces, db, mission_id, user.analyst_id, entry_id=entry_id)

    @router.get("/{entry_id}/interfaces-enriched")
    def list_enriched(mission_id: MissionID, entry_id: EntryID, user=Depends(require_auth)):
        return call(list_workspace_interfaces, db, mission_id, user.analyst_id, entry_id=entry_id, enriched=True)

    @router.post("/{entry_id}/interfaces")
    def create(mission_id: MissionID, entry_id: EntryID, body: DeviceInterfaceCreate, user=Depends(require_auth)):
        iface_id = call(create_workspace_interface, db, mission_id, actor(user), entry_id, body)
        return {"id": iface_id, "message": "Interface created"}

    @router.put("/interfaces/{iface_id}")
    def update(mission_id: MissionID, iface_id: InterfaceID, body: DeviceInterfaceUpdate, user=Depends(require_auth)):
        call(change_workspace_interface, db, mission_id, actor(user), iface_id,
             updates=body.model_dump(exclude_unset=True))
        return {"message": "Interface updated"}

    @router.delete("/interfaces/{iface_id}")
    def delete(mission_id: MissionID, iface_id: InterfaceID, user=Depends(require_auth)):
        call(change_workspace_interface, db, mission_id, actor(user), iface_id)
        return {"message": "Interface deleted"}

    return router

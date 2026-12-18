"""Strict, insert-only workspace spreadsheet import; never adopts other origins."""

import csv
import io
import logging
import zipfile
from typing import Annotated

import openpyxl
from fastapi import APIRouter, Depends, File, Form, HTTPException, Path, UploadFile
from pydantic import ValidationError
from psycopg2.extras import Json, RealDictCursor

from database import _audit_ipam_mutation, _require_ipam_scope_schema
from ipam_identity_history import set_identity_history_actor
from ipam_workspace_export_routes import _BOOLS, _FIELDS, _IFIELDS
from missions import get_mission
from models import DeviceInterfaceCreate, IPAMEntryCreate

logger = logging.getLogger(__name__)
_MAX_BYTES = 8 * 1024 * 1024
_MAX_ROWS = 5000
_ENTRY_HEADERS = {name.lower(): field for name, field in _FIELDS}
_IFACE_HEADERS = {name.lower(): field for name, field in _IFIELDS}
_READ_ONLY = {"first_observed_at", "last_observed_at", "freshness_status"}


def _text(value):
    return "" if value is None else str(value).strip()


def _positive_id(value):
    text = _text(value)
    if not text:
        return None
    if not text.isascii() or not text.isdigit() or not 0 < int(text) <= 2147483647:
        raise ValueError("Invalid provenance ID")
    return int(text)


def _sheet_rows(rows, headers, label, required):
    iterator = iter(rows)
    header = next(iterator, None)
    if header is None:
        raise HTTPException(422, f"{label} is empty")
    names = [_text(cell).lower() for cell in header]
    if any(n and n not in headers for n in names) or len([n for n in names if n]) != len(set(n for n in names if n)):
        raise HTTPException(422, f"{label} has unsupported or duplicate headers")
    mapped = [headers.get(n) for n in names]
    if not required.issubset(set(mapped)):
        raise HTTPException(422, f"{label} is missing required identity headers")
    parsed = []
    for number, row in enumerate(iterator, 2):
        if number > _MAX_ROWS + 1:
            raise HTTPException(413, f"{label} exceeds {_MAX_ROWS} rows")
        if len(row) > len(mapped) and any(_text(v) for v in row[len(mapped):]):
            raise HTTPException(422, f"{label} row {number} has unnamed data")
        if any(not field and _text(value) for field, value in zip(mapped, row)):
            raise HTTPException(422, f"{label} row {number} has unnamed data")
        if not any(_text(v) for v in row):
            continue
        data = {field: value for field, value in zip(mapped, row) if field and _text(value)}
        if any(isinstance(v, str) and v.lstrip().startswith("=") for v in row):
            raise HTTPException(422, f"{label} row {number} contains a formula")
        if any(field not in ("comments", "owner_analyst_email") and isinstance(value, str)
               and value.lstrip().startswith(("'=", "'+", "'-", "'@"))
               for field, value in zip(mapped, row)):
            raise HTTPException(422, f"{label} row {number} has ambiguous spreadsheet-escaped text")
        parsed.append((number, data))
    return parsed


def parse_workspace_import(contents, filename):
    """Parse the entire supported workbook/text before touching inventory."""
    name = (filename or "").lower()
    if name.endswith((".csv", ".tsv", ".txt")):
        try:
            text = contents.decode("utf-8-sig")
            delimiter = "\t" if name.endswith(".tsv") else ","
            rows = _sheet_rows(csv.reader(io.StringIO(text), delimiter=delimiter, strict=True),
                               _ENTRY_HEADERS, "Entries", {"network", "network_location", "origin_mission_id"})
        except (UnicodeDecodeError, csv.Error) as exc:
            raise HTTPException(422, "Invalid UTF-8 CSV/TSV file") from exc
        return rows, []
    if not name.endswith(".xlsx"):
        raise HTTPException(415, "Only CSV, TSV and XLSX are supported")
    try:
        with zipfile.ZipFile(io.BytesIO(contents)) as archive:
            if sum(item.file_size for item in archive.infolist()) > 64 * 1024 * 1024:
                raise HTTPException(413, "Expanded workbook is too large")
        book = openpyxl.load_workbook(io.BytesIO(contents), read_only=True, data_only=False)
        try:
            if set(book.sheetnames) - {"IPAM Entries", "Device Interfaces"} or "IPAM Entries" not in book.sheetnames:
                raise HTTPException(422, "Workbook must contain IPAM Entries and optionally Device Interfaces")
            entries = _sheet_rows(book["IPAM Entries"].iter_rows(values_only=True), _ENTRY_HEADERS, "Entries",
                                  {"network", "network_location", "origin_mission_id"})
            interfaces = (_sheet_rows(book["Device Interfaces"].iter_rows(values_only=True), _IFACE_HEADERS,
                                      "Interfaces", {"parent_network", "network_location", "origin_mission_id",
                                                     "parent_entry_id", "interface_name"})
                          if "Device Interfaces" in book.sheetnames else [])
            return entries, interfaces
        finally:
            book.close()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(422, "Invalid XLSX workbook") from exc


def import_workspace_ipam(db, mission_id, actor, entries, interfaces, *, apply=False):
    """Validate all rows, then atomically insert or skip; no parent guesses."""
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _require_ipam_scope_schema(cur)
            # Keep the current privilege valid until preview ends or apply commits.
            cur.execute("""SELECT id FROM analyst_profiles
                WHERE id = %s AND is_active IS TRUE AND is_admin IS TRUE FOR SHARE""",
                        (actor["id"],))
            if not cur.fetchone():
                raise HTTPException(403, "Active admin access required")
            mission = get_mission(cur, mission_id, actor["id"], write=True)
            if mission["workspace_hunt_id"] is None or mission["visibility"] != "shared":
                raise HTTPException(404, "Hunt workspace not found")
            set_identity_history_actor(cur, actor)
            issues, entry_plan, interface_plan = [], [], []
            seen_entries, seen_interfaces = set(), set()

            def issue(kind, number, message):
                issues.append({"sheet": kind, "row": number, "message": message})

            for number, raw in entries:
                try:
                    if _positive_id(raw.get("origin_mission_id")) != mission_id:
                        raise ValueError("Origin Mission ID must equal the selected workspace")
                    entry_id = _positive_id(raw.get("id"))
                    data = {k: v for k, v in raw.items()
                            if k not in _READ_ONLY | {"id", "origin_mission_id", "owner_analyst_email", "comments"}}
                    if "network_location" in data:
                        data["network_location"] = _text(data["network_location"])
                    for field in _BOOLS:
                        if field in data:
                            value = _text(data[field]).lower()
                            if value not in ("yes", "no", "true", "false", "1", "0", "y", "n"):
                                raise ValueError(f"Invalid {field} boolean")
                            data[field] = value in ("yes", "true", "1", "y")
                    model = IPAMEntryCreate.model_validate({**data, "origin_mission_id": mission_id})
                    key = (model.network.strip().lower(), model.network_location.strip().lower())
                    if key in seen_entries:
                        raise ValueError("Duplicate network and location in file")
                    seen_entries.add(key)
                    if entry_id:
                        cur.execute("""SELECT id, network, network_location FROM ipam_entries
                            WHERE id = %s AND origin_mission_id = %s FOR UPDATE""", (entry_id, mission_id))
                        old = cur.fetchone()
                        if not old or (old["network"], old["network_location"]) != (model.network, model.network_location):
                            raise ValueError("Entry ID does not match this workspace and identity")
                        exists = True
                    else:
                        cur.execute("""SELECT id FROM ipam_entries WHERE origin_mission_id = %s
                            AND lower(network) = %s AND lower(network_location) = %s FOR UPDATE""",
                                    (mission_id, *key))
                        matches = cur.fetchall()
                        if len(matches) > 1:
                            raise ValueError("Ambiguous workspace network and location")
                        exists = bool(matches)
                    if not exists and (raw.get("owner_analyst_email") or raw.get("comments")):
                        raise ValueError("Ownership and comments are not supported for new entries")
                    entry_plan.append((number, model, exists))
                except (ValueError, ValidationError, TypeError) as exc:
                    issue("entries", number, str(exc))

            for number, raw in interfaces:
                try:
                    if _positive_id(raw.get("origin_mission_id")) != mission_id:
                        raise ValueError("Origin Mission ID must equal the selected workspace")
                    parent_id = _positive_id(raw.get("parent_entry_id"))
                    if not parent_id:
                        raise ValueError("Parent Entry ID is required")
                    cur.execute("""SELECT id, network, network_location FROM ipam_entries
                        WHERE id = %s AND origin_mission_id = %s FOR UPDATE""", (parent_id, mission_id))
                    parent = cur.fetchone()
                    if (not parent or parent["network"] != _text(raw.get("parent_network"))
                            or parent["network_location"] != _text(raw.get("network_location"))):
                        raise ValueError("Parent ID, network and location must match the selected workspace")
                    iface_text = _text(raw.get("interface_id"))
                    if iface_text.startswith("-"):
                        enriched_id = _positive_id(iface_text[1:])
                        if enriched_id is None:
                            raise ValueError("Invalid enriched interface ID")
                        name = _text(raw.get("interface_name"))
                        key = (parent_id, name, "")
                        if not name or _text(raw.get("sub_interface")):
                            raise ValueError("Enriched interface identity is invalid")
                        if key in seen_interfaces:
                            raise ValueError("Duplicate interface in file")
                        seen_interfaces.add(key)
                        cur.execute("""SELECT interface_name, ip_address, subnet_mask,
                                COALESCE(vlan, native_vlan) AS vlan, description, admin_status
                            FROM ipam_device_interfaces_enriched
                            WHERE id = %s AND ipam_entry_id = %s FOR UPDATE""", (enriched_id, parent_id))
                        old = cur.fetchone()
                        if not old or old["interface_name"] != name:
                            raise ValueError("Enriched interface ID does not match the selected parent and identity")
                        for field in ("ip_address", "subnet_mask", "vlan", "description", "admin_status"):
                            if _text(old[field]) != _text(raw.get(field)):
                                raise ValueError("Enriched interface values differ; enriched data is read-only")
                        interface_plan.append((number, parent_id, None, True))
                        continue
                    iface_id = _positive_id(iface_text)
                    data = {k: v for k, v in raw.items() if k in DeviceInterfaceCreate.model_fields}
                    model = DeviceInterfaceCreate.model_validate(data)
                    key = (parent_id, model.interface_name, model.sub_interface or "")
                    if key in seen_interfaces:
                        raise ValueError("Duplicate interface in file")
                    seen_interfaces.add(key)
                    if iface_id:
                        cur.execute("""SELECT id, interface_name, sub_interface FROM ipam_device_interfaces
                            WHERE id = %s AND parent_entry_id = %s FOR UPDATE""", (iface_id, parent_id))
                        old = cur.fetchone()
                        if not old or (old["interface_name"], old["sub_interface"] or "") != key[1:]:
                            raise ValueError("Interface ID does not match the selected parent and identity")
                        interface_plan.append((number, parent_id, model, True))
                    else:
                        cur.execute("""SELECT id FROM ipam_device_interfaces WHERE parent_entry_id = %s
                            AND interface_name = %s AND COALESCE(sub_interface, '') = %s FOR UPDATE""", key)
                        exists = bool(cur.fetchone())
                        if not exists and not model.sub_interface:
                            cur.execute("""SELECT 1 FROM ipam_device_interfaces_enriched
                                WHERE ipam_entry_id = %s AND interface_name = %s FOR SHARE""",
                                        (parent_id, model.interface_name))
                            if cur.fetchone():
                                raise ValueError("Existing enriched interface requires its signed Interface ID")
                        interface_plan.append((number, parent_id, model, exists))
                except (ValueError, ValidationError, TypeError) as exc:
                    issue("interfaces", number, str(exc))

            if issues:
                conn.rollback()
                return {"mode": "dry_run" if not apply else "rejected", "errors": issues,
                        "created": 0, "interfaces_imported": 0}
            result = {"mode": "apply" if apply else "dry_run", "errors": [],
                      "total_rows": len(entries), "interfaces_total": len(interfaces),
                      "created": 0, "interfaces_imported": 0,
                      "skipped": sum(plan[-1] for plan in entry_plan) + sum(plan[-1] for plan in interface_plan),
                      "would_create": sum(not plan[-1] for plan in entry_plan),
                      "would_import_interfaces": sum(not plan[-1] for plan in interface_plan)}
            if apply:
                for _, model, exists in entry_plan:
                    if exists:
                        continue
                    fields = model.model_dump(exclude={"comments", "owner_analyst_id"})
                    fields["entry_origin"] = "import"
                    columns = list(fields)
                    cur.execute(f"INSERT INTO ipam_entries ({', '.join(columns)}) VALUES "
                                f"({', '.join(['%s'] * len(columns))}) RETURNING id",
                                [fields[key] for key in columns])
                    entry_id = cur.fetchone()["id"]
                    _audit_ipam_mutation(cur, "workspace_ipam_import_entry", entry_id, actor,
                                         {"mission_id": mission_id})
                    result["created"] += 1
                for _, parent_id, model, exists in interface_plan:
                    if exists:
                        continue
                    data = model.model_dump()
                    cur.execute("""INSERT INTO ipam_device_interfaces
                        (parent_entry_id, interface_name, sub_interface, ip_address, subnet_mask, vlan, description, admin_status)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                        (parent_id, data["interface_name"], data["sub_interface"], data["ip_address"],
                         data["subnet_mask"], data["vlan"], data["description"], data["admin_status"] or "up"))
                    _audit_ipam_mutation(cur, "ipam_interface_created", parent_id, actor,
                                         {"mission_id": mission_id, "interface_id": cur.fetchone()["id"]})
                    result["interfaces_imported"] += 1
                _audit_ipam_mutation(cur, "workspace_ipam_import", None, actor,
                                     {"mission_id": mission_id, "created": result["created"],
                                      "interfaces_imported": result["interfaces_imported"], "skipped": result["skipped"]})
        if apply and not issues:
            conn.commit()
        else:
            conn.rollback()
        return result
    except BaseException:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)


def build_ipam_workspace_import_router(db, require_auth):
    router = APIRouter(prefix="/api/ipam/workspaces/{mission_id}")

    @router.post("/import")
    async def upload(mission_id: Annotated[int, Path(gt=0, le=2147483647)],
                     file: UploadFile = File(...), apply: bool = Form(False),
                     mode: str = Form("insert_only"), user=Depends(require_auth)):
        if not user.is_admin:
            raise HTTPException(403, "Admin access required")
        if mode != "insert_only":
            raise HTTPException(422, "Only insert_only is supported")
        content = bytearray()
        while chunk := await file.read(1024 * 1024):
            content.extend(chunk)
            if len(content) > _MAX_BYTES:
                raise HTTPException(413, "Import file exceeds 8 MB")
        entries, interfaces = parse_workspace_import(bytes(content), file.filename)
        actor = {"id": user.analyst_id, "name": user.analyst_name, "email": user.email}
        try:
            result = import_workspace_ipam(db, mission_id, actor, entries, interfaces, apply=apply)
            if result["errors"] and apply:
                raise HTTPException(422, detail=result)
            return result
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Workspace import failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Workspace import failed; outcome may be unknown. Refresh before retrying") from exc

    return router

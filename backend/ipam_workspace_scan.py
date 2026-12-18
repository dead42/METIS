"""Opt-in workspace inventory TCP scan plumbing; not wired to Global scans.

Callers must enforce the existing active-scan permission before invoking
these functions. Only explicitly selected native workspace host entries are
eligible; this module never resolves an address against other inventory.
"""

import ipaddress
import math
import socket

from fastapi import HTTPException
from psycopg2.extras import Json, RealDictCursor

from database import _audit_ipam_mutation, _lock_ipam_entry_for_write, _require_ipam_scope_schema
from missions import get_mission, require_shared_origin


def _actor_id(actor):
    value = (actor or {}).get("id")
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise HTTPException(403, "Authenticated analyst is required")
    return value


def _schema(cur):
    _require_ipam_scope_schema(cur)
    cur.execute("""SELECT to_regclass('ipam_workspace_scan_jobs') IS NOT NULL
        AND to_regclass('ipam_workspace_scan_targets') IS NOT NULL
        AND EXISTS (SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass('ipam_workspace_scan_jobs')
                      AND tgname = 'ipam_workspace_scan_job_scope' AND tgenabled IN ('O', 'A'))
        AND EXISTS (SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass('ipam_workspace_scan_targets')
                      AND tgname = 'ipam_workspace_scan_target_scope' AND tgenabled IN ('O', 'A'))
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_scan_jobs')
                      AND conname = 'ipam_ws_scan_job_scope_unique' AND contype = 'u'
                      AND pg_get_constraintdef(oid) = 'UNIQUE (id, origin_mission_id)')
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_scan_targets')
                      AND conname = 'ipam_ws_scan_target_job_scope_fk' AND contype = 'f'
                      AND convalidated AND confdeltype = 'r')
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_scan_targets')
                      AND conname = 'ipam_ws_scan_target_entry_unique' AND contype = 'u'
                      AND pg_get_constraintdef(oid) = 'UNIQUE (job_id, ipam_entry_id)')
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_scan_targets')
                      AND conname = 'ipam_ws_scan_target_ip_unique' AND contype = 'u'
                      AND pg_get_constraintdef(oid) = 'UNIQUE (job_id, ip_address)')
        AS available""")
    if not cur.fetchone()["available"]:
        raise HTTPException(503, "Workspace scan persistence is not installed")


def _workspace_write(cur, mission_id, actor):
    analyst_id = _actor_id(actor)
    require_shared_origin(cur, mission_id, analyst_id)
    cur.execute("""SELECT 1 FROM mission_hunts
                   WHERE mission_id = %s AND is_workspace""", (mission_id,))
    if not cur.fetchone():
        raise HTTPException(404, "Hunt workspace not found")


def _host(value):
    try:
        ip = ipaddress.ip_address(value)
        if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id is not None:
            raise ValueError("Scoped IPv6 addresses are not supported")
        return str(ip)
    except ValueError as exc:
        raise ValueError("Scan targets must be individual IP addresses") from exc


def _ports(values):
    if not isinstance(values, (tuple, list)) or not 1 <= len(values) <= 16:
        raise ValueError("Select between 1 and 16 TCP ports")
    if any(isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 65535 for v in values):
        raise ValueError("Invalid TCP port")
    if len(set(values)) != len(values):
        raise ValueError("Duplicate TCP ports are not allowed")
    return sorted(values)


def create_workspace_scan(db, mission_id, actor, entry_ids, ports):
    """Create one atomic, audited job for explicit native-origin host IDs."""
    if (not isinstance(entry_ids, (list, tuple)) or not 1 <= len(entry_ids) <= 100
            or any(isinstance(i, bool) or not isinstance(i, int) or i <= 0 for i in entry_ids)
            or len(set(entry_ids)) != len(entry_ids)):
        raise ValueError("Select 1–100 distinct inventory IDs")
    ports = _ports(ports)
    analyst_id = _actor_id(actor)
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _schema(cur)
            _workspace_write(cur, mission_id, actor)
            targets = []
            seen_ips = set()
            for entry_id in sorted(entry_ids):
                if not _lock_ipam_entry_for_write(cur, entry_id, actor, mission_id):
                    raise ValueError("Selection contains missing or out-of-scope inventory")
                cur.execute("SELECT network, do_not_scan FROM ipam_entries WHERE id = %s", (entry_id,))
                entry = cur.fetchone()
                if entry["do_not_scan"]:
                    raise ValueError("Selection contains a do-not-scan entry")
                ip = _host(entry["network"])
                if ip in seen_ips:
                    raise ValueError("Selection contains ambiguous duplicate IP addresses")
                seen_ips.add(ip)
                targets.append((entry_id, ip))
            cur.execute("""INSERT INTO ipam_workspace_scan_jobs(origin_mission_id, created_by)
                           VALUES (%s, %s) RETURNING id""", (mission_id, analyst_id))
            job_id = cur.fetchone()["id"]
            for entry_id, ip in targets:
                cur.execute("""INSERT INTO ipam_workspace_scan_targets
                    (job_id, origin_mission_id, ipam_entry_id, ip_address, ports)
                    VALUES (%s, %s, %s, %s, %s)""",
                    (job_id, mission_id, entry_id, ip, Json(ports)))
            _audit_ipam_mutation(cur, "workspace_ipam_scan_created", None, actor,
                                 {"mission_id": mission_id, "job_id": job_id,
                                  "entry_ids": sorted(entry_ids), "ports": ports})
        conn.commit()
        return job_id
    except Exception:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)


def _tcp_connect(ip, ports, timeout):
    """Probe only the selected host and ports; never infer identity from banners."""
    observations = {}
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                observations[port] = "open"
        except ConnectionRefusedError:
            observations[port] = "closed"
        except OSError:
            observations[port] = "unknown"
    return observations


def collect_workspace_scan_target(db, mission_id, job_id, target_id, actor, *,
                                  timeout=1.0, collector=None):
    """Collect and commit one target while its authorization and identity are locked.

    An injected collector is for trusted adapters/tests and must honor timeout.
    No write, audit success, or completion is committed on a failed collector.
    """
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout) or not 0.1 <= timeout <= 3):
        raise ValueError("Timeout must be between 0.1 and 3 seconds")
    collector = collector or _tcp_connect
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _schema(cur)
            _workspace_write(cur, mission_id, actor)
            cur.execute("""SELECT status FROM ipam_workspace_scan_jobs
                           WHERE id = %s AND origin_mission_id = %s FOR UPDATE""", (job_id, mission_id))
            job = cur.fetchone()
            if not job:
                raise HTTPException(404, "Workspace scan job not found")
            cur.execute("""SELECT id, ipam_entry_id, ip_address, ports, status
                           FROM ipam_workspace_scan_targets
                           WHERE id = %s AND job_id = %s AND origin_mission_id = %s FOR UPDATE""",
                        (target_id, job_id, mission_id))
            target = cur.fetchone()
            if not target:
                raise HTTPException(404, "Workspace scan target not found")
            if job["status"] != "queued" or target["status"] != "pending":
                raise HTTPException(409, "Workspace scan target was already collected")
            if not _lock_ipam_entry_for_write(cur, target["ipam_entry_id"], actor, mission_id):
                raise HTTPException(409, "Workspace scan target changed")
            cur.execute("SELECT network, do_not_scan FROM ipam_entries WHERE id = %s",
                        (target["ipam_entry_id"],))
            entry = cur.fetchone()
            if entry["do_not_scan"] or _host(entry["network"]) != target["ip_address"]:
                raise HTTPException(409, "Workspace scan target changed or is excluded from scanning")
            ports = _ports(target["ports"])
            observed = collector(target["ip_address"], ports, float(timeout))
            if (not isinstance(observed, dict) or set(observed) != set(ports)
                    or any(v not in ("open", "closed", "unknown") for v in observed.values())):
                raise ValueError("Collector returned invalid TCP observations")
            evidence = {"method": "tcp_connect", "provenance": "workspace_active_scan",
                        "ports": [{"port": port, "status": observed[port]} for port in ports]}
            cur.execute("""UPDATE ipam_workspace_scan_targets
                           SET status = 'collected', evidence = %s, collected_at = CURRENT_TIMESTAMP
                           WHERE id = %s""", (Json(evidence), target_id))
            cur.execute("""UPDATE ipam_workspace_scan_jobs SET status = 'completed',
                           completed_at = CURRENT_TIMESTAMP WHERE id = %s
                           AND NOT EXISTS (SELECT 1 FROM ipam_workspace_scan_targets
                                           WHERE job_id = %s AND status = 'pending')""",
                        (job_id, job_id))
            _audit_ipam_mutation(cur, "workspace_ipam_scan_collected", target["ipam_entry_id"], actor,
                                 {"mission_id": mission_id, "job_id": job_id, "target_id": target_id})
        conn.commit()
        return evidence
    except Exception:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)


def get_workspace_scan(db, mission_id, job_id, analyst_id):
    """Read only explicitly scoped jobs and targets; no Global evidence."""
    _actor_id({"id": analyst_id})
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _schema(cur)
            mission = get_mission(cur, mission_id, analyst_id)
            if mission["workspace_hunt_id"] is None:
                raise HTTPException(404, "Hunt workspace not found")
            cur.execute("""SELECT id, origin_mission_id, created_by, status, created_at, completed_at
                           FROM ipam_workspace_scan_jobs WHERE id = %s AND origin_mission_id = %s""",
                        (job_id, mission_id))
            job = cur.fetchone()
            if not job:
                return None
            cur.execute("""SELECT id, job_id, origin_mission_id, ipam_entry_id,
                                  ip_address, ports, status, evidence, collected_at
                           FROM ipam_workspace_scan_targets
                           WHERE job_id = %s AND origin_mission_id = %s ORDER BY id""",
                        (job_id, mission_id))
            result = dict(job)
            result["targets"] = [dict(row) for row in cur.fetchall()]
            return result
    finally:
        try:
            conn.rollback()
        finally:
            db.return_connection(conn)


def list_workspace_scans(db, mission_id, analyst_id, *, limit=25, before_id=None):
    """Return a live, bounded page of workspace jobs in descending ID order."""
    _actor_id({"id": analyst_id})
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Invalid page size")
    if before_id is not None and (type(before_id) is not int or not 0 < before_id <= 9223372036854775807):
        raise ValueError("Invalid scan cursor")
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _schema(cur)
            mission = get_mission(cur, mission_id, analyst_id)
            if mission["workspace_hunt_id"] is None:
                raise HTTPException(404, "Hunt workspace not found")
            cur.execute("""SELECT id, origin_mission_id, created_by, status, created_at, completed_at
                           FROM ipam_workspace_scan_jobs
                           WHERE origin_mission_id = %s AND (%s::bigint IS NULL OR id < %s)
                           ORDER BY id DESC LIMIT %s""",
                        (mission_id, before_id, before_id, limit + 1))
            rows = [dict(row) for row in cur.fetchall()]
            page = rows[:limit]
            return {"items": page, "next_before_id": page[-1]["id"] if len(rows) > limit else None}
    finally:
        try:
            conn.rollback()
        finally:
            db.return_connection(conn)

"""Unwired, source-authorized passive discovery for native hunt inventory scopes."""

import asyncio
import ipaddress

from fastapi import HTTPException
from psycopg2.extras import Json, RealDictCursor

from database import _audit_ipam_mutation, _require_ipam_scope_schema
from hunt_source_assignments import _workspace
from ipam_discovery_service import NetworkConnectionsAgent
from ipam_passive_scope import reject_ipv4_mapped_scope
from missions import get_mission

_TIME_RANGES = {"1h", "3h", "6h", "12h", "1d", "3d", "7d", "14d", "30d", "24h", "48h", "72h"}


def _schema(cur):
    _require_ipam_scope_schema(cur)
    cur.execute("""SELECT to_regclass('hunt_workspace_data_sources') IS NOT NULL
        AND to_regclass('ipam_workspace_passive_runs') IS NOT NULL
        AND to_regclass('ipam_workspace_passive_observations') IS NOT NULL
        AND EXISTS (SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass('hunt_workspace_data_sources')
                    AND tgname = 'check_hunt_source_workspace' AND tgenabled IN ('O', 'A'))
        AND EXISTS (SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass('mission_hunts')
                    AND tgname = 'protect_hunt_source_workspace' AND tgenabled IN ('O', 'A'))
        AND EXISTS (SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass('missions')
                    AND tgname = 'protect_hunt_source_visibility' AND tgenabled IN ('O', 'A'))
        AND EXISTS (SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass('ipam_workspace_passive_runs')
                    AND tgname = 'ipam_workspace_passive_run_scope' AND tgenabled IN ('O', 'A'))
        AND EXISTS (SELECT 1 FROM pg_trigger
                    WHERE tgrelid = to_regclass('ipam_workspace_passive_observations')
                    AND tgname = 'ipam_workspace_passive_observation_scope' AND tgenabled IN ('O', 'A'))
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_passive_runs')
                    AND conname = 'ipam_ws_passive_run_scope_unique' AND contype = 'u'
                    AND pg_get_constraintdef(oid) = 'UNIQUE (id, origin_mission_id, source_id)')
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_passive_runs')
                    AND conname = 'ipam_ws_passive_source_fk' AND contype = 'f'
                    AND convalidated AND confdeltype = 'r'
                    AND confrelid = to_regclass('external_data_sources')
                    AND pg_get_constraintdef(oid) LIKE 'FOREIGN KEY (source_id)%')
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_passive_observations')
                    AND conname = 'ipam_ws_passive_observation_run_fk'
                    AND contype = 'f' AND convalidated AND confdeltype = 'r'
                    AND confrelid = to_regclass('ipam_workspace_passive_runs')
                    AND pg_get_constraintdef(oid) LIKE 'FOREIGN KEY (run_id, origin_mission_id, source_id)%')
        AND EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('ipam_workspace_passive_observations')
                    AND conname = 'ipam_ws_passive_observation_ip_unique' AND contype = 'u'
                    AND pg_get_constraintdef(oid) = 'UNIQUE (run_id, ip_address)')
        AS available""")
    if not cur.fetchone()["available"]:
        raise HTTPException(503, "Workspace passive discovery persistence is not installed")


def _validate_ids(source_id, entry_ids):
    if type(source_id) is not int or source_id <= 0 or source_id > 2147483647:
        raise ValueError("Invalid source ID")
    if (not isinstance(entry_ids, (list, tuple)) or not 1 <= len(entry_ids) <= 100
            or any(type(i) is not int or not 0 < i <= 2147483647 for i in entry_ids)
            or len(set(entry_ids)) != len(entry_ids)):
        raise ValueError("Select 1–100 distinct workspace inventory scope IDs")


async def collect_workspace_passive(db, ds_manager, mission_id, actor, source_id,
                                    scope_entry_ids, *, time_range="7d", agent=None):
    """Collect and atomically persist one assigned ES source within native IPAM scopes.

    The route must enforce the existing discovery-scan permission. Source and
    workspace authorization, source configuration, and scope rows remain locked
    until the bounded query and its audit/persistence transaction finish.
    """
    _validate_ids(source_id, scope_entry_ids)
    if time_range not in _TIME_RANGES:
        raise ValueError("Invalid discovery time range")
    actor_id = (actor or {}).get("id")
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _schema(cur)
            # Uses the source-policy editor path, including active-account and
            # hunt/mission/workspace locks. Never accept caller-supplied source IDs as authority.
            workspace_id = _workspace(cur, mission_id, actor_id)
            # Enforce the collection-specific active-workspace requirement
            # locally as well; hold the row lock until collection completes.
            cur.execute("SELECT archived_at FROM missions WHERE id = %s FOR SHARE", (mission_id,))
            mission = cur.fetchone()
            if not mission:
                raise HTTPException(404, "Mission not found")
            if mission["archived_at"] is not None:
                raise HTTPException(409, "Archived missions are read-only")
            cur.execute("""SELECT e.id FROM external_data_sources e
                JOIN hunt_workspace_data_sources s ON s.source_id = e.id
                WHERE s.workspace_link_id = %s AND e.id = %s
                  AND e.enabled IS TRUE AND e.source_type = 'elasticsearch'
                FOR SHARE OF e""", (workspace_id, source_id))
            if not cur.fetchone():
                raise HTTPException(403, "Source is not assigned and enabled for this workspace")
            cur.execute("""SELECT id, network FROM ipam_entries
                WHERE id = ANY(%s) AND origin_mission_id = %s ORDER BY id FOR SHARE""",
                        (sorted(scope_entry_ids), mission_id))
            rows = cur.fetchall()
            if len(rows) != len(scope_entry_ids):
                raise ValueError("Discovery scope contains missing or out-of-workspace inventory")
            scopes = []
            for row in rows:
                try:
                    network = ipaddress.ip_network(row["network"], strict=False)
                    reject_ipv4_mapped_scope(network)
                except ValueError as exc:
                    raise ValueError("Invalid workspace inventory discovery scope") from exc
                scopes.append({"entry_id": row["id"], "network": str(network)})
            networks = sorted({item["network"] for item in scopes})

            # Registry access itself does not query any source; the DB-locked
            # assignment is the authority for choosing which adapter may run.
            source = ds_manager.get_source(source_id)
            enabled = {s.source_id: s for s in ds_manager.get_es_sources()}
            if source is None or enabled.get(source_id) is not source or not source.is_configured:
                raise HTTPException(503, "Assigned discovery source is unavailable")
            collector = agent or NetworkConnectionsAgent()
            results = await asyncio.wait_for(
                collector.discover(source, time_range=time_range, existing_ips=set(),
                                   allowed_networks=networks), timeout=30)
            if ds_manager.get_source(source_id) is not source or not source.is_configured:
                raise HTTPException(409, "Discovery source changed; retry")
            if getattr(results, "errors", None) or getattr(results, "scope_errors", None):
                raise RuntimeError("Scoped passive discovery query failed")
            if len(results) > 5000:
                raise ValueError("Scoped passive discovery result limit exceeded")
            parsed_networks = [ipaddress.ip_network(value) for value in networks]
            observations = {}
            for item in results:
                try:
                    address = ipaddress.ip_address(item["ip_address"])
                except (KeyError, ValueError, TypeError) as exc:
                    raise ValueError("Invalid discovery observation") from exc
                if (isinstance(address, ipaddress.IPv6Address) and
                        (address.ipv4_mapped is not None or address.scope_id is not None)):
                    raise ValueError("Invalid discovery observation")
                if not any(address.version == n.version and address in n for n in parsed_networks):
                    raise ValueError("Discovery observation is outside workspace scope")
                ip = str(address)
                count = item.get("times_seen", 0)
                if type(count) is not int or not 0 <= count <= 2147483647 or ip in observations:
                    raise ValueError("Invalid or duplicate discovery observation")
                observations[ip] = (count, item.get("first_seen"), item.get("last_seen"))
            truncations = getattr(results, "truncations", []) or []
            skipped = getattr(results, "scope_skipped_fields", []) or []
            diagnostics = {"truncation_count": len(truncations), "skipped_field_count": len(skipped)}
            completeness = "partial" if truncations or skipped else "complete"
            cur.execute("""INSERT INTO ipam_workspace_passive_runs
                (origin_mission_id, source_id, collected_by, scope_entries, scope_networks,
                 time_range, completeness, diagnostics)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                        (mission_id, source_id, actor_id, Json(scopes), Json(networks),
                         time_range, completeness, Json(diagnostics)))
            run_id = cur.fetchone()["id"]
            for ip, (count, first, last) in sorted(observations.items()):
                cur.execute("""INSERT INTO ipam_workspace_passive_observations
                    (run_id, origin_mission_id, source_id, ip_address, times_seen, first_seen, last_seen)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                            (run_id, mission_id, source_id, ip, count, first, last))
            _audit_ipam_mutation(cur, "workspace_ipam_passive_collected", None, actor,
                                 {"mission_id": mission_id, "run_id": run_id, "source_id": source_id,
                                  "scope_entry_ids": sorted(scope_entry_ids), "observation_count": len(observations)})
        conn.commit()
        return {"run_id": run_id, "mission_id": mission_id, "source_id": source_id,
                "observation_count": len(observations), "completeness": completeness,
                "diagnostics": diagnostics}
    except BaseException:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)


def get_workspace_passive_run(db, mission_id, run_id, analyst_id):
    """Read explicitly scoped, immutable observations; never return Global discoveries."""
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _schema(cur)
            if type(analyst_id) is not int or analyst_id <= 0:
                raise HTTPException(403, "Active account required")
            cur.execute("SELECT id FROM analyst_profiles WHERE id = %s AND is_active IS TRUE FOR SHARE",
                        (analyst_id,))
            if not cur.fetchone():
                raise HTTPException(403, "Active account required")
            mission = get_mission(cur, mission_id, analyst_id)
            if mission["workspace_hunt_id"] is None:
                raise HTTPException(404, "Hunt workspace not found")
            # Historical runs belong to the authorized workspace, not to the
            # source's current assignment or enabled state.
            cur.execute("""SELECT r.* FROM ipam_workspace_passive_runs r
                WHERE r.id = %s AND r.origin_mission_id = %s""", (run_id, mission_id))
            run = cur.fetchone()
            if not run:
                return None
            cur.execute("""SELECT id, run_id, origin_mission_id, source_id, ip_address,
                                  times_seen, first_seen, last_seen
                           FROM ipam_workspace_passive_observations
                           WHERE run_id = %s AND origin_mission_id = %s ORDER BY id""",
                        (run_id, mission_id))
            result = dict(run)
            result["observations"] = [dict(row) for row in cur.fetchall()]
            return result
    finally:
        try:
            conn.rollback()
        finally:
            db.return_connection(conn)


def list_workspace_passive_runs(db, mission_id, analyst_id, *, limit=25, before_id=None):
    """List historical workspace runs regardless of current source configuration."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Invalid page size")
    if before_id is not None and (type(before_id) is not int or not 0 < before_id <= 9223372036854775807):
        raise ValueError("Invalid discovery cursor")
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            _schema(cur)
            if type(analyst_id) is not int or analyst_id <= 0:
                raise HTTPException(403, "Active account required")
            cur.execute("SELECT id FROM analyst_profiles WHERE id = %s AND is_active IS TRUE FOR SHARE",
                        (analyst_id,))
            if not cur.fetchone():
                raise HTTPException(403, "Active account required")
            mission = get_mission(cur, mission_id, analyst_id)
            if mission["workspace_hunt_id"] is None:
                raise HTTPException(404, "Hunt workspace not found")
            cur.execute("""SELECT r.id, r.origin_mission_id, r.source_id, r.collected_by,
                                  r.scope_entries, r.scope_networks, r.time_range, r.completeness,
                                  r.diagnostics, r.collected_at
                FROM ipam_workspace_passive_runs r
                WHERE r.origin_mission_id = %s AND (%s::bigint IS NULL OR r.id < %s)
                ORDER BY r.id DESC LIMIT %s""",
                        (mission_id, before_id, before_id, limit + 1))
            rows = [dict(row) for row in cur.fetchall()]
            page = rows[:limit]
            return {"items": page, "next_before_id": page[-1]["id"] if len(rows) > limit else None}
    finally:
        try:
            conn.rollback()
        finally:
            db.return_connection(conn)

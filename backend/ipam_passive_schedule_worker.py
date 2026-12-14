"""Scheduled passive discovery; independent of the manual discovery route.

One dedicated PostgreSQL session holds the advisory lock from claim through
completion. Discovery uses existing independently committed database writes:
a partial or interrupted run may therefore already have changed inventory.
"""
import asyncio
import ipaddress
import json
import logging
from datetime import datetime, timedelta
from types import SimpleNamespace

import psycopg2
from psycopg2.extras import Json, RealDictCursor
from ipam_passive_scope import reject_ipv4_mapped_scope

logger = logging.getLogger(__name__)

# Two signed int32 keys, reserved for this job. Never return this session to
# the shared connection pool: a pooled session could retain its advisory lock.
_LOCK_CLASS = 0x4D455449
_LOCK_JOB = 0x4950414D


class _TrackedDatabase:
    """Track write attempts, including ambiguous failures after a commit."""

    def __init__(self, db, lock_connection):
        self._db = db
        self._lock_connection = lock_connection
        self.write_attempts = 0
        self.confirmed_writes = 0

    def __getattr__(self, name):
        return getattr(self._db, name)

    def _write(self, method, *args, **kwargs):
        # Fail closed if PostgreSQL has already dropped the lock session.
        with self._lock_connection.cursor() as cur:
            cur.execute("SELECT 1")
        self._lock_connection.commit()
        self.write_attempts += 1
        result = getattr(self._db, method)(*args, **kwargs)
        if result:
            self.confirmed_writes += 1
        return result

    def upsert_ipam_discovery(self, *args, **kwargs):
        return self._write("upsert_ipam_discovery", *args, **kwargs)

    def upsert_ipam_device_candidate(self, *args, **kwargs):
        return self._write("upsert_ipam_device_candidate", *args, **kwargs)


def _json(value):
    return Json(value, dumps=lambda obj: json.dumps(obj, default=str))


def _time(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _health_update(state, sources, now, stale_minutes, outcomes=None, global_failure=None,
                   enabled=True):
    """Update instance-local state and return new alert transitions.

    A missing success is not a success: staleness starts at first observation.
    Unknown outcomes do not clear failure episodes or change success/failure times.
    """
    state = json.loads(json.dumps(state or {}))
    entries = state.setdefault("sources", {})
    alerts = []
    stamp = now.isoformat()
    if sources is not None:
        active = []
        for source in sources:
            sid = str(source.source_id)
            active.append(sid)
            entry = entries.get(sid)
            if not entry or entry.get("identity") != source.identity:
                entry = entries[sid] = {"first_observed_at": stamp, "identity": source.identity}
            entry["source_name"] = source.name
        state["active_source_ids"] = active
    active = state.get("active_source_ids", [])
    for sid in active:
        entry = entries[sid]
        outcome = (outcomes or {}).get(sid)
        if outcome:
            entry["last_outcome"] = outcome
            entry["last_attempt_at"] = stamp
        if outcome == "success":
            entry["last_success_at"] = stamp
            entry["failure_alerted"] = False
        elif outcome == "failed":
            entry["last_failure_at"] = stamp
            if not entry.get("failure_alerted"):
                alerts.append(("source_failed", sid, entry["source_name"]))
                entry["failure_alerted"] = True
        baseline = entry.get("last_success_at") or entry["first_observed_at"]
        stale = enabled and now - _time(baseline) >= timedelta(minutes=stale_minutes)
        if stale and not entry.get("stale_alerted"):
            alerts.append(("source_stale", sid, entry["source_name"]))
            entry["stale_alerted"] = True
        elif not stale:
            entry["stale_alerted"] = False
    if global_failure is True and not state.get("run_failure_alerted"):
        alerts.append(("run_failed", None, None))
        state["run_failure_alerted"] = True
    elif global_failure is False:
        state["run_failure_alerted"] = False
    return state, alerts


def _source_records(cur, sources):
    """Tie health to a source incarnation, not a possibly reused imported ID."""
    ids = [source.source_id for source in sources]
    if not ids:
        return []
    cur.execute("""SELECT id, name, created_at FROM external_data_sources
                   WHERE id=ANY(%s) AND enabled=TRUE AND source_type='elasticsearch'""", (ids,))
    rows = {row["id"]: row for row in cur.fetchall()}
    return [SimpleNamespace(source_id=source.source_id, name=rows[source.source_id]["name"],
                            identity=(rows[source.source_id]["created_at"].isoformat()
                                      if rows[source.source_id]["created_at"] else None))
            for source in sources if source.source_id in rows]


def _record_health(cur, sources=None, outcomes=None, global_failure=None, unknown_active=False):
    """Called under the worker's advisory lock and caller's transaction."""
    cur.execute("""SELECT enabled, stale_after_minutes, health_state,
                          CURRENT_TIMESTAMP AS now
                   FROM ipam_passive_schedule WHERE id=1 FOR UPDATE""")
    row = cur.fetchone()
    if not row:
        return
    if unknown_active and sources is None:
        outcomes = {sid: "unknown" for sid in (row["health_state"] or {}).get("active_source_ids", [])}
    if sources is not None:
        # A deleted/replaced source must not inherit an old run's success.
        current = _source_records(cur, sources)
        expected = {str(s.source_id): s.identity for s in sources}
        for source in current:
            sid = str(source.source_id)
            if expected.get(sid) != source.identity and outcomes is not None:
                outcomes[sid] = "unknown"
        sources = current
    state, alerts = _health_update(row["health_state"], sources, row["now"],
                                   row["stale_after_minutes"], outcomes,
                                   global_failure, row["enabled"])
    cur.execute("UPDATE ipam_passive_schedule SET health_state=%s WHERE id=1", (_json(state),))
    for kind, sid, name in alerts:
        title = {"source_failed": "Passive collection failed",
                 "source_stale": "Passive collection is stale",
                 "run_failed": "Passive collection run failed"}[kind]
        message = (f"Source {name} has a failed collection." if kind == "source_failed" else
                   f"Source {name} has no recent successful collection." if kind == "source_stale" else
                   "A passive collection run failed, was interrupted, or had an unidentifiable source error; source outcomes may be unknown.")
        cur.execute("""
            INSERT INTO user_notifications (user_id, notification_type, title, message, data, link)
            SELECT id, 'ipam_passive_health', %s, %s, %s, '/admin'
            FROM analyst_profiles WHERE is_active=TRUE AND is_admin=TRUE
        """, (title, message, _json({"kind": kind, "source_id": sid})))


def _source_outcomes(result, sources, status, fatal=False):
    """Never infer success from a partial or exceptional run."""
    outcomes = {str(source.source_id): "unknown" for source in sources}
    if fatal:
        return outcomes
    if status == "completed" and result.get("sources") == len(sources) and sources:
        return {str(source.source_id): ("success" if source.identity else "unknown")
                for source in sources}
    for field in ("source_errors", "unavailable_sources", "agent_errors",
                  "enrichment_errors", "truncations", "scope_errors"):
        items = result.get(field)
        if not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict):
                sid = str(item.get("source_id"))
                if sid in outcomes and any(str(source.source_id) == sid and source.identity
                                           for source in sources):
                    outcomes[sid] = "failed"
    return outcomes


def _unidentified_failure(result, sources):
    verified_ids = {str(source.source_id) for source in sources if source.identity}
    for field in ("source_errors", "unavailable_sources", "agent_errors",
                  "enrichment_errors", "truncations", "scope_errors"):
        items = result.get(field)
        if isinstance(items, list) and any(
                not isinstance(item, dict) or str(item.get("source_id")) not in verified_ids
                for item in items):
            return True
    return False


class _SourceSnapshot:
    def __init__(self, manager, sources):
        self._manager = manager
        self._sources = sources

    def __getattr__(self, name):
        return getattr(self._manager, name)

    def get_es_sources(self):
        return list(self._sources)


def _claim(conn):
    """Recover abandoned jobs and claim at most one due run atomically."""
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("""
            UPDATE ipam_passive_schedule_runs
            SET status='interrupted', finished_at=CURRENT_TIMESTAMP,
                error='Worker stopped before recording an outcome; discovery writes may have committed.'
            WHERE status='running'
        """)
        interrupted = cur.rowcount > 0
        if interrupted:
            # A crashed worker cannot supply per-source diagnostics.
            _record_health(cur, global_failure=True, unknown_active=True)
        cur.execute("""
            SELECT enabled, interval_minutes, time_range, scan_level, next_run_at,
                   approved_scopes
            FROM ipam_passive_schedule WHERE id=1 FOR UPDATE
        """)
        config = cur.fetchone()
        if not config or not config["enabled"]:
            conn.commit()
            return None
        cur.execute("""
            UPDATE ipam_passive_schedule
            SET next_run_at=CURRENT_TIMESTAMP +
                LEAST(10080, GREATEST(15, interval_minutes)) * INTERVAL '1 minute'
            WHERE id=1 AND enabled AND (next_run_at IS NULL OR next_run_at <= CURRENT_TIMESTAMP)
            RETURNING next_run_at
        """)
        if not cur.fetchone():
            conn.commit()
            return None
        settings = {key: config[key] for key in ("interval_minutes", "time_range", "scan_level")}
        approved_scopes = config.get("approved_scopes") or []
        if not isinstance(approved_scopes, list):
            raise ValueError("Approved passive discovery scopes are malformed")
        source_ids = []
        for item in approved_scopes:
            if not isinstance(item, dict) or type(item.get("source_id")) is not int:
                raise ValueError("Approved passive discovery scopes are malformed")
            source_ids.append(item["source_id"])
        if len(set(source_ids)) != len(source_ids):
            raise ValueError("Approved passive discovery scopes contain duplicate sources")
        cur.execute("""
            SELECT id, created_at FROM external_data_sources
            WHERE id=ANY(%s) AND enabled=TRUE AND source_type='elasticsearch'
        """, (source_ids,))
        current_sources = {row["id"]: row for row in cur.fetchall()}
        scopes = []
        invalid_source_ids = []
        for item in approved_scopes:
            source = current_sources.get(item["source_id"])
            if not source or not source["created_at"] or (
                    source["created_at"].isoformat() != item.get("source_created_at")):
                invalid_source_ids.append(item["source_id"])
                continue
            cidrs = item.get("cidrs")
            if not isinstance(cidrs, list) or not cidrs:
                raise ValueError("Every approved Elasticsearch source must have CIDR scopes")
            networks = []
            for value in cidrs:
                if not isinstance(value, str) or "/" not in value:
                    raise ValueError("Approved passive discovery CIDR is malformed")
                try:
                    network = ipaddress.ip_network(value, strict=False)
                    reject_ipv4_mapped_scope(network)
                    networks.append(str(network))
                except ValueError as exc:
                    raise ValueError("Approved passive discovery CIDR is malformed") from exc
            if len(set(networks)) != len(networks):
                raise ValueError("Approved passive discovery scopes contain duplicate CIDRs")
            scopes.append({"source_id": item["source_id"], "cidrs": networks})
        settings["approved_scopes"] = scopes
        if invalid_source_ids:
            settings["invalid_scope_sources"] = invalid_source_ids
        cur.execute("""
            INSERT INTO ipam_passive_schedule_runs (status, settings)
            VALUES ('running', %s) RETURNING id
        """, (_json(settings),))
        run_id = cur.fetchone()["id"]
    conn.commit()
    return run_id, settings, scopes


def _finish(conn, run_id, status, result=None, error=None, sources=None, fatal=False):
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("""
            UPDATE ipam_passive_schedule_runs
            SET status=%s, result=%s, error=%s, finished_at=CURRENT_TIMESTAMP
            WHERE id=%s AND status='running'
        """, (status, _json(result) if result is not None else None, error, run_id))
        if cur.rowcount != 1:
            raise RuntimeError("Passive discovery outcome could not be recorded")
        outcomes = _source_outcomes(result or {}, sources or [], status, fatal)
        _record_health(cur, sources, outcomes,
                       global_failure=(fatal or bool((result or {}).get("error")) or
                                       _unidentified_failure(result or {}, sources or [])),
                       unknown_active=fatal and sources is None)
    conn.commit()


def _classify(result, tracked):
    if not isinstance(result, dict):
        raise ValueError("Passive discovery returned an invalid result")
    if result.get("error"):
        return ("partial" if tracked.write_attempts else "failed"), str(result["error"])[:2000]
    if any(type(result.get(key)) is not int or result[key] < 0
           for key in ("discovered", "enriched", "sources")) or result["sources"] == 0:
        raise ValueError("Passive discovery returned incomplete summary counts")
    if any(result.get(key) for key in
           ("source_errors", "unavailable_sources", "agent_errors", "enrichment_errors",
            "truncations", "scope_errors")):
        return "partial", "Discovery reported errors or truncated results; changes may have committed."
    return "completed", None


async def _run_monitored(conn, discovery):
    """Cancel discovery if the dedicated lock session is observed to fail."""
    async def monitor():
        while True:
            await asyncio.sleep(1)
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
            conn.commit()

    task = asyncio.create_task(discovery)
    watcher = asyncio.create_task(monitor())
    try:
        done, _ = await asyncio.wait((task, watcher), return_when=asyncio.FIRST_COMPLETED)
        if watcher in done:
            watcher.result()  # raises on a lost connection
            raise RuntimeError("Passive discovery lock monitor stopped")
        return task.result()
    finally:
        for pending in (task, watcher):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(task, watcher, return_exceptions=True)


async def run_due_passive_discovery(db, ds_manager):
    """Run at most one due job. Exceptions recording/claiming are propagated."""
    config = dict(db.get_db_config())
    config.setdefault("connect_timeout", 5)
    conn = psycopg2.connect(**config)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_lock(%s, %s)", (_LOCK_CLASS, _LOCK_JOB))
            locked = cur.fetchone()[0]
        conn.commit()
        if not locked:
            return None
        claimed = _claim(conn)
        if not claimed:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT enabled FROM ipam_passive_schedule WHERE id=1")
                row = cur.fetchone()
                if row and row["enabled"]:
                    sources = _source_records(cur, list(ds_manager.get_es_sources()))
                    _record_health(cur, sources)
            conn.commit()
            return None
        run_id, settings, scopes = claimed
        tracked = _TrackedDatabase(db, conn)
        sources = None
        fatal = False
        try:
            if settings.get("invalid_scope_sources"):
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    sources = _source_records(cur, list(ds_manager.get_es_sources()))
                conn.commit()
                raise RuntimeError(
                    "Approved Elasticsearch source(s) are unavailable or have changed identity: "
                    + ", ".join(str(source_id) for source_id in settings["invalid_scope_sources"])
                )
            if not scopes:
                # Keep source-health identity current, but never treat these
                # unapproved sources as discovery targets.
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    sources = _source_records(cur, list(ds_manager.get_es_sources()))
                conn.commit()
                raise RuntimeError("No current administrator-approved Elasticsearch source/CIDR scopes")
            scope_by_source = {scope["source_id"]: scope["cidrs"] for scope in scopes}
            all_adapters = list(ds_manager.get_es_sources())
            adapters = [source for source in all_adapters
                        if int(source.source_id) in scope_by_source]
            loaded_ids = {int(source.source_id) for source in adapters}
            missing_ids = sorted(set(scope_by_source) - loaded_ids)
            if missing_ids:
                raise RuntimeError(
                    "Approved Elasticsearch source(s) are not currently available: "
                    + ", ".join(str(source_id) for source_id in missing_ids)
                )
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                sources = _source_records(cur, adapters)
            conn.commit()
            if len(sources) != len(adapters):
                raise RuntimeError("An approved Elasticsearch source is no longer enabled")
            # Only the passive telemetry-based discovery pipeline is called.
            from ipam_discovery_service import run_discovery
            result = await _run_monitored(
                conn, run_discovery(_SourceSnapshot(ds_manager, adapters), tracked,
                                    time_range=settings["time_range"],
                                    scan_level=settings["scan_level"],
                                    scope_by_source=scope_by_source))
            status, error = _classify(result, tracked)
            result = {**result, "write_attempts": tracked.write_attempts,
                      "confirmed_writes": tracked.confirmed_writes}
        except asyncio.CancelledError:
            _finish(conn, run_id, "interrupted",
                    {"write_attempts": tracked.write_attempts,
                     "confirmed_writes": tracked.confirmed_writes},
                    "Worker cancelled; discovery writes may have committed.",
                    sources, fatal=True)
            raise
        except Exception as exc:
            logger.exception("Scheduled passive discovery failed")
            fatal = True
            status = "partial" if tracked.write_attempts else "failed"
            error = f"{type(exc).__name__}: {exc}"[:2000]
            result = {"write_attempts": tracked.write_attempts,
                      "confirmed_writes": tracked.confirmed_writes,
                      "warning": "Discovery writes may have committed."}
        _finish(conn, run_id, status, result, error, sources, fatal)
        return {"id": run_id, "status": status}
    finally:
        # Closing the dedicated session releases the advisory lock, even after
        # rollback or an exception. Never send this connection to the pool.
        conn.close()

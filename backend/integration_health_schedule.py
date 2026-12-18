"""Persisted integration checks coordinated with the existing five-minute job."""
import asyncio
import logging
from datetime import datetime, timezone
from types import SimpleNamespace

import psycopg2
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, model_validator
from psycopg2.extras import Json, RealDictCursor

from integration_health_service import _ProbeBatch, _SCHEMA_NAME

logger = logging.getLogger(__name__)
_LOCK_CLASS, _LOCK_JOB = 0x4D455449, 0x494E5447


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_id: StrictInt = Field(gt=0)
    index: StrictStr | None = None
    field: StrictStr | None = None

    @model_validator(mode="after")
    def exact_target(self):
        if (self.index is None) != (self.field is None):
            raise ValueError("Both index and field are required")
        if self.index is not None and not all(_SCHEMA_NAME.fullmatch(v) for v in (self.index, self.field)):
            raise ValueError("Index and field must be exact names without wildcards")
        return self


class Schedule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool = False
    interval_seconds: StrictInt = Field(default=900, ge=300, le=86400)
    timeout_seconds: StrictInt = Field(default=5, ge=1, le=10)
    selections: list[Selection] = Field(default_factory=list, max_length=10)

    @model_validator(mode="after")
    def unique_nonempty(self):
        ids = [item.source_id for item in self.selections]
        if len(set(ids)) != len(ids) or (self.enabled and not ids):
            raise ValueError("Select distinct sources; enabled schedules require a source")
        return self


def build_integration_health_schedule_router(db, require_admin):
    router = APIRouter(prefix="/schedule", dependencies=[Depends(require_admin)])

    @router.get("")
    def get_schedule():
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""SELECT enabled, interval_seconds, timeout_seconds, selections, results,
                                      next_run_at, status, last_started_at, last_finished_at,
                                      updated_at, updated_by
                               FROM integration_health_schedule WHERE id=1""")
                row = cur.fetchone()
            if not row:
                raise RuntimeError("Schedule row unavailable")
            result = dict(row)
            result["results"] = {sid: {k: v for k, v in item.items() if not k.startswith("_")}
                                 for sid, item in (result.get("results") or {}).items()}
            return {**result,
                    "observation_semantics": "Selected outcomes are recorded on due five-minute ticks; "
                    "existing health probes continue every five minutes. Schema checks run only when due; "
                    "schema changes compare with the first successful baseline for this selection.",
                    "restart_behavior": "A running marker blocks selected checks until offline recovery"}
        except Exception as exc:
            logger.error("Integration schedule read failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Integration schedule unavailable")
        finally:
            if conn:
                conn.rollback()
                db.return_connection(conn)

    @router.put("")
    def put_schedule(body: Schedule, session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SET LOCAL lock_timeout = '2s'")
                cur.execute("SELECT status, selections, results FROM integration_health_schedule WHERE id=1 FOR UPDATE")
                row = cur.fetchone()
                if not row:
                    raise RuntimeError("Schedule row unavailable")
                if row["status"] == "running":
                    raise HTTPException(409, "Run is active or interrupted; offline recovery may be required")
                ids = [item.source_id for item in body.selections]
                cur.execute("""SELECT id, created_at, updated_at FROM external_data_sources
                               WHERE id=ANY(%s) AND enabled=TRUE AND source_type='elasticsearch'
                               FOR SHARE""", (ids,))
                sources = {item["id"]: item for item in cur.fetchall()}
                if len(sources) != len(ids) or any(
                        not sources[sid]["created_at"] or not sources[sid]["updated_at"] for sid in ids):
                    raise HTTPException(422, "Each selected source must be an enabled Elasticsearch source")
                selections = []
                for item in body.selections:
                    src = sources[item.source_id]
                    selections.append({**item.model_dump(),
                                       "created_at": src["created_at"].isoformat(),
                                       "updated_at": src["updated_at"].isoformat()})
                previous = {item["source_id"]: item for item in (row["selections"] or [])}
                old_results = row["results"] or {}
                results = {str(item["source_id"]): old_results[str(item["source_id"])]
                           for item in selections
                           if previous.get(item["source_id"]) == item
                           and str(item["source_id"]) in old_results}
                cur.execute("""UPDATE integration_health_schedule SET enabled=%s, interval_seconds=%s,
                               timeout_seconds=%s, selections=%s, results=%s,
                               status='idle', next_run_at=CASE WHEN %s THEN CURRENT_TIMESTAMP +
                               %s * INTERVAL '1 second' ELSE NULL END,
                               updated_at=CURRENT_TIMESTAMP, updated_by=%s
                               WHERE id=1 RETURNING enabled, interval_seconds, timeout_seconds,
                               selections, next_run_at, status, updated_at, updated_by""",
                            (body.enabled, body.interval_seconds, body.timeout_seconds, Json(selections), Json(results),
                             body.enabled, body.interval_seconds, session.analyst_id))
                saved = dict(cur.fetchone())
                cur.execute("""INSERT INTO audit_log
                               (action, category, actor_id, actor_name, actor_email, details)
                               VALUES ('set_integration_health_schedule', 'admin', %s, %s, %s, %s)""",
                            (session.analyst_id, session.analyst_name, session.email,
                             Json(body.model_dump())))
            conn.commit()
            return saved
        except HTTPException:
            if conn:
                conn.rollback()
            raise
        except Exception as exc:
            if conn:
                conn.rollback()
            logger.error("Integration schedule update failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Could not update integration schedule")
        finally:
            if conn:
                db.return_connection(conn)

    return router


def _adapter_matches(source, row):
    """Reject stale loaded adapters rather than probing a changed target."""
    from database import _get_fernet
    from data_sources_service import ElasticsearchDataSource, normalize_connection_config
    if not isinstance(source, ElasticsearchDataSource) or not source.is_configured:
        return False
    try:
        expected = normalize_connection_config("elasticsearch", row["connection_config"])
        actual = source.connection_config
        if ({k: v for k, v in expected.items() if not k.startswith("_")} !=
                {k: v for k, v in actual.items() if not k.startswith("_")}):
            return False
        for field in ("password", "api_key"):
            ciphertext = expected.get(field + "_encrypted")
            if ciphertext:
                plain = _get_fernet().decrypt(ciphertext.encode()).decode()
                if actual.get("_decrypted_" + field) != plain:
                    return False
        return callable(actual.get("_trusted_target_provider"))
    except Exception:
        return False


async def _monitored(conn, operation):
    async def watch():
        while True:
            await asyncio.sleep(1)
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
    task, watcher = asyncio.create_task(operation), asyncio.create_task(watch())
    try:
        done, _ = await asyncio.wait((task, watcher), return_when=asyncio.FIRST_COMPLETED)
        if watcher in done:
            watcher.result()
            raise RuntimeError("Integration health lock monitor stopped")
        return task.result()
    finally:
        for pending in (task, watcher):
            if not pending.done():
                pending.cancel()
        await asyncio.gather(task, watcher, return_exceptions=True)


def _validated_selections(schedule):
    raw = schedule["selections"]
    if not isinstance(raw, list):
        raise ValueError("Invalid persisted selections")
    items = []
    for item in raw:
        if (not isinstance(item, dict) or set(item) != {"source_id", "index", "field", "created_at", "updated_at"}
                or not isinstance(item["created_at"], str) or not item["created_at"]
                or not isinstance(item["updated_at"], str) or not item["updated_at"]):
            raise ValueError("Invalid persisted selection identity")
        items.append(Selection.model_validate({k: item[k] for k in ("source_id", "index", "field")}))
    Schedule(enabled=schedule["enabled"], interval_seconds=schedule["interval_seconds"],
             timeout_seconds=schedule["timeout_seconds"], selections=items)
    if schedule["enabled"] and schedule["due"] is None:
        raise ValueError("Enabled schedule has no due time")
    return raw


async def _observe_selected(conn, schedule, selections, sources):
    ids = [entry["source_id"] for entry in selections]
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SET LOCAL lock_timeout = '2s'")
        cur.execute("""SELECT id, created_at, updated_at, connection_config
                       FROM external_data_sources WHERE id=ANY(%s) AND enabled=TRUE
                       AND source_type='elasticsearch' FOR SHARE""", (ids,))
        rows = {row["id"]: row for row in cur.fetchall()}
    previous_results = schedule["results"] or {}
    if not isinstance(previous_results, dict):
        raise ValueError("Invalid persisted observation state")
    results = {}
    schema_checker = _ProbeBatch(None, None, [])
    for selection in selections:
        sid = selection["source_id"]
        row, source = rows.get(sid), sources.get(sid)
        identity = {"created_at": selection["created_at"], "updated_at": selection["updated_at"]}
        if (not row or not row["created_at"] or not row["updated_at"]
                or row["created_at"].isoformat() != identity["created_at"]
                or row["updated_at"].isoformat() != identity["updated_at"]
                or not _adapter_matches(source, row)):
            results[str(sid)] = {**identity, "health": "unknown", "reason": "source_unavailable_or_changed"}
            continue
        previous = previous_results.get(str(sid), {})
        if (not isinstance(previous, dict) or previous.get("created_at") != identity["created_at"]
                or previous.get("updated_at") != identity["updated_at"]):
            previous = {}
        try:
            outcome = await asyncio.wait_for(source.test_connection(), schedule["timeout_seconds"])
            health = ("healthy" if isinstance(outcome, dict) and outcome.get("ok") is True else
                      "failed" if isinstance(outcome, dict) and outcome.get("ok") is False else "unknown")
        except asyncio.TimeoutError:
            health = "failed"
        except Exception:
            health = "unknown"
        stamp = datetime.now(timezone.utc).isoformat()
        result = {**identity, "health": health, "last_checked_at": stamp,
                  "last_success_at": stamp if health == "healthy" else previous.get("last_success_at"),
                  "last_failure_at": stamp if health == "failed" else previous.get("last_failure_at")}
        if selection["index"] is not None:
            baseline = previous.get("_schema_baseline")
            try:
                fingerprint = await asyncio.wait_for(schema_checker._schema_fingerprint(
                    source, selection["index"], selection["field"]), schedule["timeout_seconds"])
                status = "baseline" if baseline is None else ("unchanged" if baseline == fingerprint else "changed")
                baseline = baseline or fingerprint
            except Exception:
                status = "unknown"
            result["_schema_baseline"] = baseline
            result["schema_check"] = {"status": status, "index": selection["index"],
                                      "field": selection["field"],
                                      "checked_at": datetime.now(timezone.utc).isoformat()}
        results[str(sid)] = result
    return results


async def run_coordinated_probe_job(db, manager, legacy_probe):
    """Run the existing probe once; selected results are persisted only when due.

    An unfinished marker is never cleared automatically. With a disabled
    schedule legacy checks continue, but enabling remains blocked.
    """
    config = dict(db.get_db_config())
    config.setdefault("connect_timeout", 5)
    conn = psycopg2.connect(**config)
    try:
        with conn.cursor() as cur:
            cur.execute("SET statement_timeout = '5s'")
            cur.execute("SET lock_timeout = '2s'")
            cur.execute("SELECT pg_try_advisory_lock(%s, %s)", (_LOCK_CLASS, _LOCK_JOB))
            locked = cur.fetchone()[0]
        conn.commit()
        if not locked:
            return {"status": "locked"}
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SET LOCAL lock_timeout = '2s'")
            cur.execute("""SELECT *, (next_run_at <= CURRENT_TIMESTAMP) AS due
                           FROM integration_health_schedule WHERE id=1 FOR UPDATE""")
            schedule = cur.fetchone()
            if not schedule:
                raise RuntimeError("Integration schedule unavailable")
            selections = _validated_selections(schedule)
            interrupted = schedule["status"] == "running"
            if not interrupted:
                cur.execute("""UPDATE integration_health_schedule SET status='running',
                               last_started_at=CURRENT_TIMESTAMP, last_finished_at=NULL,
                               next_run_at=CASE WHEN enabled AND next_run_at <= CURRENT_TIMESTAMP
                                   THEN CURRENT_TIMESTAMP + interval_seconds * INTERVAL '1 second'
                                   ELSE next_run_at END WHERE id=1""")
        conn.commit()
        sources = manager.sources
        if not isinstance(sources, dict):
            raise ValueError("Data source manager unavailable")
        blocked_ids = {item["source_id"] for item in selections} if schedule["enabled"] else set()
        if interrupted:
            await _monitored(conn, legacy_probe(SimpleNamespace(
                sources={sid: src for sid, src in sources.items() if sid not in blocked_ids})))
            return {"status": "recovery_required"}

        due = bool(schedule["enabled"] and schedule["due"])
        results = None
        if due:
            results = await _monitored(conn, _observe_selected(conn, schedule, selections, sources))
            with conn.cursor() as cur:
                cur.execute("UPDATE integration_health_schedule SET results=%s WHERE id=1 AND status='running'",
                            (Json(results),))
                if cur.rowcount != 1:
                    raise RuntimeError("Integration observations could not be recorded")
            conn.commit()
        # A selected source has already been tested on this tick; do not test it twice.
        legacy_sources = {sid: src for sid, src in sources.items() if not due or sid not in blocked_ids}
        await _monitored(conn, legacy_probe(SimpleNamespace(sources=legacy_sources)))
        status = schedule["status"]
        if due:
            incomplete = any(r.get("health") == "unknown" or
                             (r.get("schema_check") or {}).get("status") == "unknown"
                             for r in results.values())
            status = "partial" if incomplete else "completed"
        with conn.cursor() as cur:
            cur.execute("""UPDATE integration_health_schedule SET status=%s,
                           last_finished_at=CURRENT_TIMESTAMP WHERE id=1 AND status='running'""", (status,))
            if cur.rowcount != 1:
                raise RuntimeError("Integration run completion could not be recorded")
        conn.commit()
        return {"status": status}
    finally:
        conn.close()

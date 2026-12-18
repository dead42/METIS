"""Bounded, read-only integration inventory and explicitly enabled probes."""
import asyncio
import hashlib
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg2.extras import RealDictCursor

logger = logging.getLogger(__name__)

_QUERIES = {
    "data_source": """SELECT src.id, src.name, src.source_type AS type, src.enabled,
                       src.capabilities, src.last_tested_at, src.last_test_status,
                       src.created_at, src.updated_at,
                       (SELECT jsonb_build_object(
                           'enabled', p.enabled, 'stale_after_minutes', p.stale_after_minutes,
                           'active', (p.health_state->'active_source_ids') ? (src.id::text),
                           'entry', p.health_state->'sources'->(src.id::text),
                           'now', CURRENT_TIMESTAMP)
                        FROM ipam_passive_schedule p WHERE p.id=1) AS passive_health,
                       (SELECT s.results->(src.id::text)
                        FROM integration_health_schedule s WHERE s.id=1) AS periodic_result
                       FROM external_data_sources src WHERE src.id > %s ORDER BY src.id LIMIT %s""",
    "webhook": """SELECT id, name, 'webhook' AS type, is_active AS enabled, events,
                   last_triggered_at, last_failure_at, last_failure_kind,
                   last_failure_status, failure_count
                   FROM webhook_subscriptions WHERE id > %s ORDER BY id LIMIT %s""",
    "rule_repository": """SELECT id, name, repo_type AS type, enabled, last_sync_at,
                           last_sync_status FROM rule_repositories
                           WHERE id > %s ORDER BY id LIMIT %s""",
}
_SCHEMA_NAME = re.compile(r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")


def _outcome(status):
    status = str(status or "").lower()
    if status == "success":
        return "healthy"
    if status.startswith(("failed", "error")):
        return "failed"
    return "unknown"


def _passive_consumer(row):
    passive = row.get("passive_health") or {}
    if not isinstance(passive, dict):
        return None
    entry = passive.get("entry") or {}
    if not isinstance(entry, dict):
        return None
    created = row.get("created_at")
    identity = created.isoformat() if hasattr(created, "isoformat") else created
    if not passive.get("active") or not identity or entry.get("identity") != identity:
        return None
    result = {"consumer": "ipam_passive_collection", "relationship": "observed",
              "health": {"success": "healthy", "failed": "failed"}.get(entry.get("last_outcome"), "unknown"),
              "last_checked_at": entry.get("last_attempt_at"),
              "last_success_at": entry.get("last_success_at"),
              "last_failure_at": entry.get("last_failure_at"), "freshness": "unknown"}
    try:
        now = datetime.fromisoformat(passive["now"].replace("Z", "+00:00"))
        base = datetime.fromisoformat((entry.get("last_success_at") or entry["first_observed_at"]).replace("Z", "+00:00"))
        now = now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now
        base = base.replace(tzinfo=timezone.utc) if base.tzinfo is None else base
        minutes = passive["stale_after_minutes"]
        if passive.get("enabled") and isinstance(minutes, int) and minutes > 0 and base <= now:
            result["freshness"] = "stale" if now - base >= timedelta(minutes=minutes) else "fresh"
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    return result


def _entry(kind, row):
    item = {
        "id": row["id"], "name": row["name"], "source": kind,
        "type": row["type"], "enabled": row["enabled"],
        "health": "unknown", "last_checked_at": None, "last_success_at": None,
        "last_failure_at": None, "freshness": "unknown", "linked_consumers": None,
    }
    if kind == "data_source":
        item["configured_capabilities"] = row.get("capabilities") or []
        item["linked_consumers"] = [
            {"capability": capability, "relationship": "configured"}
            for capability in item["configured_capabilities"]
            if capability in ("search", "contextual_suggestions", "ai_tools")
        ]
        passive = _passive_consumer(row)
        if passive:
            item["linked_consumers"].append(passive)
        item["last_checked_at"] = row.get("last_tested_at")
        item["health"] = _outcome(row.get("last_test_status"))
    elif kind == "rule_repository":
        item["last_checked_at"] = row.get("last_sync_at")
        item["health"] = _outcome(row.get("last_sync_status"))
    else:
        item["subscribed_events"] = row.get("events") or []
        item["last_success_at"] = row.get("last_triggered_at")
        item["last_failure_at"] = row.get("last_failure_at")
        item["failure_count"] = row.get("failure_count") or 0
        item["delivery_paused"] = item["failure_count"] >= 10
        item["last_failure_kind"] = row.get("last_failure_kind")
        item["last_failure_status"] = row.get("last_failure_status")
        success, failure = item["last_success_at"], item["last_failure_at"]
        if success is not None and (failure is None or success > failure):
            item["health"], item["last_checked_at"] = "healthy", success
        elif failure is not None and (success is None or failure > success):
            item["health"], item["last_checked_at"] = "failed", failure
        return item
    if item["last_checked_at"] and item["health"] == "healthy":
        item["last_success_at"] = item["last_checked_at"]
    elif item["last_checked_at"] and item["health"] == "failed":
        item["last_failure_at"] = item["last_checked_at"]
    return item


class IntegrationHealthService:
    def __init__(self, db, worker=None):
        self.db = db
        self.worker = worker

    def list(self, kind, after_id=0, limit=50):
        if kind not in _QUERIES or not 1 <= limit <= 100 or after_id < 0:
            raise ValueError("Invalid integration page")
        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(_QUERIES[kind], (after_id, limit + 1))
                rows = cur.fetchall()
            page = [_entry(kind, row) for row in rows[:limit]]
            if kind == "data_source":
                for item, row in zip(page, rows):
                    result = row.get("periodic_result")
                    created, updated = row.get("created_at"), row.get("updated_at")
                    identity = (created.isoformat() if hasattr(created, "isoformat") else created,
                                updated.isoformat() if hasattr(updated, "isoformat") else updated)
                    item["periodic_check"] = (
                        {k: v for k, v in result.items() if not k.startswith("_")
                         and k not in ("created_at", "updated_at")}
                        if isinstance(result, dict) and identity[0] and identity[1]
                        and (result.get("created_at"), result.get("updated_at")) == identity else None
                    )
            return {"items": page, "next_after_id": page[-1]["id"] if len(rows) > limit else None}
        finally:
            conn.rollback()
            self.db.return_connection(conn)


def build_integration_health_router(db, require_admin, worker=None):
    router = APIRouter(prefix="/api/admin/integration-health",
                       dependencies=[Depends(require_admin)])
    service = IntegrationHealthService(db, worker)

    @router.get("")
    def list_integrations(kind: str = Query(...), after_id: int = Query(0, ge=0),
                          limit: int = Query(50, ge=1, le=100)):
        if kind not in _QUERIES:
            raise HTTPException(422, "Unknown integration kind")
        try:
            return service.list(kind, after_id, limit)
        except Exception as exc:
            logger.error("Integration health query failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Integration health unavailable")

    from integration_health_schedule import build_integration_health_schedule_router
    router.include_router(build_integration_health_schedule_router(db, require_admin))
    return router


class _ProbeBatch:
    """Private probe primitive; scheduling and coordination live in the schedule service."""
    def __init__(self, db, manager, source_ids, *, enabled=False, interval_seconds=900,
                 timeout_seconds=5, schema_targets=None):
        ids = tuple(source_ids)
        if (len(ids) > 10 or len(set(ids)) != len(ids)
                or any(type(i) is not int or i <= 0 for i in ids)):
            raise ValueError("Select at most 10 distinct positive source IDs")
        if not 300 <= interval_seconds <= 86400 or not 1 <= timeout_seconds <= 10:
            raise ValueError("Invalid probe interval or timeout")
        targets = dict(schema_targets or {})
        for source_id, target in targets.items():
            if (source_id not in ids or not isinstance(target, (tuple, list)) or len(target) != 2
                    or any(not isinstance(part, str) or not _SCHEMA_NAME.fullmatch(part)
                           for part in target)):
                raise ValueError("Schema targets require an explicitly selected source and exact index and field")
        self.db, self.manager, self.source_ids = db, manager, ids
        self.schema_targets = {key: tuple(value) for key, value in targets.items()}
        self.enabled, self.interval, self.timeout = enabled is True, interval_seconds, timeout_seconds
        self.results = {}
        self._running = False

    async def _schema_fingerprint(self, src, index, field):
        # Exact index/field only: no wildcard or cluster-wide schema discovery.
        path = f"/{quote(index, safe='')}/_mapping/field/{quote(field, safe='')}"
        client = src._get_client()
        async with client.stream("GET", path, headers={"Accept-Encoding": "identity"}, params={
            "allow_no_indices": "false", "ignore_unavailable": "false", "expand_wildcards": "none"
        }) as response:
            response.raise_for_status()
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                raise ValueError("Encoded schema response is not supported")
            chunks, length = [], 0
            async for chunk in response.aiter_raw(chunk_size=8192):
                length += len(chunk)
                if length > 131072:
                    raise ValueError("Schema response too large")
                chunks.append(chunk)
        document = json.loads(b"".join(chunks))
        if (not isinstance(document, dict) or set(document) != {index}
                or not isinstance(document[index], dict)
                or not isinstance(document[index].get("mappings"), dict)):
            raise ValueError("Schema response does not match the selected index")
        encoded = json.dumps(document[index]["mappings"], sort_keys=True,
                             separators=(",", ":")).encode()
        return hashlib.sha256(encoded).hexdigest()

    async def run_once(self):
        if not self.enabled or self._running or not self.source_ids:
            return
        self._running = True
        try:
            conn = self.db.get_connection()
            try:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""SELECT id, source_type, created_at, updated_at FROM external_data_sources
                                   WHERE id = ANY(%s) AND enabled = TRUE""", (list(self.source_ids),))
                    eligible = {row["id"]: row for row in cur.fetchall()}
            finally:
                conn.rollback()
                self.db.return_connection(conn)
            for source_id in self.source_ids:
                src = self.manager.get_source(source_id) if source_id in eligible else None
                # PostgreSQL adapters use an executor whose work cannot be cancelled
                # on timeout; do not allow unbounded overlapping background threads.
                if (not src or not src.is_configured or src.source_type != "elasticsearch"
                        or src.source_type != eligible[source_id]["source_type"]):
                    self.results.pop(source_id, None)
                    continue
                try:
                    result = await asyncio.wait_for(src.test_connection(), self.timeout)
                    outcome = ("healthy" if result.get("ok") is True else
                               "failed" if result.get("ok") is False else "unknown")
                except asyncio.TimeoutError:
                    outcome = "failed"
                except Exception:
                    outcome = "unknown"
                row = eligible[source_id]
                identity = (row["created_at"], row["updated_at"])
                previous = self.results.get(source_id, {})
                if previous.get("_identity") != identity:
                    previous = {}
                stamp = datetime.now(timezone.utc).isoformat()
                self.results[source_id] = {
                    "_identity": identity, "health": outcome, "last_checked_at": stamp,
                    "last_success_at": stamp if outcome == "healthy" else previous.get("last_success_at"),
                    "last_failure_at": stamp if outcome == "failed" else previous.get("last_failure_at"),
                }
                target = self.schema_targets.get(source_id)
                if target:
                    baseline = previous.get("_schema_baseline")
                    try:
                        fingerprint = await asyncio.wait_for(self._schema_fingerprint(src, *target), self.timeout)
                        status = "baseline" if baseline is None else (
                            "unchanged" if baseline == fingerprint else "changed")
                        baseline = baseline or fingerprint
                    except Exception:
                        status = "unknown"
                    self.results[source_id].update({
                        "_schema_baseline": baseline,
                        "schema_check": {"status": status, "index": target[0], "field": target[1],
                                         "checked_at": datetime.now(timezone.utc).isoformat()},
                    })
        finally:
            self._running = False

    async def run(self):
        if not self.enabled:
            return
        while True:
            try:
                await self.run_once()
            except Exception:
                logger.exception("Periodic integration health check failed")
            await asyncio.sleep(self.interval)

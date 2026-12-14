"""Admin-only configuration for the *passive* IPAM schedule.

The application must explicitly mount this router. This module never starts a
job or initializes a schema. Configuration and its audit event commit together.
"""
import logging
import ipaddress
from datetime import datetime, timedelta
from typing import Literal, List

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, field_validator, model_validator
from psycopg2.extras import Json, RealDictCursor
from ipam_passive_scope import reject_ipv4_mapped_scope

logger = logging.getLogger(__name__)


class PassiveScheduleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: StrictBool = False
    interval_minutes: StrictInt = Field(default=1440, ge=15, le=10080)
    time_range: Literal["1h", "24h", "7d", "30d"] = "7d"
    scan_level: Literal["quick", "balanced", "deep"] = "balanced"


class PassiveHealthConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    stale_after_minutes: StrictInt = Field(ge=15, le=525600)


class ApprovedSourceScope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: StrictInt = Field(gt=0)
    cidrs: List[StrictStr] = Field(min_length=1, max_length=128)

    @field_validator("cidrs")
    @classmethod
    def canonicalize_cidrs(cls, values):
        canonical = []
        for value in values:
            if "/" not in value:
                raise ValueError("Each approved network must be written as a CIDR")
            try:
                network = ipaddress.ip_network(value, strict=False)
            except ValueError as exc:
                raise ValueError("Approved CIDRs must be valid IPv4 or IPv6 networks") from exc
            reject_ipv4_mapped_scope(network)
            canonical.append(str(network))
        if len(set(canonical)) != len(canonical):
            raise ValueError("Duplicate CIDRs are not allowed")
        return canonical


class PassiveScopeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sources: List[ApprovedSourceScope] = Field(max_length=100)

    @model_validator(mode="after")
    def unique_sources(self):
        ids = [scope.source_id for scope in self.sources]
        if len(ids) != len(set(ids)):
            raise ValueError("Each Elasticsearch source may appear only once")
        return self


def build_ipam_passive_schedule_router(db, require_admin):
    router = APIRouter(prefix="/api/admin/ipam/passive-schedule")

    @router.get("")
    def get_schedule(session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT enabled, interval_minutes, time_range, scan_level, next_run_at, updated_at, updated_by, approved_scopes FROM ipam_passive_schedule WHERE id=1")
                row = cur.fetchone()
            return dict(row) if row else {**PassiveScheduleConfig().model_dump(), "next_run_at": None, "updated_at": None, "updated_by": None, "approved_scopes": []}
        except Exception:
            logger.exception("Could not read passive discovery schedule")
            raise HTTPException(500, "Could not read passive discovery schedule")
        finally:
            if conn:
                conn.rollback()
                db.return_connection(conn)

    @router.put("")
    def put_schedule(body: PassiveScheduleConfig, session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""
                    INSERT INTO ipam_passive_schedule
                        (id, enabled, interval_minutes, time_range, scan_level, next_run_at, updated_by)
                    VALUES (1, %s, %s, %s, %s,
                            CASE WHEN %s THEN CURRENT_TIMESTAMP + %s * INTERVAL '1 minute' ELSE NULL END, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        enabled=EXCLUDED.enabled, interval_minutes=EXCLUDED.interval_minutes,
                        time_range=EXCLUDED.time_range, scan_level=EXCLUDED.scan_level,
                        next_run_at=EXCLUDED.next_run_at, updated_at=CURRENT_TIMESTAMP,
                        updated_by=EXCLUDED.updated_by
                    RETURNING enabled, interval_minutes, time_range, scan_level, next_run_at, updated_at, updated_by
                """, (body.enabled, body.interval_minutes, body.time_range, body.scan_level,
                      body.enabled, body.interval_minutes, session.email))
                row = dict(cur.fetchone())
                cur.execute("""
                    INSERT INTO audit_log (action, category, actor_id, actor_name, actor_email, details)
                    VALUES ('set_ipam_passive_schedule', 'admin', %s, %s, %s, %s)
                """, (session.analyst_id, session.analyst_name, session.email, Json(body.model_dump())))
            conn.commit()
            return row
        except Exception:
            if conn:
                conn.rollback()
            logger.exception("Could not save passive discovery schedule")
            raise HTTPException(500, "Could not save passive discovery schedule")
        finally:
            if conn:
                db.return_connection(conn)

    @router.get("/scopes")
    def get_scopes(session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT approved_scopes FROM ipam_passive_schedule WHERE id=1")
                row = cur.fetchone()
                approved = (row or {}).get("approved_scopes") or []
                source_ids = [item["source_id"] for item in approved]
                cur.execute("""
                    SELECT id, name, created_at, enabled, source_type
                    FROM external_data_sources WHERE id=ANY(%s)
                """, (source_ids,))
                current = {item["id"]: item for item in cur.fetchall()}
            scopes = []
            for item in approved:
                source = current.get(item["source_id"])
                same_source = bool(source and source["created_at"] and
                                   source["created_at"].isoformat() == item.get("source_created_at"))
                scopes.append({
                    "source_id": item["source_id"],
                    "source_name": source["name"] if same_source else None,
                    "active": bool(same_source and source["enabled"] and
                                   source["source_type"] == "elasticsearch"),
                    "cidrs": item["cidrs"],
                })
            return {"sources": scopes}
        except Exception:
            logger.exception("Could not read approved passive discovery scopes")
            raise HTTPException(500, "Could not read approved passive discovery scopes")
        finally:
            if conn:
                conn.rollback()
                db.return_connection(conn)

    @router.put("/scopes")
    def put_scopes(body: PassiveScopeConfig, session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            requested_ids = [scope.source_id for scope in body.sources]
            approved = []
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""
                    SELECT id, created_at FROM external_data_sources
                    WHERE id=ANY(%s) AND enabled=TRUE AND source_type='elasticsearch'
                    FOR SHARE
                """, (requested_ids,))
                active_sources = {row["id"]: row for row in cur.fetchall()}
                missing = sorted(set(requested_ids) - set(active_sources))
                if missing:
                    raise HTTPException(
                        status_code=422,
                        detail={"message": "Every approved source must be an enabled Elasticsearch source",
                                "source_ids": missing},
                    )
                for scope in body.sources:
                    created_at = active_sources[scope.source_id]["created_at"]
                    if not created_at:
                        raise HTTPException(
                            status_code=422,
                            detail=f"Elasticsearch source {scope.source_id} has no stable identity",
                        )
                    approved.append({
                        "source_id": scope.source_id,
                        "source_created_at": created_at.isoformat(),
                        "cidrs": scope.cidrs,
                    })
                cur.execute("""
                    INSERT INTO ipam_passive_schedule
                        (id, enabled, interval_minutes, time_range, scan_level,
                         approved_scopes, updated_by)
                    VALUES (1, FALSE, 1440, '7d', 'balanced', %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        approved_scopes=EXCLUDED.approved_scopes,
                        updated_at=CURRENT_TIMESTAMP, updated_by=EXCLUDED.updated_by
                """, (Json(approved), session.email))
                cur.execute("""
                    INSERT INTO audit_log (action, category, actor_id, actor_name, actor_email, details)
                    VALUES ('set_ipam_passive_scopes', 'admin', %s, %s, %s, %s)
                """, (session.analyst_id, session.analyst_name, session.email,
                      Json({"sources": body.model_dump()["sources"]})))
            conn.commit()
            return {"sources": body.model_dump()["sources"]}
        except HTTPException:
            if conn:
                conn.rollback()
            raise
        except Exception:
            if conn:
                conn.rollback()
            logger.exception("Could not save approved passive discovery scopes")
            raise HTTPException(500, "Could not save approved passive discovery scopes")
        finally:
            if conn:
                db.return_connection(conn)

    @router.get("/history")
    def get_history(limit: int = Query(50, ge=1, le=200), session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT id, started_at, finished_at, status, settings, result, error FROM ipam_passive_schedule_runs ORDER BY started_at DESC, id DESC LIMIT %s", (limit,))
                return {"history": [dict(row) for row in cur.fetchall()]}
        except Exception:
            logger.exception("Could not read passive discovery history")
            raise HTTPException(500, "Could not read passive discovery history")
        finally:
            if conn:
                conn.rollback()
                db.return_connection(conn)

    @router.get("/health")
    def get_health(session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""SELECT enabled, stale_after_minutes, health_state,
                                      CURRENT_TIMESTAMP AS now
                               FROM ipam_passive_schedule WHERE id=1""")
                row = cur.fetchone()
            if not row:
                return {"enabled": False, "stale_after_minutes": 2880, "sources": []}
            state = row["health_state"] or {}
            active_ids = state.get("active_source_ids", [])
            sources = []
            for sid, entry in state.get("sources", {}).items():
                active = sid in active_ids
                baseline = entry.get("last_success_at") or entry["first_observed_at"]
                stale = (row["enabled"] and active and
                         row["now"] - datetime.fromisoformat(baseline.replace("Z", "+00:00"))
                         >= timedelta(minutes=row["stale_after_minutes"]))
                sources.append({
                    "source_id": int(sid), "source_name": entry.get("source_name"),
                    "active": active, "identity_verified": bool(entry.get("identity")),
                    "first_observed_at": entry["first_observed_at"],
                    "last_attempt_at": entry.get("last_attempt_at"),
                    "last_success_at": entry.get("last_success_at"),
                    "last_failure_at": entry.get("last_failure_at"),
                    "last_outcome": entry.get("last_outcome", "unknown"), "stale": stale,
                })
            return {"enabled": row["enabled"], "stale_after_minutes": row["stale_after_minutes"],
                    "sources": sources}
        except Exception:
            logger.exception("Could not read passive collection health")
            raise HTTPException(500, "Could not read passive collection health")
        finally:
            if conn:
                conn.rollback()
                db.return_connection(conn)

    @router.put("/health")
    def put_health(body: PassiveHealthConfig, session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""
                    INSERT INTO ipam_passive_schedule
                        (id, enabled, interval_minutes, time_range, scan_level, stale_after_minutes, updated_by)
                    VALUES (1, FALSE, 1440, '7d', 'balanced', %s, %s)
                    ON CONFLICT (id) DO UPDATE SET stale_after_minutes=EXCLUDED.stale_after_minutes,
                        updated_at=CURRENT_TIMESTAMP, updated_by=EXCLUDED.updated_by
                    RETURNING stale_after_minutes
                """, (body.stale_after_minutes, session.email))
                row = dict(cur.fetchone())
                cur.execute("""
                    INSERT INTO audit_log (action, category, actor_id, actor_name, actor_email, details)
                    VALUES ('set_ipam_passive_health', 'admin', %s, %s, %s, %s)
                """, (session.analyst_id, session.analyst_name, session.email, Json(body.model_dump())))
            conn.commit()
            return row
        except Exception:
            if conn:
                conn.rollback()
            logger.exception("Could not save passive collection health settings")
            raise HTTPException(500, "Could not save passive collection health settings")
        finally:
            if conn:
                db.return_connection(conn)

    return router

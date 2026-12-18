"""Durable DHCP review queue. Ingest and decisions share transaction boundaries."""
import ipaddress
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator
from psycopg2.extras import Json, RealDictCursor

from ipam_dhcp_identity import normalize_dhcp_mac
from ipam_discovery_mapping_lock import LOCK_CLASS, LOCK_MAPPING
from ipam_identity_history import set_identity_history_actor

QUEUE_LIMIT = 10000
QUEUE_LOCK = 1145598545


class DhcpReviewCapacityError(RuntimeError):
    pass


def lock_review_queue(cur):
    cur.execute("SELECT pg_advisory_xact_lock(%s, %s)", (LOCK_CLASS, QUEUE_LOCK))


def persist_reviews(cur, observations):
    """Reuse identical pending reviews or enqueue atomically with ingestion."""
    reviews = [o for o in observations if o.get("outcome") == "review"]
    if not reviews:
        return
    lock_review_queue(cur)
    cur.execute("SELECT count(*) AS count FROM ipam_dhcp_reviews")
    count = cur.fetchone()["count"]
    for observation in reviews:
        # IDs must be relational columns so database merge-import remaps them.
        evidence = {k: v for k, v in observation.items()
                    if k not in ("data_source_id", "ipam_entry_id", "review_id")}
        evidence["historical_source_id"] = observation.get("data_source_id")
        cur.execute("""SELECT id FROM ipam_dhcp_reviews
                       WHERE status='pending' AND data_source_id IS NOT DISTINCT FROM %s
                         AND reason=%s
                         AND evidence - 'historical_source_id' = %s::jsonb - 'historical_source_id'
                         AND (data_source_id IS NOT NULL OR
                              evidence->'historical_source_id' IS NOT DISTINCT FROM
                              %s::jsonb->'historical_source_id')
                       ORDER BY id LIMIT 1 FOR UPDATE""",
                    (observation.get("data_source_id"), observation["reason"], Json(evidence), Json(evidence)))
        existing = cur.fetchone()
        if existing:
            observation["review_id"] = existing["id"]
            continue
        if count >= QUEUE_LIMIT:
            raise DhcpReviewCapacityError("DHCP review queue is full; remove resolved reviews and retry")
        cur.execute("""INSERT INTO ipam_dhcp_reviews (data_source_id, evidence, reason)
                       VALUES (%s, %s, %s) RETURNING id""",
                    (observation.get("data_source_id"), Json(evidence), observation["reason"]))
        observation["review_id"] = cur.fetchone()["id"]
        count += 1


class ReviewDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["apply", "dismiss"]
    version: StrictInt = Field(gt=0)
    note: str = Field(min_length=1, max_length=2000)
    confirm_identity_replacement: StrictBool = False
    entry_id: Optional[StrictInt] = Field(default=None, gt=0)
    network_location: Optional[str] = Field(default=None, min_length=1, max_length=200)
    expected_mac: Optional[str] = Field(default=None, max_length=200)
    expected_hostname: Optional[str] = Field(default=None, max_length=500)
    fields: list[Literal["mac_address", "system_name"]] = Field(default_factory=list, max_length=2)

    @model_validator(mode="after")
    def validate_decision(self):
        if not self.note.strip():
            raise ValueError("A review note is required")
        if self.action == "apply":
            required = {"entry_id", "network_location", "expected_mac", "expected_hostname", "fields"}
            if not required.issubset(self.model_fields_set) or not self.entry_id or not self.network_location:
                raise ValueError("Apply requires target, expected current identity, and fields")
            if not self.fields or len(set(self.fields)) != len(self.fields):
                raise ValueError("Select distinct identity fields to apply")
        elif (self.fields or self.entry_id is not None or self.network_location is not None
              or "confirm_identity_replacement" in self.model_fields_set):
            raise ValueError("Dismiss cannot select an inventory target or confirm identity replacement")
        return self


def _identity_conflicts(entry, evidence):
    """Compare populated inventory identities using the same normalization as apply."""
    incoming_mac = "" if evidence.get("invalid_mac") else normalize_dhcp_mac(evidence.get("mac") or "")
    incoming_hostname = evidence.get("hostname")
    current_mac = (entry.get("mac_address") or "").strip()
    current_hostname = (entry.get("system_name") or "").strip()
    return {
        "mac_address": bool(
            incoming_mac and current_mac and
            (not normalize_dhcp_mac(current_mac) or normalize_dhcp_mac(current_mac) != incoming_mac)
        ),
        "system_name": bool(
            isinstance(incoming_hostname, str) and incoming_hostname.strip() and current_hostname and
            current_hostname.casefold() != incoming_hostname.strip().casefold()
        ),
    }


def _lock_mappings(cur):
    cur.execute("SELECT pg_try_advisory_xact_lock_shared(%s, %s) AS locked",
                (LOCK_CLASS, LOCK_MAPPING))
    if not cur.fetchone()["locked"]:
        raise HTTPException(409, "Location mappings are changing; refresh and retry")


def _lock_inventory_for_decision(cur):
    """Freeze inventory changes before row checks without waiting behind row locks."""
    try:
        # EXCLUSIVE conflicts with ROW SHARE (SELECT FOR UPDATE) and ROW EXCLUSIVE
        # while permitting ordinary SELECTs. NOWAIT avoids lock-upgrade deadlocks
        # with writers that began their row-locking transaction first.
        cur.execute("LOCK TABLE ipam_entries IN EXCLUSIVE MODE NOWAIT")
    except Exception as exc:
        if getattr(exc, "pgcode", None) == "55P03":
            raise HTTPException(409, "Inventory is being updated; refresh and retry") from exc
        raise


def _context(cur, item, lock=False):
    """Compute current mapping and exact-host inventory; stored location is only historical."""
    evidence = item["evidence"]
    try:
        ip = ipaddress.ip_address(evidence.get("ip", ""))
    except (ValueError, TypeError):
        return {"locations": [], "entries": [], "inventory_truncated": False}
    cur.execute("SELECT source_type FROM external_data_sources WHERE id=%s" +
                (" FOR SHARE" if lock else ""), (item["data_source_id"],))
    source = cur.fetchone()
    if not source or source["source_type"] != "elasticsearch":
        return {"locations": [], "entries": [], "inventory_truncated": False}
    cur.execute("""SELECT DISTINCT network_location FROM ipam_discovery_location_mappings
                   WHERE data_source_id = %s AND %s::inet <<= subnet ORDER BY network_location""",
                (item["data_source_id"], str(ip)))
    locations = [row["network_location"] for row in cur.fetchall()]
    if not locations:
        return {"locations": [], "entries": [], "inventory_truncated": False}
    # Lock every matching row for a decision, not just the requested ID.
    sql = """SELECT id, network, network_location, mac_address, system_name
             FROM ipam_entries WHERE network_location = ANY(%s)
             AND ipam_discovery_mapping_exact_host(network, %s::inet)
             AND to_jsonb(ipam_entries)->>'origin_mission_id' IS NULL
             ORDER BY id"""
    if lock:
        sql += " FOR UPDATE"
    else:
        sql += " LIMIT 51"
    cur.execute(sql, (locations, f"{ip}/{ip.max_prefixlen}"))
    entries = [dict(row) for row in cur.fetchall()]
    return {"locations": locations, "entries": entries[:50] if not lock else entries,
            "inventory_truncated": not lock and len(entries) > 50}


def _audit(cur, session, action, item_id, details):
    cur.execute("""INSERT INTO audit_log
        (action, category, actor_id, actor_name, actor_email, target_type, target_id, details)
        VALUES (%s, 'ipam', %s, %s, %s, 'dhcp_review', %s, %s)""",
        (action, session.analyst_id, session.analyst_name, session.email, item_id, Json(details)))


def build_dhcp_review_router(db, require_admin):
    router = APIRouter(prefix="/api/admin/ipam/dhcp-reviews")

    @router.get("")
    def list_reviews(status: Literal["pending", "applied", "dismissed"] = "pending",
                     limit: int = Query(50, ge=1, le=100),
                     offset: int = Query(0, ge=0, le=10000), session=Depends(require_admin)):
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT count(*) AS n FROM ipam_dhcp_reviews WHERE status=%s", (status,))
                total = cur.fetchone()["n"]
                cur.execute("""SELECT * FROM ipam_dhcp_reviews WHERE status=%s
                               ORDER BY id DESC LIMIT %s OFFSET %s""", (status, limit, offset))
                items = [dict(row) for row in cur.fetchall()]
            return {"reviews": items, "total": total, "limit": limit, "offset": offset}
        finally:
            conn.rollback()
            db.return_connection(conn)

    @router.get("/{review_id}")
    def get_review(review_id: int, session=Depends(require_admin)):
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT * FROM ipam_dhcp_reviews WHERE id=%s", (review_id,))
                item = cur.fetchone()
                if not item:
                    raise HTTPException(404, "Review not found")
                current = _context(cur, item)
                conflicts = {"mac_address": False, "system_name": False}
                if (len(current["locations"]) == 1 and len(current["entries"]) == 1
                        and not current["inventory_truncated"]):
                    conflicts = _identity_conflicts(current["entries"][0], item["evidence"])
                current["identity_conflicts"] = conflicts
                result = {"review": dict(item), "current": current}
            return result
        finally:
            conn.rollback()
            db.return_connection(conn)

    @router.post("/{review_id}/decision")
    def decide_review(review_id: int, body: ReviewDecision, session=Depends(require_admin)):
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                if body.action == "apply":
                    _lock_mappings(cur)
                # Match ingestion's lock order before locking review/inventory rows.
                lock_review_queue(cur)
                if body.action == "apply":
                    _lock_inventory_for_decision(cur)
                cur.execute("SELECT * FROM ipam_dhcp_reviews WHERE id=%s FOR UPDATE", (review_id,))
                item = cur.fetchone()
                if not item:
                    raise HTTPException(404, "Review not found")
                if item["status"] != "pending" or item["version"] != body.version:
                    raise HTTPException(409, "Review changed; refresh")
                decision = {"action": body.action, "fields": body.fields}
                if body.action == "apply":
                    current = _context(cur, item, lock=True)
                    if current["locations"] != [body.network_location] or len(current["entries"]) != 1:
                        raise HTTPException(409, "Mapping or inventory is not unique; refresh")
                    entry = current["entries"][0]
                    if (entry["id"] != body.entry_id or entry["mac_address"] != body.expected_mac
                            or entry["system_name"] != body.expected_hostname):
                        raise HTTPException(409, "Inventory changed; refresh")
                    evidence = item["evidence"]
                    mac = normalize_dhcp_mac(evidence.get("mac") or "")
                    hostname = evidence.get("hostname")
                    if ("mac_address" in body.fields and (not mac or evidence.get("invalid_mac")) or
                            "system_name" in body.fields and
                            (not isinstance(hostname, str) or not hostname.strip())):
                        raise HTTPException(422, "Selected field has no valid evidence")
                    conflicts = _identity_conflicts(entry, evidence)
                    conflicting_fields = {field for field, conflicted in conflicts.items() if conflicted}
                    if conflicting_fields and not conflicting_fields.issubset(body.fields):
                        raise HTTPException(409, "Select all conflicting identity fields; refresh")
                    if not body.confirm_identity_replacement:
                        if "mac_address" in conflicting_fields:
                            raise HTTPException(409, "Conflicting MAC identities cannot be overwritten")
                        if "system_name" in conflicting_fields:
                            raise HTTPException(409, "Conflicting host identities cannot be overwritten")
                    current_mac = entry["mac_address"]
                    current_hostname = entry["system_name"]
                    next_mac = current_mac
                    if "mac_address" in body.fields and normalize_dhcp_mac(current_mac) != mac:
                        next_mac = mac
                    next_hostname = current_hostname
                    if ("system_name" in body.fields
                            and (current_hostname or "").strip().casefold() != hostname.strip().casefold()):
                        next_hostname = hostname
                    identity_changed = (next_mac != entry["mac_address"]
                                        or next_hostname != entry["system_name"])
                    set_identity_history_actor(cur, {
                        "id": session.analyst_id, "name": session.analyst_name,
                        "email": session.email,
                    })
                    cur.execute("""UPDATE ipam_entries SET mac_address=%s, system_name=%s,
                                   first_observed_at=CASE WHEN %s THEN NULL ELSE first_observed_at END,
                                   last_observed_at=CASE WHEN %s THEN NULL ELSE last_observed_at END,
                                   updated_at=CURRENT_TIMESTAMP WHERE id=%s
                                   RETURNING mac_address, system_name, owner_analyst_id""",
                                (next_mac, next_hostname, identity_changed, identity_changed, entry["id"]))
                    updated = cur.fetchone()
                    if not updated or updated["mac_address"] != next_mac or updated["system_name"] != next_hostname:
                        raise RuntimeError("Inventory update was not persisted as requested")
                    if identity_changed:
                        # Migration 0018's BEFORE trigger assigns NEW.floor from
                        # OLD.floor on hostname-only writes. Advance it afterward
                        # in this transaction, preserving any trigger-set floor.
                        # Capture wall-clock time after all lock waits: transaction
                        # CURRENT_TIMESTAMP may predate the actual identity update.
                        cur.execute("SELECT clock_timestamp() AS identity_change_at")
                        identity_change_at = cur.fetchone()["identity_change_at"]
                        cur.execute("""UPDATE ipam_entries
                                       SET freshness_observation_floor_at = GREATEST(
                                           COALESCE(freshness_observation_floor_at,
                                                    '-infinity'::timestamptz),
                                           %s)
                                       WHERE id=%s
                                       RETURNING freshness_observation_floor_at""",
                                    (identity_change_at, entry["id"]))
                        freshness = cur.fetchone()
                        if (not freshness
                                or freshness["freshness_observation_floor_at"] is None
                                or freshness["freshness_observation_floor_at"] < identity_change_at):
                            raise RuntimeError("Identity freshness floor was not advanced")
                    decision.update({"network_location": body.network_location,
                                     "before": {"mac_address": entry["mac_address"], "system_name": entry["system_name"]},
                                     "after": {"mac_address": next_mac, "system_name": next_hostname}})
                cur.execute("""UPDATE ipam_dhcp_reviews SET status=%s, version=version+1,
                               reviewed_at=CURRENT_TIMESTAMP, reviewer_id=%s, reviewer_name=%s,
                               review_note=%s, ipam_entry_id=%s, decision=%s
                               WHERE id=%s RETURNING *""",
                            ("applied" if body.action == "apply" else "dismissed", session.analyst_id,
                             session.analyst_name, body.note.strip(), body.entry_id, Json(decision), review_id))
                result = dict(cur.fetchone())
                _audit(cur, session, "dhcp_review_" + body.action, review_id,
                       {"note": body.note.strip(), "ipam_entry_id": body.entry_id, **decision})
                if body.action == "apply":
                    cur.execute("""INSERT INTO audit_log
                        (action, category, actor_id, actor_name, actor_email, target_type, target_id, details)
                        VALUES ('dhcp_review_identity_update', 'ipam', %s, %s, %s, 'ipam_entry', %s, %s)""",
                        (session.analyst_id, session.analyst_name, session.email, body.entry_id,
                         Json({"review_id": review_id, "note": body.note.strip(),
                               "assigned_analyst_id": updated["owner_analyst_id"], **decision})))
            conn.commit()
            return {"review": result}
        except Exception:
            conn.rollback()
            raise
        finally:
            db.return_connection(conn)

    @router.delete("/{review_id}")
    def delete_resolved(review_id: int, session=Depends(require_admin)):
        conn = db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                lock_review_queue(cur)
                cur.execute("SELECT status, review_key FROM ipam_dhcp_reviews WHERE id=%s FOR UPDATE", (review_id,))
                item = cur.fetchone()
                if not item:
                    raise HTTPException(404, "Review not found")
                if item["status"] == "pending":
                    raise HTTPException(409, "Pending reviews cannot be deleted")
                cur.execute("""INSERT INTO ipam_dhcp_review_tombstones (review_key)
                               VALUES (%s) ON CONFLICT (review_key) DO NOTHING""",
                            (item["review_key"],))
                cur.execute("DELETE FROM ipam_dhcp_reviews WHERE id=%s", (review_id,))
                _audit(cur, session, "dhcp_review_delete", review_id,
                       {"status": item["status"], "_dhcp_review_key": str(item["review_key"])})
            conn.commit()
            return {"deleted": True}
        except Exception:
            conn.rollback()
            raise
        finally:
            db.return_connection(conn)

    return router

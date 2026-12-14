"""Explicit, atomic clearing of nullable IPAM fields."""

import json
from datetime import datetime

from psycopg2 import sql
from psycopg2.extras import RealDictCursor

from ipam_fill_empty import FIELD_LABELS
from ipam_identity_history import set_identity_history_actor

CLEARABLE_FIELDS = {"system_name", "vlan", "device_type", "os", "description", "criticality", "security_zone"}


class StaleIPAMFieldError(Exception):
    """The field changed after the caller began editing it."""


def clear_ipam_field(db, entry_id, field, expected_value, actor):
    if field not in CLEARABLE_FIELDS:
        raise ValueError("Field cannot be cleared")
    conn = db.get_connection()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            set_identity_history_actor(cur, actor)
            cur.execute("SELECT * FROM ipam_entries WHERE id = %s FOR UPDATE", (entry_id,))
            old = cur.fetchone()
            if old is None:
                conn.rollback()
                return False
            if old[field] != expected_value:
                raise StaleIPAMFieldError()
            if old[field] is not None:
                comments = old["comments"] or []
                if isinstance(comments, str):
                    comments = json.loads(comments)
                if not isinstance(comments, list):
                    comments = []
                name = actor.get("name")
                if name:
                    comments.insert(0, {
                        "text": f"Updated: {FIELD_LABELS[field]}: {old[field] or '(empty)'} → (empty)",
                        "timestamp": datetime.now().isoformat(), "analyst": name,
                    })
                cur.execute(sql.SQL("""
                    UPDATE ipam_entries SET {} = NULL, comments = %s::jsonb,
                        updated_by = COALESCE(%s, updated_by), updated_at = CURRENT_TIMESTAMP
                    WHERE id = %s
                """).format(sql.Identifier(field)), (json.dumps(comments), name, entry_id))
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise
    finally:
        db.return_connection(conn)

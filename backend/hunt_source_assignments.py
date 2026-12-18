"""Hunt source policy storage and an unmounted settings router.

Callers must authenticate the actor. Query consumers must explicitly use the
workspace-scoped manager; existing global callers remain unchanged.
"""

from contextlib import contextmanager
from typing import List

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator

from missions import get_mission, mission_transaction


class HuntSourceSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_ids: List[StrictInt] = Field(max_length=1000)
    expected_source_ids: List[StrictInt] = Field(max_length=1000)
    expected_revision: StrictStr = Field(min_length=1, max_length=19, pattern=r"^[1-9][0-9]*$")

    @field_validator("source_ids", "expected_source_ids")
    @classmethod
    def validate_source_ids(cls, values):
        if any(value <= 0 or value > 2147483647 for value in values):
            raise ValueError("Source ids must be positive 32-bit integers")
        if len(set(values)) != len(values):
            raise ValueError("Duplicate source ids are not allowed")
        return sorted(values)

    @field_validator("expected_revision")
    @classmethod
    def validate_revision(cls, value):
        if int(value) > 9223372036854775807:
            raise ValueError("Invalid source policy revision")
        return value


def _workspace(cursor, mission_id, actor_id, *, lock_link=True):
    if (type(mission_id) is not int or not 0 < mission_id <= 2147483647
            or type(actor_id) is not int or not 0 < actor_id <= 2147483647):
        raise HTTPException(422, "Invalid workspace or actor id")
    cursor.execute("SELECT id FROM analyst_profiles WHERE id = %s AND is_active IS TRUE FOR SHARE", (actor_id,))
    if cursor.fetchone() is None:
        raise HTTPException(403, "Active account required")
    mission = get_mission(cursor, mission_id, actor_id, write=True)
    if mission["visibility"] != "shared":
        raise HTTPException(409, "A shared hunt workspace is required")
    cursor.execute("""
        SELECT id FROM mission_hunts
        WHERE mission_id = %s AND is_workspace IS TRUE
    """ + (" FOR SHARE" if lock_link else ""), (mission_id,))
    workspace = cursor.fetchone()
    if workspace is None:
        raise HTTPException(409, "A dedicated hunt workspace is required")
    return workspace["id"]


def _selected(cursor, workspace_id):
    cursor.execute("""
        SELECT source_id FROM hunt_workspace_data_sources
        WHERE workspace_link_id = %s ORDER BY source_id
    """, (workspace_id,))
    return {"source_ids": [row["source_id"] for row in cursor.fetchall()]}


def _revision(cursor):
    cursor.execute("SELECT last_value FROM hunt_source_policy_revision_seq")
    revision = cursor.fetchone()["last_value"]
    if type(revision) is not int or revision <= 0:
        raise RuntimeError("Invalid workspace source policy revision")
    return revision


def get_selection(db, mission_id: int, actor_id: int):
    """Return only selected IDs; an empty list means no explicit assignments."""
    with mission_transaction(db) as cursor:
        return _selected(cursor, _workspace(cursor, mission_id, actor_id))


def get_settings(db, mission_id: int, actor_id: int):
    """Return a credential-free catalog to authorized workspace editors."""
    with mission_transaction(db) as cursor:
        workspace_id = _workspace(cursor, mission_id, actor_id)
        selected = _selected(cursor, workspace_id)
        selected["revision"] = str(_revision(cursor))
        cursor.execute("""
            SELECT id, name, source_type, COALESCE(enabled, FALSE) AS enabled
            FROM external_data_sources ORDER BY name, id
        """)
        selected["sources"] = [dict(row) for row in cursor.fetchall()]
        return selected


@contextmanager
def locked_query_source_policy(db, mission_id: int, actor_id: int):
    """Hold authorization and policy locks while a scoped result is delivered.

    An archived shared workspace remains readable. No missing policy, failed
    DB operation or empty assignment is interpreted as global access.
    """
    if (type(mission_id) is not int or not 0 < mission_id <= 2147483647
            or type(actor_id) is not int or not 0 < actor_id <= 2147483647):
        raise HTTPException(422, "Invalid workspace or actor id")
    with mission_transaction(db) as cursor:
        cursor.execute("SELECT id FROM analyst_profiles WHERE id = %s AND is_active IS TRUE FOR SHARE", (actor_id,))
        if cursor.fetchone() is None:
            raise HTTPException(403, "Active account required")
        mission = get_mission(cursor, mission_id, actor_id)
        if mission["visibility"] != "shared":
            raise HTTPException(409, "A shared hunt workspace is required")
        cursor.execute("""
            SELECT id FROM mission_hunts
            WHERE mission_id = %s AND is_workspace IS TRUE FOR SHARE
        """, (mission_id,))
        workspace = cursor.fetchone()
        if workspace is None:
            raise HTTPException(409, "A dedicated hunt workspace is required")
        source_ids = frozenset(_selected(cursor, workspace["id"])["source_ids"])
        revision = _revision(cursor)
        yield source_ids, revision


def get_query_source_policy(db, mission_id: int, actor_id: int):
    """Atomically read selected IDs and their instance-local durable revision."""
    with locked_query_source_policy(db, mission_id, actor_id) as snapshot:
        return snapshot


def get_query_source_ids(db, mission_id: int, actor_id: int):
    """Compatibility API: shared-workspace readers receive selected IDs only."""
    return get_query_source_policy(db, mission_id, actor_id)[0]


def replace_selection(db, mission_id: int, actor_id: int, selection: HuntSourceSelection):
    """Compare and replace assignments under the workspace mission lock.

    Disabled sources may be assigned but their global enabled state is untouched.
    The returned IDs are metadata, not a promise of query enforcement.
    """
    if not isinstance(selection, HuntSourceSelection):
        raise TypeError("selection must be a validated HuntSourceSelection")
    selection = HuntSourceSelection.model_validate(selection.model_dump())
    with mission_transaction(db) as cursor:
        # Source deletion takes the source row before the link row. Match that
        # order so a cascade cannot deadlock with a settings edit.
        workspace_id = _workspace(cursor, mission_id, actor_id, lock_link=False)
        # Also serialize against deletion of a selected source (whose FK
        # cascade does not acquire the mission lock). Lock in a stable order.
        source_ids_to_lock = sorted(set(selection.source_ids) | set(selection.expected_source_ids))
        cursor.execute("""
            SELECT id FROM external_data_sources WHERE id = ANY(%s)
            ORDER BY id FOR KEY SHARE
        """, (source_ids_to_lock,))
        locked_source_ids = {row["id"] for row in cursor.fetchall()}
        cursor.execute("""SELECT id FROM mission_hunts
                          WHERE id = %s AND mission_id = %s AND is_workspace IS TRUE FOR SHARE""",
                       (workspace_id, mission_id))
        if cursor.fetchone() is None:
            raise HTTPException(409, "Workspace data source selection changed; reload before saving")
        if (_selected(cursor, workspace_id)["source_ids"] != selection.expected_source_ids
                or _revision(cursor) != int(selection.expected_revision)):
            raise HTTPException(409, "Workspace data source selection changed; reload before saving")
        if not set(selection.source_ids).issubset(locked_source_ids):
            raise HTTPException(422, "One or more data sources do not exist")
        cursor.execute("DELETE FROM hunt_workspace_data_sources WHERE workspace_link_id = %s", (workspace_id,))
        if selection.source_ids:
            cursor.execute("""
                INSERT INTO hunt_workspace_data_sources (workspace_link_id, source_id)
                SELECT %s, unnest(%s::integer[])
            """, (workspace_id, selection.source_ids))
        result = _selected(cursor, workspace_id)
        result["revision"] = str(_revision(cursor))
        return result


def build_hunt_source_router(db, require_auth):
    """Prepare routes for a future main.py registration; never auto-mount."""
    router = APIRouter(prefix="/api/missions")

    @router.get("/{mission_id}/data-sources")
    def read_settings(mission_id: int, user=Depends(require_auth)):
        return get_settings(db, mission_id, user.analyst_id)

    @router.put("/{mission_id}/data-sources")
    def update_settings(mission_id: int, body: HuntSourceSelection, user=Depends(require_auth)):
        return replace_selection(db, mission_id, user.analyst_id, body)

    return router

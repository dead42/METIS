"""Mission workspace storage and member-scoped API."""

from contextlib import contextmanager
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg2.extras import RealDictCursor
from pydantic import BaseModel, Field


STRIP_TEMPLATE = "NOT (COALESCE(tags, '[]'::jsonb) ? '_template')"
RESOURCES = {
    "investigations": ("investigations", "investigation_id", "title", "TRUE"),
    "hunts": ("hunt_operations", "hunt_id", "title", STRIP_TEMPLATE),
    "assets": ("ipam_entries", "asset_id", "COALESCE(NULLIF(system_name, ''), network)", "TRUE"),
}
Resource = Literal["investigations", "hunts", "assets"]


def work_list_scope(cursor, kind, alias, mission_id, analyst_id, global_only):
    if mission_id is None:
        return (f"{alias}.origin_mission_id IS NULL", []) if global_only else ("TRUE", [])
    mission = get_mission(cursor, mission_id, analyst_id)
    _, key, _, _ = RESOURCES[kind]
    linked = f"""EXISTS (
        SELECT 1 FROM mission_{kind} link
        WHERE link.mission_id = %s AND link.{key} = {alias}.id
    )"""
    if mission["visibility"] == "restricted":
        return linked, [mission_id]
    return f"({alias}.origin_mission_id = %s OR {linked})", [mission_id, mission_id]


def install_mission_schema(cursor):
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS missions (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL CHECK (length(trim(name)) BETWEEN 1 AND 160),
            description TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL CHECK (kind IN ('threat_hunt', 'incident_operation')),
            visibility TEXT NOT NULL CHECK (visibility IN ('shared', 'restricted')),
            owner_id INTEGER NOT NULL REFERENCES analyst_profiles(id) ON DELETE RESTRICT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            archived_at TIMESTAMPTZ
        );
        CREATE TABLE IF NOT EXISTS mission_members (
            id SERIAL PRIMARY KEY,
            mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
            analyst_id INTEGER NOT NULL REFERENCES analyst_profiles(id) ON DELETE CASCADE,
            UNIQUE (mission_id, analyst_id)
        );
        CREATE INDEX IF NOT EXISTS idx_mission_members_analyst ON mission_members (analyst_id, mission_id);
        ALTER TABLE investigations ADD COLUMN IF NOT EXISTS origin_mission_id
            INTEGER REFERENCES missions(id) ON DELETE RESTRICT;
        ALTER TABLE hunt_operations ADD COLUMN IF NOT EXISTS origin_mission_id
            INTEGER REFERENCES missions(id) ON DELETE RESTRICT;
        CREATE INDEX IF NOT EXISTS idx_investigations_mission ON investigations (origin_mission_id, id);
        CREATE INDEX IF NOT EXISTS idx_hunts_mission ON hunt_operations (origin_mission_id, id);
        CREATE TABLE IF NOT EXISTS mission_observations (
            id SERIAL PRIMARY KEY,
            mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE RESTRICT,
            asset_id INTEGER REFERENCES ipam_entries(id) ON DELETE SET NULL,
            asset_label TEXT NOT NULL,
            note TEXT NOT NULL,
            recorded_by INTEGER REFERENCES analyst_profiles(id) ON DELETE SET NULL,
            recorded_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE INDEX IF NOT EXISTS idx_mission_observations_mission ON mission_observations (mission_id, id);
        CREATE OR REPLACE FUNCTION prevent_restricted_mission_origin() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.origin_mission_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM missions WHERE id = NEW.origin_mission_id AND visibility = 'shared'
            ) THEN
                RAISE EXCEPTION 'Native records require a shared mission origin';
            END IF;
            RETURN NEW;
        END;
        $$;
        CREATE OR REPLACE TRIGGER check_investigation_mission_origin
            BEFORE INSERT OR UPDATE OF origin_mission_id ON investigations
            FOR EACH ROW EXECUTE FUNCTION prevent_restricted_mission_origin();
        CREATE OR REPLACE TRIGGER check_hunt_mission_origin
            BEFORE INSERT OR UPDATE OF origin_mission_id ON hunt_operations
            FOR EACH ROW EXECUTE FUNCTION prevent_restricted_mission_origin();
    """)
    for kind, (table, key, _, _) in RESOURCES.items():
        cursor.execute(f"""
            CREATE TABLE IF NOT EXISTS mission_{kind} (
                id SERIAL PRIMARY KEY,
                mission_id INTEGER NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
                {key} INTEGER NOT NULL REFERENCES {table}(id) ON DELETE CASCADE,
                UNIQUE (mission_id, {key})
            )
        """)


class MissionCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    description: str = Field(default="", max_length=8000)
    kind: Literal["threat_hunt", "incident_operation"]
    visibility: Literal["shared", "restricted"] = "shared"


class MissionObservation(BaseModel):
    asset_id: int = Field(gt=0)
    note: str = Field(min_length=1, max_length=8000)


class HuntWorkspace(BaseModel):
    hunt_id: int = Field(gt=0)
    mission_id: int = Field(gt=0)


@contextmanager
def mission_transaction(db):
    conn = db.get_connection()
    try:
        with conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cursor:
                yield cursor
    finally:
        db.return_connection(conn)


def lock_workspace_hunts(cursor, mission_id, extra_hunt_ids=()):
    """Lock hunt authorization sources before the mission, in stable order."""
    cursor.execute("""
        SELECT h.id FROM hunt_operations h
        WHERE h.id IN (
            SELECT hunt_id FROM mission_hunts WHERE mission_id = %s AND is_workspace
        ) OR h.id = ANY(%s)
        ORDER BY h.id FOR SHARE OF h
    """, (mission_id, list(extra_hunt_ids)))
    cursor.fetchall()


def get_mission(cursor, mission_id, analyst_id, *, write=False, owner=False):
    if write or owner:
        lock_workspace_hunts(cursor, mission_id)
    cursor.execute(f"""
        SELECT m.*, (
            SELECT hunt_id FROM mission_hunts WHERE mission_id = m.id AND is_workspace
        ) AS workspace_hunt_id FROM missions m WHERE m.id = %s
        {"FOR UPDATE OF m" if write or owner else "FOR SHARE OF m"}
    """, (mission_id,))
    result = cursor.fetchone()
    if result:
        result["can_edit"] = result["owner_id"] == analyst_id or is_member(cursor, mission_id, analyst_id)
    if not result or (result["visibility"] == "restricted" and not result["can_edit"]):
        raise HTTPException(404, "Mission not found")
    if owner and result["owner_id"] != analyst_id:
        raise HTTPException(403, "Only the mission owner can perform this action")
    if write and not result["can_edit"]:
        raise HTTPException(403, "Mission membership is required to make changes")
    if write and result["archived_at"]:
        raise HTTPException(409, "Archived missions are read-only")
    return result


def is_member(cursor, mission_id, analyst_id):
    # Check after taking the mission lock so a concurrent revocation is visible.
    cursor.execute(f"""
        SELECT 1 FROM missions m WHERE m.id = %s AND (
            EXISTS (SELECT 1 FROM mission_members WHERE mission_id = m.id AND analyst_id = %s)
            OR {hunt_workspace_editor_sql("m")}
        )
    """, (mission_id, analyst_id, analyst_id, analyst_id))
    return cursor.fetchone() is not None


def hunt_workspace_editor_sql(alias):
    # Shared dedicated workspaces only. Never widen restricted/legacy access.
    return f"""({alias}.visibility = 'shared' AND EXISTS (
        SELECT 1 FROM mission_hunts workspace
        JOIN hunt_operations h ON h.id = workspace.hunt_id
        WHERE workspace.mission_id = {alias}.id AND workspace.is_workspace
          AND (h.created_by = %s OR EXISTS (
              SELECT 1 FROM hunt_team_members team
              WHERE team.hunt_id = h.id AND team.analyst_id = %s
          ))
    ))"""


def require_shared_origin(cursor, mission_id, analyst_id):
    """Validate in the same transaction as creation of a legacy record."""
    lock_workspace_hunts(cursor, mission_id)
    cursor.execute("""
        SELECT m.visibility, m.archived_at, m.owner_id FROM missions m WHERE m.id = %s FOR SHARE OF m
    """, (mission_id,))
    row = cursor.fetchone()
    if not row:
        raise HTTPException(404, "Mission not found")
    visibility, archived_at, owner_id = (
        (row["visibility"], row["archived_at"], row["owner_id"]) if isinstance(row, dict) else row
    )
    can_edit = owner_id == analyst_id or is_member(cursor, mission_id, analyst_id)
    if visibility == "restricted" and not can_edit:
        raise HTTPException(404, "Mission not found")
    if not can_edit:
        raise HTTPException(403, "Mission membership is required to create records")
    if visibility != "shared" or archived_at:
        raise HTTPException(409, "Native records can only be created in active shared missions")


def resolve_hunt_workspace(cursor, hunt_id, analyst_id):
    """Resolve under the hunt lock; caller commits creation and association together.

    Hunt reads are authenticated, not team-scoped. This does not grant hunt write
    access, copy team membership, or adopt any existing origin/reference mission.
    Shared workspace editing additionally follows live Hunt Ops membership.
    """
    cursor.execute(f"""
        SELECT h.id, h.title FROM hunt_operations h
        WHERE h.id = %s AND {STRIP_TEMPLATE} FOR UPDATE OF h
    """, (hunt_id,))
    hunt = cursor.fetchone()
    if hunt is None:
        raise HTTPException(404, "Hunt operation not found")
    cursor.execute("""
        SELECT mission_id FROM mission_hunts WHERE hunt_id = %s AND is_workspace
    """, (hunt_id,))
    association = cursor.fetchone()
    if association:
        # Do not expose even the identifier of a restricted workspace to outsiders.
        get_mission(cursor, association["mission_id"], analyst_id)
        return {"hunt_id": hunt_id, "mission_id": association["mission_id"]}
    # The lock may have waited for an ownership transfer. Read the owner in a
    # fresh READ COMMITTED statement, not from the pre-wait join snapshot.
    cursor.execute("""
        SELECT owner.id AS workspace_owner_id FROM hunt_operations h
        LEFT JOIN analyst_profiles owner ON owner.id = h.created_by WHERE h.id = %s
    """, (hunt_id,))
    owner = cursor.fetchone()
    if not owner or owner["workspace_owner_id"] is None:
        raise HTTPException(409, "Hunt creator must be restored before creating its workspace")
    name = (hunt["title"] or "").strip()[:160] or f"Hunt #{hunt_id}"
    cursor.execute("""
        INSERT INTO missions (name, kind, visibility, owner_id)
        VALUES (%s, 'threat_hunt', 'shared', %s) RETURNING id
    """, (name, owner["workspace_owner_id"]))
    mission_id = cursor.fetchone()["id"]
    cursor.execute("""
        INSERT INTO mission_hunts (mission_id, hunt_id, is_workspace)
        VALUES (%s, %s, TRUE)
    """, (mission_id, hunt_id))
    return {"hunt_id": hunt_id, "mission_id": mission_id}


def build_mission_router(db, require_auth):
    router = APIRouter(prefix="/api/missions")

    @router.post("/hunts/{hunt_id}/workspace", response_model=HuntWorkspace)
    def hunt_workspace(hunt_id: int, user=Depends(require_auth)):
        if hunt_id <= 0:
            raise HTTPException(422, "Hunt id must be positive")
        with mission_transaction(db) as cursor:
            return resolve_hunt_workspace(cursor, hunt_id, user.analyst_id)

    @router.get("")
    def list_missions(user=Depends(require_auth)):
        with mission_transaction(db) as cursor:
            cursor.execute(f"""
                SELECT m.*, (
                    SELECT hunt_id FROM mission_hunts WHERE mission_id = m.id AND is_workspace
                ) AS workspace_hunt_id,
                (m.owner_id = %s OR member.analyst_id IS NOT NULL
                             OR {hunt_workspace_editor_sql("m")}) AS can_edit
                FROM missions m LEFT JOIN mission_members member
                    ON member.mission_id = m.id AND member.analyst_id = %s
                WHERE m.visibility = 'shared' OR m.owner_id = %s OR member.analyst_id IS NOT NULL
                ORDER BY m.archived_at IS NOT NULL, m.created_at DESC, m.id DESC
            """, (user.analyst_id,) * 5)
            return cursor.fetchall()

    @router.post("", status_code=201)
    def create_mission(body: MissionCreate, user=Depends(require_auth)):
        if not body.name.strip():
            raise HTTPException(422, "Mission name is required")
        with mission_transaction(db) as cursor:
            cursor.execute("""
                INSERT INTO missions (name, description, kind, visibility, owner_id)
                VALUES (%s, %s, %s, %s, %s) RETURNING *
            """, (body.name.strip(), body.description, body.kind, body.visibility, user.analyst_id))
            return cursor.fetchone()

    @router.get("/references/{kind}")
    def search_references(kind: Resource, q: str = Query(min_length=2, max_length=160), user=Depends(require_auth)):
        if len(q.strip()) < 2:
            raise HTTPException(422, "Enter at least two characters to search")
        table, _, label, eligible = RESOURCES[kind]
        origin_column = "NULL::text" if kind == "assets" else """(
            SELECT name FROM missions WHERE id = resource.origin_mission_id AND visibility = 'shared'
        )"""
        with mission_transaction(db) as cursor:
            cursor.execute(f"""
                SELECT id, {label} AS label, {origin_column} AS origin_name FROM {table} resource
                WHERE {eligible} AND {label} ILIKE %s ORDER BY id DESC LIMIT 25
            """, (f"%{q.strip()}%",))
            return cursor.fetchall()

    @router.get("/{mission_id}")
    def mission_detail(mission_id: int, user=Depends(require_auth)):
        with mission_transaction(db) as cursor:
            mission = get_mission(cursor, mission_id, user.analyst_id)
            for kind, (table, key, label, eligible) in RESOURCES.items():
                origin = "FALSE" if kind == "assets" or mission["visibility"] == "restricted" else "origin_mission_id = %s"
                origin_params = () if origin == "FALSE" else (mission_id,)
                asset_fields = ", network, system_name, device_type" if kind == "assets" else ""
                cursor.execute(f"""
                    SELECT id, {label} AS label, COALESCE({origin}, FALSE) AS created_here
                    {asset_fields}
                    FROM {table} AS resource WHERE {eligible} AND (
                        {origin} OR EXISTS (
                            SELECT 1 FROM mission_{kind} link WHERE link.mission_id = %s
                            AND link.{key} = resource.id
                        )
                    ) ORDER BY id DESC
                """, (*origin_params, *origin_params, mission_id))
                mission[kind] = cursor.fetchall()
            cursor.execute("""
                SELECT * FROM mission_observations WHERE mission_id = %s ORDER BY id DESC
            """, (mission_id,))
            mission["observations"] = cursor.fetchall()
            if mission["owner_id"] == user.analyst_id:
                cursor.execute("SELECT analyst_id FROM mission_members WHERE mission_id = %s", (mission_id,))
                mission["member_ids"] = [row["analyst_id"] for row in cursor.fetchall()]
            return mission

    @router.put("/{mission_id}/members/{analyst_id}")
    def add_member(mission_id: int, analyst_id: int, user=Depends(require_auth)):
        with mission_transaction(db) as cursor:
            mission = get_mission(cursor, mission_id, user.analyst_id, owner=True)
            if analyst_id == mission["owner_id"]:
                raise HTTPException(409, "The owner is already a member")
            cursor.execute("""
                INSERT INTO mission_members (mission_id, analyst_id)
                SELECT %s, id FROM analyst_profiles WHERE id = %s
                ON CONFLICT DO NOTHING
            """, (mission_id, analyst_id))
            if not cursor.rowcount:
                cursor.execute("SELECT 1 FROM analyst_profiles WHERE id = %s", (analyst_id,))
                if cursor.fetchone() is None:
                    raise HTTPException(404, "Analyst not found")
            return {"ok": True}

    @router.delete("/{mission_id}/members/{analyst_id}")
    def remove_member(mission_id: int, analyst_id: int, user=Depends(require_auth)):
        with mission_transaction(db) as cursor:
            get_mission(cursor, mission_id, user.analyst_id, owner=True)
            cursor.execute("DELETE FROM mission_members WHERE mission_id = %s AND analyst_id = %s", (mission_id, analyst_id))
            return {"ok": True}

    @router.put("/{mission_id}/archive")
    def archive_mission(mission_id: int, user=Depends(require_auth)):
        with mission_transaction(db) as cursor:
            get_mission(cursor, mission_id, user.analyst_id, owner=True)
            cursor.execute("UPDATE missions SET archived_at = COALESCE(archived_at, CURRENT_TIMESTAMP) WHERE id = %s", (mission_id,))
            return {"ok": True}

    @router.put("/{mission_id}/references/{kind}/{resource_id}")
    def link_reference(mission_id: int, kind: Resource, resource_id: int, user=Depends(require_auth)):
        table, key, _, eligible = RESOURCES[kind]
        with mission_transaction(db) as cursor:
            if kind == "hunts":
                # Lock both hunt rows before the mission, even for cross-links.
                lock_workspace_hunts(cursor, mission_id, (resource_id,))
            get_mission(cursor, mission_id, user.analyst_id, write=True)
            cursor.execute(f"SELECT id FROM {table} WHERE id = %s AND {eligible} FOR KEY SHARE", (resource_id,))
            if cursor.fetchone() is None:
                raise HTTPException(404, "Record not found")
            cursor.execute(f"""
                INSERT INTO mission_{kind} (mission_id, {key}) VALUES (%s, %s) ON CONFLICT DO NOTHING
            """, (mission_id, resource_id))
            return {"ok": True}

    @router.delete("/{mission_id}/references/{kind}/{resource_id}")
    def unlink_reference(mission_id: int, kind: Resource, resource_id: int, user=Depends(require_auth)):
        _, key, _, _ = RESOURCES[kind]
        with mission_transaction(db) as cursor:
            get_mission(cursor, mission_id, user.analyst_id, write=True)
            if kind == "hunts":
                cursor.execute("""
                    SELECT 1 FROM mission_hunts
                    WHERE mission_id = %s AND hunt_id = %s AND is_workspace
                """, (mission_id, resource_id))
                if cursor.fetchone():
                    raise HTTPException(409, "A hunt workspace association cannot be unlinked")
            cursor.execute(f"DELETE FROM mission_{kind} WHERE mission_id = %s AND {key} = %s", (mission_id, resource_id))
            return {"ok": True}

    @router.post("/{mission_id}/observations", status_code=201)
    def add_observation(mission_id: int, body: MissionObservation, user=Depends(require_auth)):
        if not body.note.strip():
            raise HTTPException(422, "Observation text is required")
        with mission_transaction(db) as cursor:
            get_mission(cursor, mission_id, user.analyst_id, write=True)
            cursor.execute("""
                INSERT INTO mission_observations (mission_id, asset_id, asset_label, note, recorded_by)
                SELECT %s, a.id, concat_ws(' / ', NULLIF(a.system_name, ''), a.network), %s, %s
                FROM ipam_entries a JOIN mission_assets l ON l.asset_id = a.id
                WHERE l.mission_id = %s AND a.id = %s RETURNING *
            """, (mission_id, body.note.strip(), user.analyst_id, mission_id, body.asset_id))
            result = cursor.fetchone()
            if result is None:
                raise HTTPException(404, "Link the asset before recording an observation")
            return result

    return router

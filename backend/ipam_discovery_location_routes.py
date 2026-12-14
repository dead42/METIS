"""Administrative source/subnet to IPAM location mappings."""
import ipaddress
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator
from psycopg2 import errors
from psycopg2.extras import Json, RealDictCursor
from ipam_discovery_mapping_lock import LOCK_CLASS, LOCK_MAPPING

logger = logging.getLogger(__name__)


def _lock_mapping_change(cur):
    cur.execute("SELECT pg_try_advisory_xact_lock(%s, %s) AS locked", (LOCK_CLASS, LOCK_MAPPING))
    if not cur.fetchone()["locked"]:
        raise HTTPException(409, "Passive discovery is using location mappings; retry the change")


class DiscoveryLocationMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")
    data_source_id: StrictInt = Field(gt=0)
    subnet: str
    network_location: str = Field(min_length=1, max_length=200)

    @field_validator("subnet")
    @classmethod
    def valid_subnet(cls, value):
        try:
            if "/" not in value:
                raise ValueError("CIDR prefix required")
            return str(ipaddress.ip_network(value.strip(), strict=True))
        except ValueError as exc:
            raise ValueError("A valid network CIDR is required") from exc

    @field_validator("network_location", mode="before")
    @classmethod
    def trim_location(cls, value):
        return value.strip() if isinstance(value, str) else value


def build_discovery_location_router(db, require_admin):
    router = APIRouter(prefix="/api/admin/ipam/discovery-location-mappings")

    @router.get("")
    def list_mappings(session=Depends(require_admin)):
        return {"mappings": db.get_discovery_location_mappings()}

    @router.post("")
    def create_mapping(body: DiscoveryLocationMapping, session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                _lock_mapping_change(cur)
                cur.execute("SELECT source_type FROM external_data_sources WHERE id = %s FOR SHARE", (body.data_source_id,))
                source = cur.fetchone()
                if not source or source["source_type"] != "elasticsearch":
                    raise HTTPException(422, "An Elasticsearch data source is required")
                cur.execute("SELECT id FROM ipam_locations WHERE name = %s", (body.network_location,))
                if not cur.fetchone():
                    raise HTTPException(422, "Network location does not exist")
                cur.execute("""INSERT INTO ipam_discovery_location_mappings
                    (data_source_id, subnet, network_location) VALUES (%s, %s, %s)
                    RETURNING id, data_source_id, subnet::text AS subnet, network_location""",
                    (body.data_source_id, body.subnet, body.network_location))
                row = dict(cur.fetchone())
                cur.execute("""INSERT INTO audit_log
                    (action, category, actor_id, actor_name, actor_email, details)
                    VALUES ('create_ipam_discovery_location_mapping', 'admin', %s, %s, %s, %s)""",
                    (session.analyst_id, session.analyst_name, session.email, Json(row)))
            conn.commit()
            return row
        except HTTPException:
            if conn:
                conn.rollback()
            raise
        except errors.UniqueViolation:
            if conn:
                conn.rollback()
            raise HTTPException(409, "Mapping already exists")
        except Exception:
            if conn:
                conn.rollback()
            logger.exception("Could not create discovery location mapping")
            raise HTTPException(500, "Could not create discovery location mapping")
        finally:
            if conn:
                db.return_connection(conn)

    @router.delete("/{mapping_id}")
    def delete_mapping(mapping_id: int, session=Depends(require_admin)):
        conn = None
        try:
            conn = db.get_connection()
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                _lock_mapping_change(cur)
                cur.execute("""DELETE FROM ipam_discovery_location_mappings WHERE id = %s
                    RETURNING id, data_source_id, subnet::text AS subnet, network_location""", (mapping_id,))
                row = cur.fetchone()
                if not row:
                    raise HTTPException(404, "Mapping not found")
                cur.execute("""INSERT INTO audit_log
                    (action, category, actor_id, actor_name, actor_email, details)
                    VALUES ('delete_ipam_discovery_location_mapping', 'admin', %s, %s, %s, %s)""",
                    (session.analyst_id, session.analyst_name, session.email, Json(dict(row))))
            conn.commit()
            return {"deleted": True}
        except HTTPException:
            if conn:
                conn.rollback()
            raise
        except Exception:
            if conn:
                conn.rollback()
            logger.exception("Could not delete discovery location mapping")
            raise HTTPException(500, "Could not delete discovery location mapping")
        finally:
            if conn:
                db.return_connection(conn)

    return router

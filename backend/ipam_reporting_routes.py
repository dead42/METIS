"""Read-only IPAM reporting endpoints: inventory statistics and audit history.

First slice of the IPAM API moved out of ``main.py``. Routes, payloads and
status codes are unchanged; ``main.py`` mounts this router where the endpoints
used to be defined so route-matching order is preserved.
"""

import logging
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException

logger = logging.getLogger(__name__)


def _iso(rows, field):
    for row in rows:
        if isinstance(row.get(field), datetime):
            row[field] = row[field].isoformat()
    return rows


def build_ipam_reporting_router(db, require_auth):
    router = APIRouter(prefix="/api/ipam", dependencies=[Depends(require_auth)])

    @router.get("/stats")
    async def get_ipam_stats():
        """Return aggregated IPAM statistics."""
        try:
            stats = db.get_ipam_stats()
            _iso([stats], 'last_import')
            return stats
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to get IPAM stats: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @router.get("/import-history")
    async def get_ipam_import_history(limit: int = 50):
        """Return recent IPAM import audit log entries."""
        try:
            return {'history': _iso(db.get_ipam_import_log(limit=limit), 'imported_at')}
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to get IPAM import history: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    @router.get("/{entry_id}/history")
    async def get_ipam_entry_history(entry_id: int):
        """Return the recent audit trail for one IPAM entry."""
        try:
            if not db.get_ipam_entry(entry_id):
                raise HTTPException(status_code=404, detail="IPAM entry not found")
            history = _iso(db.get_ipam_entry_history(entry_id, limit=50), 'created_at')
            return {"entry_id": entry_id, "history": history}
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Failed to get IPAM entry history for {entry_id}: {e}")
            raise HTTPException(status_code=500, detail=str(e))

    return router

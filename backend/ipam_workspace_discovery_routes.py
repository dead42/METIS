"""Unmounted routes for explicitly scoped workspace scan and discovery services."""

import asyncio
import logging
from typing import Annotated, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, ConfigDict, Field, StrictInt, field_validator

from ipam_workspace_passive import collect_workspace_passive, get_workspace_passive_run, list_workspace_passive_runs
from ipam_workspace_scan import collect_workspace_scan_target, create_workspace_scan, get_workspace_scan, list_workspace_scans

logger = logging.getLogger(__name__)

MissionID = Annotated[int, Path(gt=0, le=2147483647)]
RecordID = Annotated[int, Path(gt=0, le=9223372036854775807)]
EntryID = Annotated[StrictInt, Field(gt=0, le=2147483647)]
Port = Annotated[StrictInt, Field(ge=1, le=65535)]


class WorkspaceScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entry_ids: List[EntryID] = Field(min_length=1, max_length=100)
    ports: List[Port] = Field(min_length=1, max_length=16)

    @field_validator("entry_ids", "ports")
    @classmethod
    def distinct_values(cls, values):
        if len(set(values)) != len(values):
            raise ValueError("Duplicate values are not allowed")
        return values


class WorkspaceScanCollect(BaseModel):
    model_config = ConfigDict(extra="forbid")

    timeout: Annotated[float, Field(strict=True, ge=0.1, le=3, allow_inf_nan=False)] = 1.0


class WorkspacePassiveCollect(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_id: EntryID
    scope_entry_ids: List[EntryID] = Field(min_length=1, max_length=100)
    time_range: Literal["1h", "3h", "6h", "12h", "1d", "3d", "7d", "14d",
                        "30d", "24h", "48h", "72h"] = "7d"

    @field_validator("scope_entry_ids")
    @classmethod
    def distinct_entries(cls, values):
        if len(set(values)) != len(values):
            raise ValueError("Duplicate scope entries are not allowed")
        return values


def build_ipam_workspace_discovery_router(db, ds_manager, require_auth,
                                          require_discovery_permission):
    """Construct routes; the application must explicitly mount the router."""
    router = APIRouter(prefix="/api/ipam/workspaces/{mission_id}")

    def actor(user):
        return {"id": user.analyst_id, "name": user.analyst_name, "email": user.email}

    @router.post("/scans")
    def create_scan(mission_id: MissionID, body: WorkspaceScanCreate, user=Depends(require_auth)):
        require_discovery_permission(user, "ipam_discovery_scan")
        try:
            job_id = create_workspace_scan(db, mission_id, actor(user), body.entry_ids, body.ports)
            if type(job_id) is not int or job_id <= 0:
                raise RuntimeError("Scan job was not created")
            return {"mission_id": mission_id, "job_id": job_id, "status": "queued"}
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except Exception as exc:
            logger.error("Workspace scan creation failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to create workspace scan") from exc

    @router.post("/scans/{job_id}/targets/{target_id}/collect")
    def collect_scan(mission_id: MissionID, job_id: RecordID, target_id: RecordID,
                     body: WorkspaceScanCollect, user=Depends(require_auth)):
        require_discovery_permission(user, "ipam_discovery_scan")
        try:
            evidence = collect_workspace_scan_target(db, mission_id, job_id, target_id,
                                                     actor(user), timeout=body.timeout)
            if not isinstance(evidence, dict):
                raise RuntimeError("Scan evidence was not persisted")
            return {"mission_id": mission_id, "job_id": job_id,
                    "target_id": target_id, "evidence": evidence}
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Workspace scan collection failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to collect workspace scan target") from exc

    @router.get("/scans/{job_id}")
    def read_scan(mission_id: MissionID, job_id: RecordID, user=Depends(require_auth)):
        try:
            job = get_workspace_scan(db, mission_id, job_id, user.analyst_id)
            if job is None:
                raise HTTPException(404, "Workspace scan job not found")
            return job
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Workspace scan read failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to read workspace scan") from exc

    @router.get("/scans")
    def list_scans(mission_id: MissionID, limit: Annotated[int, Query(ge=1, le=100)] = 25,
                   before_id: Annotated[Optional[int], Query(gt=0, le=9223372036854775807)] = None,
                   user=Depends(require_auth)):
        try:
            return list_workspace_scans(db, mission_id, user.analyst_id, limit=limit, before_id=before_id)
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Workspace scan list failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to list workspace scans") from exc

    @router.post("/discovery/runs")
    async def collect_passive(mission_id: MissionID, body: WorkspacePassiveCollect,
                              user=Depends(require_auth)):
        require_discovery_permission(user, "ipam_discovery_scan")
        try:
            result = await collect_workspace_passive(db, ds_manager, mission_id, actor(user),
                                                     body.source_id, body.scope_entry_ids,
                                                     time_range=body.time_range)
            if (not isinstance(result, dict) or type(result.get("run_id")) is not int
                    or result["run_id"] <= 0 or result.get("mission_id") != mission_id
                    or result.get("source_id") != body.source_id):
                raise RuntimeError("Discovery run was not persisted")
            return result
        except HTTPException:
            raise
        except asyncio.TimeoutError as exc:
            raise HTTPException(504, "Workspace discovery timed out") from exc
        except ValueError as exc:
            raise HTTPException(422, "Invalid workspace discovery scope or observation") from exc
        except Exception as exc:
            logger.error("Workspace passive discovery failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to collect workspace discovery") from exc

    @router.get("/discovery/runs/{run_id}")
    def read_passive(mission_id: MissionID, run_id: RecordID, user=Depends(require_auth)):
        try:
            run = get_workspace_passive_run(db, mission_id, run_id, user.analyst_id)
            if run is None:
                raise HTTPException(404, "Workspace discovery run not found")
            return run
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Workspace passive discovery read failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to read workspace discovery") from exc

    @router.get("/discovery/runs")
    def list_passive(mission_id: MissionID, limit: Annotated[int, Query(ge=1, le=100)] = 25,
                     before_id: Annotated[Optional[int], Query(gt=0, le=9223372036854775807)] = None,
                     user=Depends(require_auth)):
        try:
            return list_workspace_passive_runs(db, mission_id, user.analyst_id, limit=limit, before_id=before_id)
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Workspace passive discovery list failed (%s)", type(exc).__name__)
            raise HTTPException(500, "Unable to list workspace discovery runs") from exc

    return router

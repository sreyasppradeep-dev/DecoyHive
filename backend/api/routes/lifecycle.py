from __future__ import annotations

import os
import subprocess
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from backend.orchestrator import (
    deploy_decoy,
    get_lifecycle_status,
    start_ids,
    stop_decoy,
    stop_ids,
)

router = APIRouter(prefix="/lifecycle", tags=["Lifecycle"])


def _require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("DECOYHIVE_API_KEY")
    if expected and x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


class DeployRequest(BaseModel):
    mode: Literal["auto", "docker", "vagrant"] = "auto"
    profile_id: str = "config"
    execute: bool = Field(
        default=True,
        description="When true, builds/starts the decoy container or Vagrant VM; when false, generates manifests only.",
    )
    with_ids: bool = False
    interface: str | None = None


class StopRequest(BaseModel):
    mode: Literal["all", "docker", "vagrant"] = "all"
    with_ids: bool = False


class IdsStartRequest(BaseModel):
    interface: str | None = None
    execute: bool = True


@router.get("/status")
def lifecycle_status() -> dict[str, Any]:
    """Return host OS capabilities and runtime state for observability, decoys, and IDS."""
    return get_lifecycle_status()


@router.post("/deploy", dependencies=[Depends(_require_api_key)])
def lifecycle_deploy(payload: DeployRequest | None = None) -> dict[str, Any]:
    """Generate and optionally deploy a Docker or Vagrant honeypot (and optionally Snort IDS)."""
    req = payload or DeployRequest()
    try:
        decoy_res = deploy_decoy(mode=req.mode, profile_id=req.profile_id, execute=req.execute)
        ids_res = start_ids(interface=req.interface, execute=req.execute) if req.with_ids else None
        return {"message": "Decoy deployment processed", "decoy": decoy_res, "ids": ids_res}
    except (ValueError, subprocess.CalledProcessError) as e:
        detail = e.stderr.strip() if isinstance(e, subprocess.CalledProcessError) and e.stderr else str(e)
        raise HTTPException(status_code=400, detail=detail) from e


@router.post("/stop", dependencies=[Depends(_require_api_key)])
def lifecycle_stop(payload: StopRequest | None = None) -> dict[str, Any]:
    """Stop running Docker and/or Vagrant honeypot deployments."""
    req = payload or StopRequest()
    try:
        decoy_res = stop_decoy(mode=req.mode)
        ids_res = stop_ids() if req.with_ids else None
        return {"message": "Stop command completed", **decoy_res, "ids": ids_res}
    except subprocess.CalledProcessError as e:
        detail = e.stderr.strip() if e.stderr else str(e)
        raise HTTPException(status_code=400, detail=detail) from e


@router.post("/ids/start", dependencies=[Depends(_require_api_key)])
def lifecycle_ids_start(payload: IdsStartRequest | None = None) -> dict[str, Any]:
    """Generate Snort configuration and start the Snort IDS container."""
    req = payload or IdsStartRequest()
    try:
        return {"message": "Snort IDS processed", **start_ids(interface=req.interface, execute=req.execute)}
    except (ValueError, subprocess.CalledProcessError) as e:
        detail = e.stderr.strip() if isinstance(e, subprocess.CalledProcessError) and e.stderr else str(e)
        raise HTTPException(status_code=400, detail=detail) from e


@router.post("/ids/stop", dependencies=[Depends(_require_api_key)])
def lifecycle_ids_stop() -> dict[str, Any]:
    """Stop the Snort IDS container."""
    try:
        return {"message": "Snort IDS stop processed", **stop_ids()}
    except subprocess.CalledProcessError as e:
        detail = e.stderr.strip() if e.stderr else str(e)
        raise HTTPException(status_code=400, detail=detail) from e

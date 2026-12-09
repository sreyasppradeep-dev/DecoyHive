from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.analyzer.__main__ import (
    delete_profile,
    list_profiles,
    load_profile,
    save_config,
)

router = APIRouter(tags=["Analyze"])


class AnalyzeRequest(BaseModel):
    profile_id: str | None = Field(
        default=None,
        description="Optional named profile ID to store alongside config.json",
    )
    enable_service_monitoring: bool | None = None
    enable_network_monitoring: bool | None = None
    enable_user_monitoring: bool | None = None
    enable_software_monitoring: bool | None = None


@router.post("/analyze")
def run_analyze(payload: AnalyzeRequest | None = None) -> dict[str, Any]:
    """Run system analysis and save the generated configuration profile."""
    overrides: dict[str, Any] = {}
    profile_id: str | None = None
    if payload is not None:
        profile_id = payload.profile_id
        for field in (
            "enable_service_monitoring",
            "enable_network_monitoring",
            "enable_user_monitoring",
            "enable_software_monitoring",
        ):
            val = getattr(payload, field)
            if val is not None:
                overrides[field] = val

    try:
        profile = save_config(profile_id=profile_id, overrides=overrides or None)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    return {
        "message": "Analysis completed",
        "profile_id": profile_id or "config",
        "profile": profile,
    }


@router.get("/analyze/profiles")
def get_profiles() -> dict[str, Any]:
    """List saved analysis profiles."""
    return {"profiles": list_profiles()}


@router.get("/analyze/latest")
def view_latest_analysis() -> dict[str, Any]:
    """View latest analysis (config.json)."""
    try:
        return {"profile_id": "config", "profile": load_profile("config")}
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.get("/analyze/{profile_id}")
def view_analysis_by_profile(profile_id: str) -> dict[str, Any]:
    """View analysis by profile ID."""
    try:
        return {"profile_id": profile_id, "profile": load_profile(profile_id)}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e


@router.delete("/analyze/{profile_id}")
def delete_analysis_by_profile(profile_id: str) -> dict[str, Any]:
    """Delete analysis profile by ID."""
    try:
        deleted = delete_profile(profile_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e

    if not deleted:
        raise HTTPException(status_code=404, detail=f"Profile '{profile_id}' not found")
    return {"message": f"Deleted analysis for profile {profile_id}", "profile_id": profile_id}

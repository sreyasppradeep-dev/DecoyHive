from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter
from pydantic import BaseModel

from backend.analyzer.__main__ import save_settings
from backend.analyzer.utils import load_config

router = APIRouter(tags=["Settings"])


class SettingsUpdate(BaseModel):
    export_config_directory: str | None = None
    output_directory: str | None = None
    log_file: str | None = None
    logs_directory: str | None = None
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] | None = None
    enable_service_monitoring: bool | None = None
    enable_network_monitoring: bool | None = None
    enable_user_monitoring: bool | None = None
    enable_software_monitoring: bool | None = None
    default_interface: str | None = None


@router.get("/settings")
def get_settings() -> dict[str, Any]:
    """Retrieve current analyzer and IDS settings."""
    return {"settings": load_config()}


@router.put("/settings")
def update_settings(payload: SettingsUpdate) -> dict[str, Any]:
    """Update and persist analyzer and IDS settings."""
    updated = save_settings(payload.model_dump(exclude_none=True))
    return {"message": "Settings updated", "settings": updated}

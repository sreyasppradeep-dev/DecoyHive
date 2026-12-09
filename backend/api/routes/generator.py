from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from backend.analyzer.__main__ import load_profile
from backend.generator.docker_gen import DEFAULT_DOCKER_DIR, generate_docker_honeypot
from backend.generator.setup_ids import (
    DEFAULT_CONFIG_DIR,
    GENERATOR_DIR,
    generate_ids_files,
)
from backend.generator.vagrant_gen import generate_vagrantfile
from backend.telemetry import VAGRANT_GENERATIONS_TOTAL

router = APIRouter(tags=["Generator"])


class VagrantGenerateRequest(BaseModel):
    profile_id: str = Field(default="config", description="Saved profile ID to base Vagrantfile on")
    write_file: bool = Field(default=True, description="Persist Vagrantfile into backend/generator/")


class IdsGenerateRequest(BaseModel):
    interface: str = Field(..., description="Network interface name to monitor (e.g., eth0, wlan0, lo)")


def _generate_vagrant_impl(payload: VagrantGenerateRequest) -> dict[str, Any]:
    try:
        profile_data = load_profile(payload.profile_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e

    vagrantfile_content = generate_vagrantfile(json.dumps(profile_data))
    target_path = GENERATOR_DIR / "Vagrantfile"
    if payload.write_file:
        target_path.write_text(vagrantfile_content, encoding="utf-8")

    VAGRANT_GENERATIONS_TOTAL.inc()
    return {
        "message": "Vagrantfile generated",
        "profile_id": payload.profile_id,
        "path": str(target_path) if payload.write_file else None,
        "vagrantfile": vagrantfile_content,
    }


def _generate_ids_impl(payload: IdsGenerateRequest) -> dict[str, Any]:
    try:
        result = generate_ids_files(interface=payload.interface)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    return {"message": "IDS config generated", **result}


@router.post("/generate/vagrant")
@router.post("/vagrant")
def generate_vagrant_config(payload: VagrantGenerateRequest | None = None) -> dict[str, Any]:
    """Generate a Vagrantfile from an exported DecoyHive analysis profile."""
    return _generate_vagrant_impl(payload or VagrantGenerateRequest())


@router.post("/generate/ids")
@router.post("/ids/config")
def generate_ids_config(payload: IdsGenerateRequest) -> dict[str, Any]:
    """Generate Snort rules, configuration, and Docker Compose manifest."""
    return _generate_ids_impl(payload)


@router.post("/generate/docker")
def generate_docker_config(payload: VagrantGenerateRequest | None = None) -> dict[str, Any]:
    """Generate a lightweight Docker honeypot Dockerfile and compose manifest from a profile."""
    req = payload or VagrantGenerateRequest()
    try:
        profile_data = load_profile(req.profile_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e

    result = generate_docker_honeypot(json.dumps(profile_data), output_dir=DEFAULT_DOCKER_DIR)
    return {"message": "Docker honeypot config generated", "profile_id": req.profile_id, **result}


@router.get("/generate/status")
def get_generator_status() -> dict[str, Any]:
    """Return status and previews of generated Vagrant, Docker honeypot, and Snort IDS files."""
    vagrant_path = GENERATOR_DIR / "Vagrantfile"
    rules_path = DEFAULT_CONFIG_DIR / "local.rules"
    compose_path = GENERATOR_DIR / "docker-compose.yml"
    docker_honeypot_compose = DEFAULT_DOCKER_DIR / "docker-compose.honeypot.yml"

    return {
        "vagrantfile_exists": vagrant_path.exists(),
        "vagrantfile_path": str(vagrant_path),
        "vagrantfile_preview": vagrant_path.read_text(encoding="utf-8") if vagrant_path.exists() else None,
        "docker_honeypot_exists": docker_honeypot_compose.exists(),
        "docker_honeypot_path": str(docker_honeypot_compose),
        "docker_honeypot_preview": (
            docker_honeypot_compose.read_text(encoding="utf-8")
            if docker_honeypot_compose.exists()
            else None
        ),
        "snort_rules_exists": rules_path.exists(),
        "snort_rules_path": str(rules_path),
        "snort_rules_preview": rules_path.read_text(encoding="utf-8") if rules_path.exists() else None,
        "ids_compose_exists": compose_path.exists(),
        "ids_compose_path": str(compose_path),
    }

"""Cross-platform lifecycle orchestrator for DecoyHive components."""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

from backend.analyzer.__main__ import load_profile, save_config
from backend.generator.docker_gen import DEFAULT_DOCKER_DIR, generate_docker_honeypot
from backend.generator.firewall import get_firewall_driver
from backend.generator.setup_ids import (
    GENERATOR_DIR,
    generate_ids_files,
    list_interfaces_with_ips,
)
from backend.generator.vagrant_gen import generate_vagrantfile
from backend.telemetry import DEFAULT_IDS_LOG, get_logger

REPO_ROOT = Path(__file__).resolve().parents[1]
OBSERVABILITY_COMPOSE = REPO_ROOT / "docker-compose.observability.yml"
FRONTEND_DIST_DIR = REPO_ROOT / "frontend" / "Dashboard" / "dist"
logger = get_logger("decoyhive.orchestrator", log_file=DEFAULT_IDS_LOG)


def get_compose_cmd() -> list[str]:
    """Return the available Docker Compose CLI command."""
    if shutil.which("docker-compose"):
        return ["docker-compose"]
    return ["docker", "compose"]


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        err_detail = (exc.stderr or exc.stdout or "").strip()
        if err_detail:
            logger.error(f"Command failed ({' '.join(cmd)}): {err_detail}")
            print(f"[ERROR] {err_detail}", file=sys.stderr)
        raise


def ensure_profile(profile_id: str = "config") -> dict[str, Any]:
    """Return an existing profile or run system analysis to create one."""
    try:
        return load_profile(profile_id)
    except FileNotFoundError:
        return save_config(profile_id=None if profile_id == "config" else profile_id)


def resolve_decoy_mode(mode: str = "auto", profile: dict[str, Any] | None = None) -> str:
    """Resolve 'auto' decoy mode based on guest OS and installed hypervisor tools."""
    normalized = mode.lower().strip()
    if normalized in ("docker", "vagrant"):
        return normalized

    distro = str((profile or {}).get("os", {}).get("detected_distro", "")).lower()
    if distro in ("windows 10", "windows 11", "freebsd"):
        return "vagrant"
    if shutil.which("docker"):
        return "docker"
    if shutil.which("vagrant"):
        return "vagrant"
    return "docker"


def deploy_decoy(
    mode: str = "auto",
    profile_id: str = "config",
    execute: bool = True,
) -> dict[str, Any]:
    """Generate and optionally start a Docker or Vagrant decoy."""
    profile = ensure_profile(profile_id)
    chosen_mode = resolve_decoy_mode(mode, profile)
    config_json = json.dumps(profile)

    if chosen_mode == "docker":
        generated = generate_docker_honeypot(config_json, output_dir=DEFAULT_DOCKER_DIR)
        compose_file = Path(generated["files"]["docker_compose"])
        if execute:
            _run([*get_compose_cmd(), "-f", str(compose_file), "up", "-d", "--build"], cwd=DEFAULT_DOCKER_DIR)
        logger.info("Deployed Docker honeypot", extra={"extra_fields": {"mode": "docker", "execute": execute}})
        return {"mode": "docker", "executed": execute, "details": generated}

    vagrantfile = generate_vagrantfile(config_json)
    vagrant_path = GENERATOR_DIR / "Vagrantfile"
    vagrant_path.write_text(vagrantfile, encoding="utf-8")
    if execute:
        cmd = ["vagrant", "up"]
        if shutil.which("VBoxManage"):
            cmd.extend(["--provider=virtualbox"])
        _run(cmd, cwd=GENERATOR_DIR)
    logger.info("Deployed Vagrant honeypot", extra={"extra_fields": {"mode": "vagrant", "execute": execute}})
    return {
        "mode": "vagrant",
        "executed": execute,
        "details": {"vagrantfile_path": str(vagrant_path), "vagrantfile": vagrantfile},
    }


def stop_decoy(mode: str = "all") -> dict[str, Any]:
    """Stop running Docker and/or Vagrant decoys."""
    stopped: list[str] = []
    docker_compose = DEFAULT_DOCKER_DIR / "docker-compose.honeypot.yml"
    if mode in ("all", "docker") and docker_compose.exists() and shutil.which("docker"):
        _run([*get_compose_cmd(), "-f", str(docker_compose), "down"], cwd=DEFAULT_DOCKER_DIR)
        stopped.append("docker")

    vagrant_file = GENERATOR_DIR / "Vagrantfile"
    if mode in ("all", "vagrant") and vagrant_file.exists() and shutil.which("vagrant"):
        _run(["vagrant", "halt"], cwd=GENERATOR_DIR)
        stopped.append("vagrant")

    return {"stopped": stopped}


def start_ids(interface: str | None = None, execute: bool = True) -> dict[str, Any]:
    """Generate Snort IDS configuration and optionally start the Snort container."""
    iface = interface
    if not iface:
        candidates = [i for i in list_interfaces_with_ips() if i["has_ipv4"] and i["name"] != "lo"]
        if not candidates:
            candidates = [i for i in list_interfaces_with_ips() if i["has_ipv4"]]
        if not candidates:
            raise ValueError("No network interface with an IPv4 address found")
        iface = candidates[0]["name"]

    result = generate_ids_files(interface=iface)
    if execute:
        _run([*get_compose_cmd(), "-f", result["files"]["docker_compose"], "up", "-d"], cwd=GENERATOR_DIR)
    return {"executed": execute, **result}


def stop_ids() -> dict[str, Any]:
    """Stop the Snort IDS container if its compose manifest exists."""
    compose_path = GENERATOR_DIR / "docker-compose.yml"
    if compose_path.exists() and shutil.which("docker"):
        _run([*get_compose_cmd(), "-f", str(compose_path), "down"], cwd=GENERATOR_DIR)
        return {"stopped": True}
    return {"stopped": False}


def start_observability() -> bool:
    """Start the Prometheus/Loki/Tempo/Alloy/Grafana stack."""
    if not OBSERVABILITY_COMPOSE.exists() or not shutil.which("docker"):
        return False
    _run([*get_compose_cmd(), "-f", str(OBSERVABILITY_COMPOSE), "up", "-d"], cwd=REPO_ROOT)
    return True


def stop_observability() -> bool:
    """Stop the observability Docker Compose stack."""
    if not OBSERVABILITY_COMPOSE.exists() or not shutil.which("docker"):
        return False
    _run([*get_compose_cmd(), "-f", str(OBSERVABILITY_COMPOSE), "down"], cwd=REPO_ROOT)
    return True


def _docker_running_containers() -> set[str]:
    if not shutil.which("docker"):
        return set()
    try:
        res = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            return set()
        return {line.strip() for line in res.stdout.splitlines() if line.strip()}
    except OSError:
        return set()


def _vagrant_state() -> str:
    if not (GENERATOR_DIR / "Vagrantfile").exists():
        return "not_generated"
    if not shutil.which("vagrant"):
        return "vagrant_missing"
    try:
        res = subprocess.run(
            ["vagrant", "status", "--machine-readable"],
            cwd=str(GENERATOR_DIR),
            capture_output=True,
            text=True,
            timeout=10,
        )
        for line in res.stdout.splitlines():
            parts = line.split(",")
            if len(parts) >= 4 and parts[2] == "state":
                return parts[3]
    except Exception:
        return "unknown"
    return "not_created"


def get_lifecycle_status() -> dict[str, Any]:
    """Return unified platform capabilities and runtime component status."""
    running = _docker_running_containers()
    obs_expected = {"decoyhive-grafana", "decoyhive-prometheus", "decoyhive-loki", "decoyhive-alloy"}
    obs_active = sorted(obs_expected & running)

    docker_compose_exists = (DEFAULT_DOCKER_DIR / "docker-compose.honeypot.yml").exists()
    if "decoyhive-honeypot" in running:
        docker_honeypot_state = "running"
    elif docker_compose_exists:
        docker_honeypot_state = "stopped"
    else:
        docker_honeypot_state = "not_generated"

    ids_compose_exists = (GENERATOR_DIR / "docker-compose.yml").exists()
    if "snort" in running:
        snort_state = "running"
    elif ids_compose_exists:
        snort_state = "stopped"
    else:
        snort_state = "not_generated"

    driver = get_firewall_driver()
    return {
        "host_os": platform.system(),
        "firewall_driver": driver.name,
        "api_key_required": bool(os.getenv("DECOYHIVE_API_KEY")),
        "frontend_dist_ready": (FRONTEND_DIST_DIR / "index.html").exists(),
        "tools": {
            "docker": shutil.which("docker") is not None,
            "vagrant": shutil.which("vagrant") is not None,
            "virtualbox": shutil.which("VBoxManage") is not None,
        },
        "observability": {
            "running_services": obs_active,
            "healthy": len(obs_active) == len(obs_expected),
        },
        "docker_honeypot": docker_honeypot_state,
        "vagrant_vm": _vagrant_state(),
        "snort_ids": snort_state,
    }

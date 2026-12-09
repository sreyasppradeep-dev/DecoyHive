"""System analyzer entry point and importable service functions."""

from __future__ import annotations

import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Support both `python backend/analyzer/__main__.py` and `from backend.analyzer import ...`
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.analyzer.utils import (  # noqa: E402
    ANALYZER_DIR,
    SETTINGS_PATH,
    default_config,
    ensure_analyzer_dirs,
    get_cron_jobs,
    get_environment_variables,
    get_filtered_software_from_running_services,
    get_hardware_info,
    get_log_files,
    get_network_info,
    get_os_info,
    get_running_services,
    get_user_info,
    load_config,
    resolve_analyzer_path,
)
from backend.telemetry import (  # noqa: E402
    ANALYSIS_DURATION_SECONDS,
    ANALYSIS_RUNS_TOTAL,
    DEFAULT_ANALYZER_LOG,
    get_logger,
    start_span,
    sync_profile_metrics,
)

logger = get_logger("decoyhive.analyzer", log_file=DEFAULT_ANALYZER_LOG)
PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def validate_profile_id(profile_id: str) -> str:
    """Validate profile IDs to prevent path traversal."""
    cleaned = profile_id.removesuffix(".json")
    if not cleaned or not PROFILE_ID_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid profile_id: {profile_id!r}")
    return cleaned


def get_export_dir(config: dict[str, Any] | None = None) -> Path:
    cfg = config or load_config()
    export_dir = resolve_analyzer_path(
        cfg.get("export_config_directory", default_config["export_config_directory"])
    )
    export_dir.mkdir(parents=True, exist_ok=True)
    return export_dir


def save_settings(updates: dict[str, Any], settings_path: Path = SETTINGS_PATH) -> dict[str, Any]:
    """Merge and persist analyzer settings atomically."""
    current = load_config(settings_path)
    merged = {**current, **{k: v for k, v in updates.items() if v is not None}}
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = settings_path.with_suffix(".tmp")
    with tmp_path.open("w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2)
    tmp_path.replace(settings_path)
    logger.info("Updated analyzer settings", extra={"extra_fields": {"event": "settings_updated"}})
    return merged


def collect_system_profile(cfg: dict[str, Any]) -> dict[str, Any]:
    """Run enabled system analyzers and return the collected profile dictionary."""
    config_data: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    if cfg.get("enable_service_monitoring", True):
        with start_span("analyzer.services"):
            config_data["services"] = get_running_services()
    if cfg.get("enable_network_monitoring", True):
        with start_span("analyzer.network"):
            config_data["network"] = get_network_info()
    if cfg.get("enable_user_monitoring", True):
        with start_span("analyzer.users"):
            config_data["users"] = get_user_info()
    if cfg.get("enable_software_monitoring", True):
        with start_span("analyzer.software"):
            config_data["software"] = get_filtered_software_from_running_services()

    with start_span("analyzer.hardware"):
        config_data["hardware"] = get_hardware_info()
    with start_span("analyzer.os"):
        config_data["os"] = get_os_info()
    with start_span("analyzer.env_vars"):
        config_data["env_vars"] = get_environment_variables()
    with start_span("analyzer.cron_jobs"):
        config_data["cron_jobs"] = get_cron_jobs()
    with start_span("analyzer.logs"):
        config_data["logs"] = get_log_files()

    return config_data


def save_config(
    profile_id: str | None = None,
    overrides: dict[str, Any] | None = None,
    export_dir: Path | None = None,
) -> dict[str, Any]:
    """Collect system profile data, save to config_exports, and update telemetry."""
    cfg = load_config()
    if overrides:
        cfg = {**cfg, **overrides}

    ensure_analyzer_dirs(cfg)
    target_dir = export_dir or get_export_dir(cfg)
    target_dir.mkdir(parents=True, exist_ok=True)

    started = time.perf_counter()
    with start_span("analyzer.run", {"profile_id": profile_id or "config"}):
        try:
            config_data = collect_system_profile(cfg)
            latest_file = target_dir / "config.json"
            with latest_file.open("w", encoding="utf-8") as f:
                json.dump(config_data, f, indent=2)

            if profile_id:
                safe_id = validate_profile_id(profile_id)
                profile_file = target_dir / f"{safe_id}.json"
                with profile_file.open("w", encoding="utf-8") as f:
                    json.dump(config_data, f, indent=2)

            sync_profile_metrics(config_data)
            ANALYSIS_RUNS_TOTAL.labels(status="success").inc()
            logger.info(
                "Saved system analysis profile",
                extra={
                    "extra_fields": {
                        "event": "analysis_completed",
                        "profile_id": profile_id or "config",
                        "services_count": len(config_data.get("services", [])),
                    }
                },
            )
            return config_data
        except Exception:
            ANALYSIS_RUNS_TOTAL.labels(status="error").inc()
            logger.exception("System analysis failed")
            raise
        finally:
            ANALYSIS_DURATION_SECONDS.observe(time.perf_counter() - started)


def list_profiles(export_dir: Path | None = None) -> list[dict[str, Any]]:
    """List exported JSON profiles in config_exports."""
    target_dir = export_dir or get_export_dir()
    if not target_dir.exists():
        return []
    profiles: list[dict[str, Any]] = []
    for path in sorted(target_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
        stat = path.stat()
        profiles.append(
            {
                "profile_id": path.stem,
                "filename": path.name,
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }
        )
    return profiles


def load_profile(profile_id: str = "config", export_dir: Path | None = None) -> dict[str, Any]:
    """Load a saved profile JSON file by ID."""
    safe_id = validate_profile_id(profile_id)
    target_dir = export_dir or get_export_dir()
    profile_path = target_dir / f"{safe_id}.json"
    if not profile_path.exists():
        raise FileNotFoundError(f"Profile '{safe_id}' not found")
    with profile_path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    sync_profile_metrics(data)
    return data


def delete_profile(profile_id: str, export_dir: Path | None = None) -> bool:
    """Delete a saved profile JSON file."""
    safe_id = validate_profile_id(profile_id)
    target_dir = export_dir or get_export_dir()
    profile_path = target_dir / f"{safe_id}.json"
    if not profile_path.exists():
        return False
    profile_path.unlink()
    logger.info(
        f"Deleted analysis profile {safe_id}",
        extra={"extra_fields": {"event": "profile_deleted", "profile_id": safe_id}},
    )
    return True


if __name__ == "__main__":
    print("collecting info.......")
    save_config()
    print("config saved")

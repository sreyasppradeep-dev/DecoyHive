from __future__ import annotations

import json
import logging
from pathlib import Path

from .hw_info import *
from .net_info import *
from .os_info import *
from .software_info import *

ANALYZER_DIR = Path(__file__).resolve().parent.parent
SETTINGS_PATH = ANALYZER_DIR / "settings.json"

default_config = {
    "export_config_directory": "./config_exports",
    "output_directory": "./output",
    "log_file": "app.log",
    "logs_directory": "./logs",
    "log_level": "INFO",
    "enable_service_monitoring": True,
    "enable_network_monitoring": True,
    "enable_user_monitoring": True,
    "enable_software_monitoring": True,
}


def resolve_analyzer_path(raw_path: str) -> Path:
    """Resolve relative paths against the analyzer directory rather than process CWD."""
    p = Path(raw_path)
    return p if p.is_absolute() else (ANALYZER_DIR / p).resolve()


def load_config(config_path: Path | str = SETTINGS_PATH) -> dict:
    """Load analyzer settings from JSON, falling back to defaults."""
    path = Path(config_path)
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as f:
                data = json.load(f)
                return {**default_config, **data}
        except json.JSONDecodeError as e:
            logging.getLogger("decoyhive.analyzer").error(
                f"Error parsing settings.json: {e}"
            )
    else:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w", encoding="utf-8") as f:
                json.dump(default_config, f, indent=2)
        except Exception as e:
            logging.getLogger("decoyhive.analyzer").error(
                f"Error creating settings.json: {e}"
            )

    return dict(default_config)


def ensure_analyzer_dirs(config: dict | None = None) -> None:
    """Ensure analyzer output, logs, and export directories exist."""
    cfg = config or load_config()
    for key in ("output_directory", "logs_directory", "export_config_directory"):
        resolve_analyzer_path(cfg.get(key, default_config[key])).mkdir(
            parents=True, exist_ok=True
        )

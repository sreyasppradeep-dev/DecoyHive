from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query

from backend.analyzer.__main__ import load_profile
from backend.generator.network_switcher import active_rules, parse_snort_alerts
from backend.generator.setup_ids import list_interfaces_with_ips
from backend.telemetry import DEFAULT_ANALYZER_LOG, DEFAULT_IDS_LOG

router = APIRouter(tags=["Monitoring"])

LEGACY_LOG_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+-\s+(?P<level>[A-Z]+)\s+-\s+(?P<message>.*)$"
)


def _parse_log_file(path: Path, source: str, level_filter: str | None = None) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, raw in enumerate(f, start=1):
            text = raw.strip()
            if not text:
                continue
            entry: dict[str, Any]
            if text.startswith("{"):
                try:
                    parsed = json.loads(text)
                    entry = {
                        "line": line_no,
                        "source": source,
                        "timestamp": parsed.get("timestamp"),
                        "level": str(parsed.get("level", "INFO")).upper(),
                        "logger": parsed.get("logger", source),
                        "message": parsed.get("message", text),
                        "trace_id": parsed.get("trace_id"),
                    }
                except json.JSONDecodeError:
                    entry = {
                        "line": line_no,
                        "source": source,
                        "timestamp": None,
                        "level": "INFO",
                        "logger": source,
                        "message": text,
                        "trace_id": None,
                    }
            else:
                match = LEGACY_LOG_RE.match(text)
                if match:
                    entry = {
                        "line": line_no,
                        "source": source,
                        "timestamp": match.group("timestamp"),
                        "level": match.group("level").upper(),
                        "logger": source,
                        "message": match.group("message"),
                        "trace_id": None,
                    }
                else:
                    entry = {
                        "line": line_no,
                        "source": source,
                        "timestamp": None,
                        "level": "INFO",
                        "logger": source,
                        "message": text,
                        "trace_id": None,
                    }

            if level_filter and entry["level"] != level_filter.upper():
                continue
            entries.append(entry)
    return entries


@router.get("/network")
@router.get("/network/interfaces")
def get_network_status() -> dict[str, Any]:
    """Return live host network interfaces and latest analyzed network snapshot."""
    interfaces = list_interfaces_with_ips()
    analyzed_network = None
    try:
        analyzed_network = load_profile("config").get("network")
    except FileNotFoundError:
        pass

    return {
        "interfaces": interfaces,
        "analyzed_network": analyzed_network,
        "active_redirects": list(active_rules.keys()),
    }


@router.get("/alerts")
def get_snort_alerts(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, Any]:
    """Return parsed Snort IDS alerts and active redirected attacker IPs."""
    alerts = parse_snort_alerts()
    recent = list(reversed(alerts))[:limit]
    unique_attackers = sorted({a["source_ip"] for a in alerts if a.get("source_ip")})
    return {
        "total_alerts": len(alerts),
        "unique_attackers": unique_attackers,
        "active_redirects": list(active_rules.keys()),
        "alerts": recent,
    }


@router.get("/logs")
def get_logs(
    level: str | None = Query(default=None, description="Filter by log level (INFO, WARNING, ERROR)"),
    limit: int = Query(default=200, ge=1, le=2000),
) -> dict[str, Any]:
    """Return recent DecoyHive analyzer and IDS logs (supports JSON and legacy lines)."""
    analyzer_entries = _parse_log_file(DEFAULT_ANALYZER_LOG, "analyzer", level_filter=level)
    ids_entries = _parse_log_file(DEFAULT_IDS_LOG, "ids", level_filter=level)
    combined = analyzer_entries + ids_entries
    # Return newest entries first (tail order)
    combined_recent = list(reversed(combined))[:limit]
    return {
        "total": len(combined),
        "entries": combined_recent,
    }

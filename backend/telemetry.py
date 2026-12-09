"""Shared structured logging, Prometheus metrics, and OpenTelemetry helpers for DecoyHive."""

from __future__ import annotations

import json
import logging
import os
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from prometheus_client import Counter, Gauge, Histogram

try:
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    OTEL_AVAILABLE = True
except ImportError:  # pragma: no cover - optional fallback
    trace = None  # type: ignore[assignment]
    OTEL_AVAILABLE = False

BACKEND_DIR = Path(__file__).resolve().parent
ANALYZER_DIR = BACKEND_DIR / "analyzer"
GENERATOR_DIR = BACKEND_DIR / "generator"
DEFAULT_ANALYZER_LOG = ANALYZER_DIR / "logs" / "honeypot.log"
DEFAULT_IDS_LOG = GENERATOR_DIR / "logs" / "decoyhive_ids.log"

# Prometheus metrics
ANALYSIS_RUNS_TOTAL = Counter(
    "decoyhive_analysis_runs_total",
    "Total number of DecoyHive system analysis runs",
    ["status"],
)
ANALYSIS_DURATION_SECONDS = Histogram(
    "decoyhive_analysis_duration_seconds",
    "Duration of DecoyHive system analysis runs in seconds",
)
DETECTED_SERVICES_COUNT = Gauge(
    "decoyhive_detected_services_count",
    "Number of listening services detected in the latest analysis profile",
)
DETECTED_USERS_COUNT = Gauge(
    "decoyhive_detected_users_count",
    "Number of user accounts recorded in the latest analysis profile",
)
SNORT_ALERTS_COUNT = Gauge(
    "decoyhive_snort_alerts_count",
    "Total Snort alert entries currently recorded in the alert log",
)
SNORT_UNIQUE_ATTACKERS_COUNT = Gauge(
    "decoyhive_snort_unique_attackers_count",
    "Unique attacker source IPs observed in Snort alert logs",
)
ACTIVE_REDIRECTS = Gauge(
    "decoyhive_active_redirects",
    "Number of attacker IPs actively redirected to the honeypot",
)
TRAFFIC_REDIRECTS_TOTAL = Counter(
    "decoyhive_traffic_redirects_total",
    "Total traffic redirection actions processed by DecoyHive",
    ["action"],
)
VAGRANT_GENERATIONS_TOTAL = Counter(
    "decoyhive_vagrant_generations_total",
    "Total Vagrantfile configurations generated",
)
IDS_GENERATIONS_TOTAL = Counter(
    "decoyhive_ids_generations_total",
    "Total Snort IDS configurations generated",
)


class JsonLogFormatter(logging.Formatter):
    """Formats log records as single-line JSON with optional OpenTelemetry trace context."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "module": record.module,
            "message": record.getMessage(),
        }

        if OTEL_AVAILABLE and trace is not None:
            span = trace.get_current_span()
            ctx = span.get_span_context() if span else None
            if ctx and ctx.is_valid:
                payload["trace_id"] = format(ctx.trace_id, "032x")
                payload["span_id"] = format(ctx.span_id, "016x")

        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str)


def get_logger(
    name: str = "decoyhive",
    log_file: Path | str | None = DEFAULT_ANALYZER_LOG,
    level: int | str = logging.INFO,
) -> logging.Logger:
    """Create or return a JSON-formatted logger writing to file and stdout."""
    logger = logging.getLogger(name)
    if isinstance(level, str):
        level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(level)

    if logger.handlers:
        return logger

    formatter = JsonLogFormatter()
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    if log_file is not None:
        log_path = Path(log_file)
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(log_path, encoding="utf-8")
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except OSError:
            fallback_path = log_path.with_name(f"{log_path.stem}.app{log_path.suffix}")
            try:
                fallback_path.parent.mkdir(parents=True, exist_ok=True)
                file_handler = logging.FileHandler(fallback_path, encoding="utf-8")
                file_handler.setFormatter(formatter)
                logger.addHandler(file_handler)
            except OSError:
                # Fall back to stdout-only logging if neither path is writable
                pass

    logger.propagate = False
    return logger


_TRACING_INITIALIZED = False


def setup_tracing(app: Any = None, service_name: str = "decoyhive-api") -> None:
    """Initialize OpenTelemetry tracing and optionally instrument a FastAPI app."""
    global _TRACING_INITIALIZED
    if not OTEL_AVAILABLE or trace is None:
        return

    if not _TRACING_INITIALIZED:
        provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
        otlp_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        otel_enabled = os.getenv("OTEL_ENABLED", "false").lower() in {"1", "true", "yes"}
        if otel_enabled or otlp_endpoint:
            endpoint = otlp_endpoint or "http://localhost:4318/v1/traces"
            exporter = OTLPSpanExporter(endpoint=endpoint)
            provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
        _TRACING_INITIALIZED = True

    if app is not None and not getattr(app.state, "_otel_instrumented", False):
        FastAPIInstrumentor.instrument_app(app)
        app.state._otel_instrumented = True


def start_span(name: str, attributes: dict[str, Any] | None = None):
    """Return an OpenTelemetry span context manager, or a no-op context if unavailable."""
    if not OTEL_AVAILABLE or trace is None:
        return nullcontext()
    tracer = trace.get_tracer("decoyhive")
    return tracer.start_as_current_span(name, attributes=attributes or {})


def sync_profile_metrics(profile_data: dict[str, Any]) -> None:
    """Update Prometheus gauges from an analyzer config snapshot."""
    services = profile_data.get("services")
    if isinstance(services, list):
        DETECTED_SERVICES_COUNT.set(len(services))

    users_blob = profile_data.get("users", {})
    if isinstance(users_blob, dict):
        users_text = users_blob.get("users", "")
        user_lines = [line for line in users_text.splitlines() if line.strip()]
        DETECTED_USERS_COUNT.set(len(user_lines))


def sync_snort_metrics(alerts: list[dict[str, Any]], active_redirect_count: int | None = None) -> None:
    """Update Prometheus gauges from parsed Snort alerts and active redirects."""
    SNORT_ALERTS_COUNT.set(len(alerts))
    unique_ips = {a.get("source_ip") for a in alerts if a.get("source_ip")}
    SNORT_UNIQUE_ATTACKERS_COUNT.set(len(unique_ips))
    if active_redirect_count is not None:
        ACTIVE_REDIRECTS.set(active_redirect_count)

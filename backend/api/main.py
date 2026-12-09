from __future__ import annotations

import os
import sys
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from prometheus_fastapi_instrumentator import Instrumentator

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.analyzer.__main__ import load_profile  # noqa: E402
from backend.api.routes.analyze import router as analyze_router  # noqa: E402
from backend.api.routes.generator import router as generator_router  # noqa: E402
from backend.api.routes.health import router as health_router  # noqa: E402
from backend.api.routes.lifecycle import router as lifecycle_router  # noqa: E402
from backend.api.routes.monitoring import router as monitoring_router  # noqa: E402
from backend.api.routes.settings import router as settings_router  # noqa: E402
from backend.generator.network_switcher import parse_snort_alerts  # noqa: E402
from backend.telemetry import setup_tracing  # noqa: E402

FRONTEND_DIST_DIR = _REPO_ROOT / "frontend" / "Dashboard" / "dist"


def _refresh_telemetry_gauges() -> None:
    try:
        load_profile("config")
    except FileNotFoundError:
        pass
    parse_snort_alerts()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    _refresh_telemetry_gauges()
    yield


app = FastAPI(
    title="DecoyHive API",
    description="API and telemetry control plane for DecoyHive honeypot analysis, generation, and IDS monitoring.",
    version="1.2.0",
    lifespan=lifespan,
)

allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://localhost:3000",
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def refresh_metrics_on_scrape(request: Request, call_next):
    if request.url.path == "/metrics":
        _refresh_telemetry_gauges()
    return await call_next(request)


app.include_router(health_router, prefix="/api")
app.include_router(analyze_router, prefix="/api")
app.include_router(settings_router, prefix="/api")
app.include_router(generator_router, prefix="/api")
app.include_router(monitoring_router, prefix="/api")
app.include_router(lifecycle_router, prefix="/api")

Instrumentator().instrument(app).expose(app, endpoint="/metrics", include_in_schema=True)
setup_tracing(app, service_name="decoyhive-api")


def mount_frontend_spa(application: FastAPI, dist_dir: Path = FRONTEND_DIST_DIR) -> bool:
    """Serve built React SPA assets and routes directly from FastAPI when dist/ exists."""
    index_file = dist_dir / "index.html"
    if not index_file.exists():
        return False

    assets_dir = dist_dir / "assets"
    if assets_dir.exists():
        application.mount("/assets", StaticFiles(directory=str(assets_dir)), name="spa-assets")

    @application.get("/", include_in_schema=False)
    def serve_spa_root():
        return FileResponse(index_file)

    @application.get("/{full_path:path}", include_in_schema=False)
    def serve_spa_fallback(full_path: str):
        if full_path.startswith(("api/", "api", "metrics", "docs", "openapi.json", "redoc")):
            raise HTTPException(status_code=404, detail="Not Found")
        candidate = (dist_dir / full_path).resolve()
        if candidate.is_file() and dist_dir.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index_file)

    return True


mount_frontend_spa(app)

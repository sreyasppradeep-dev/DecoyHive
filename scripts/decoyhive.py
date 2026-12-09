#!/usr/bin/env python3
"""Cross-platform DecoyHive unified launcher and lifecycle CLI."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.orchestrator import (  # noqa: E402
    FRONTEND_DIST_DIR,
    deploy_decoy,
    ensure_profile,
    get_lifecycle_status,
    start_ids,
    start_observability,
    stop_decoy,
    stop_ids,
    stop_observability,
)


def _ensure_frontend_built(force_rebuild: bool = False) -> None:
    index_file = FRONTEND_DIST_DIR / "index.html"
    if index_file.exists() and not force_rebuild:
        return
    npm_bin = shutil.which("npm")
    if not npm_bin:
        print("[WARN] npm not found; skipping frontend production build.")
        return
    print("[DecoyHive] Building frontend/Dashboard production bundle...")
    subprocess.run([npm_bin, "run", "build"], cwd=str(REPO_ROOT / "frontend" / "Dashboard"), check=True)


def cmd_status(_args: argparse.Namespace) -> int:
    print(json.dumps(get_lifecycle_status(), indent=2))
    return 0


def cmd_down(args: argparse.Namespace) -> int:
    res = stop_decoy(mode="all")
    print(f"[DecoyHive] Stopped decoys: {res['stopped']}")
    if args.with_ids or args.all:
        ids_res = stop_ids()
        print(f"[DecoyHive] Snort IDS stopped: {ids_res['stopped']}")
    if args.with_observability or args.all:
        obs_res = stop_observability()
        print(f"[DecoyHive] Observability stack stopped: {obs_res}")
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    _ensure_frontend_built(force_rebuild=args.build_ui)

    if not args.no_observability:
        print("[DecoyHive] Starting observability stack (Prometheus, Loki, Tempo, Alloy, Grafana)...")
        start_observability()

    print("[DecoyHive] Ensuring host analysis profile...")
    ensure_profile()

    if not args.no_decoy:
        print(f"[DecoyHive] Deploying decoy (mode={args.mode})...")
        decoy_res = deploy_decoy(mode=args.mode, execute=True)
        print(f"[DecoyHive] Decoy ready in mode={decoy_res['mode']}.")

    if args.with_ids:
        print("[DecoyHive] Generating & starting Snort IDS...")
        ids_res = start_ids(interface=args.interface, execute=True)
        print(f"[DecoyHive] Snort IDS configured for {ids_res['interface']} ({ids_res['ip_address']}).")

    child_procs: list[subprocess.Popen] = []

    def _cleanup(*_unused) -> None:
        for proc in child_procs:
            if proc.poll() is None:
                proc.terminate()
        sys.exit(0)

    signal.signal(signal.SIGINT, _cleanup)
    signal.signal(signal.SIGTERM, _cleanup)

    if args.with_redirect:
        switcher_env = os.environ.copy()
        switcher_env["DECOYHIVE_MODE"] = args.mode
        if args.dry_run:
            switcher_env["DECOYHIVE_DRY_RUN"] = "true"
        print("[DecoyHive] Launching network_switcher...")
        child_procs.append(
            subprocess.Popen(
                [sys.executable, str(REPO_ROOT / "backend" / "generator" / "network_switcher.py")],
                cwd=str(REPO_ROOT),
                env=switcher_env,
            )
        )

    api_env = os.environ.copy()
    api_env.setdefault("OTEL_ENABLED", "true")
    print(f"[DecoyHive] Starting FastAPI + Control Plane UI on http://localhost:{args.port}")
    api_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "backend.api.main:app",
            "--host",
            args.host,
            "--port",
            str(args.port),
        ],
        cwd=str(REPO_ROOT),
        env=api_env,
    )
    child_procs.append(api_proc)
    return api_proc.wait()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DecoyHive unified cross-platform orchestrator CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    up = sub.add_parser("up", help="Start observability, decoy, API, and built React control plane")
    up.add_argument("--mode", choices=["auto", "docker", "vagrant"], default="auto")
    up.add_argument("--host", default="0.0.0.0")
    up.add_argument("--port", type=int, default=8000)
    up.add_argument("--build-ui", action="store_true", help="Force rebuild of frontend/Dashboard")
    up.add_argument("--no-observability", action="store_true", help="Skip starting observability Compose stack")
    up.add_argument("--no-decoy", action="store_true", help="Skip deploying Docker/Vagrant decoy")
    up.add_argument("--with-ids", action="store_true", help="Generate and start Snort IDS container")
    up.add_argument("--interface", default=None, help="Network interface for Snort IDS")
    up.add_argument("--with-redirect", action="store_true", help="Also launch network_switcher daemon")
    up.add_argument("--dry-run", action="store_true", help="Run network_switcher with DryRun firewall driver")
    up.set_defaults(func=cmd_up)

    down = sub.add_parser("down", help="Stop running decoys and optional IDS/observability stacks")
    down.add_argument("--all", action="store_true", help="Stop decoys, Snort IDS, and observability stack")
    down.add_argument("--with-ids", action="store_true")
    down.add_argument("--with-observability", action="store_true")
    down.set_defaults(func=cmd_down)

    status = sub.add_parser("status", help="Inspect DecoyHive host capabilities and running components")
    status.set_defaults(func=cmd_status)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

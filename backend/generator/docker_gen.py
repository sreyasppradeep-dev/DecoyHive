"""Docker honeypot generator for lightweight cross-platform container decoys."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.telemetry import DEFAULT_IDS_LOG, get_logger, start_span  # noqa: E402

GENERATOR_DIR = Path(__file__).resolve().parent
DEFAULT_DOCKER_DIR = GENERATOR_DIR / "docker_honeypot"
logger = get_logger("decoyhive.docker_gen", log_file=DEFAULT_IDS_LOG)

RESERVED_CONTROL_PORTS = {3000, 3100, 3200, 4317, 4318, 5173, 8000, 8081, 9090, 9100, 12345}

IMAGE_MAP = {
    "arch": "archlinux:latest",
    "ubuntu": "ubuntu:24.04",
    "debian": "debian:bookworm-slim",
    "centos": "quay.io/centos/centos:stream9",
    "fedora": "fedora:41",
    "alpine": "alpine:3.21",
    "opensuse": "opensuse/leap:15.6",
    "oracle": "oraclelinux:9",
}


def _is_host_port_free(port: int) -> bool:
    """Return True if TCP port on 0.0.0.0 is currently available for binding."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("0.0.0.0", port))
            return True
        except OSError:
            return False


def _choose_host_port(container_port: int, used_host_ports: set[int]) -> int:
    """Choose a non-colliding host port for a container decoy port."""
    candidates: list[int] = []
    if container_port >= 1024 and container_port not in RESERVED_CONTROL_PORTS:
        candidates.append(container_port)
    for offset in (10000, 20000, 30000):
        candidate = offset + container_port
        if candidate <= 65535:
            candidates.append(candidate)

    for candidate in candidates:
        if candidate not in used_host_ports and _is_host_port_free(candidate):
            return candidate

    # Last-resort ephemeral port probe
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("0.0.0.0", 0))
        return int(sock.getsockname()[1])


def _select_decoy_ports(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Choose safe host->container port mappings from analyzed services."""
    services = config.get("services") or []
    seen_ports: set[int] = set()
    used_host_ports: set[int] = set()
    mappings: list[dict[str, Any]] = []

    for svc in services:
        try:
            port = int(svc["port"])
        except (KeyError, TypeError, ValueError):
            continue
        if port in seen_ports or port <= 0 or port > 65535:
            continue
        seen_ports.add(port)
        host_port = _choose_host_port(port, used_host_ports)
        used_host_ports.add(host_port)
        mappings.append(
            {
                "host_port": host_port,
                "container_port": port,
                "service": str(svc.get("service", "tcp")),
            }
        )

    if not mappings:
        for port, service in ((22, "ssh"), (80, "http")):
            host_port = _choose_host_port(port, used_host_ports)
            used_host_ports.add(host_port)
            mappings.append({"host_port": host_port, "container_port": port, "service": service})
    return mappings[:12]


def build_decoy_server_script(os_label: str) -> str:
    """Build a zero-dependency Python decoy listener logging all probe connections."""
    return f'''import json
import os
import socketserver
import threading
from datetime import datetime, timezone

PORTS = [int(p) for p in os.getenv("DECOY_PORTS", "22,80").split(",") if p.strip()]
OS_BANNER = os.getenv("DECOY_OS", "{os_label}")

BANNERS = {{
    21: b"220 (vsFTPd 3.0.5)\\r\\n",
    22: b"SSH-2.0-OpenSSH_9.6p1\\r\\n",
    25: b"220 mail.decoyhive.local ESMTP Postfix\\r\\n",
    80: b"HTTP/1.1 200 OK\\r\\nServer: nginx/1.24.0\\r\\nContent-Length: 2\\r\\n\\r\\nOK",
    443: b"HTTP/1.1 400 Bad Request\\r\\nContent-Length: 0\\r\\n\\r\\n",
    3306: b"J\\x00\\x00\\x00\\n8.0.36-DecoyHive\\x00",
}}


def make_handler(listen_port: int):
    class DecoyHandler(socketserver.BaseRequestHandler):
        def handle(self):
            peer_ip, peer_port = self.client_address[0], self.client_address[1]
            banner = BANNERS.get(listen_port, f"DecoyHive ({{OS_BANNER}}) ready on {{listen_port}}\\r\\n".encode())
            try:
                self.request.sendall(banner)
                self.request.settimeout(2.0)
                data = self.request.recv(512)
            except Exception:
                data = b""
            print(
                json.dumps({{
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "level": "WARNING",
                    "logger": "decoyhive.honeypot",
                    "event": "honeypot_probe",
                    "src_ip": peer_ip,
                    "src_port": peer_port,
                    "dst_port": listen_port,
                    "payload_preview": data.decode("utf-8", errors="replace")[:120],
                }}),
                flush=True,
            )

    return DecoyHandler


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    servers = []
    for p in PORTS:
        try:
            srv = ThreadedTCPServer(("0.0.0.0", p), make_handler(p))
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            servers.append(srv)
            print(json.dumps({{"event": "decoy_listener_started", "port": p, "os": OS_BANNER}}), flush=True)
        except OSError as exc:
            print(json.dumps({{"event": "decoy_listener_failed", "port": p, "error": str(exc)}}), flush=True)
    threading.Event().wait()
'''


def generate_docker_honeypot(
    config_json: str,
    output_dir: Path = DEFAULT_DOCKER_DIR,
) -> dict[str, Any]:
    """Generate Dockerfile, decoy listener, and docker-compose.honeypot.yml from profile JSON."""
    config = json.loads(config_json)
    os_type = str(config.get("os", {}).get("detected_distro", "ubuntu")).lower()
    base_image = IMAGE_MAP.get(os_type, "ubuntu:24.04")
    port_mappings = _select_decoy_ports(config)
    ports_csv = ",".join(str(m["container_port"]) for m in port_mappings)

    with start_span("generator.docker_honeypot", {"distro": os_type, "base_image": base_image}):
        output_dir.mkdir(parents=True, exist_ok=True)

        dockerfile_content = (
            "FROM python:3.12-slim\n"
            f'LABEL org.decoyhive.mimic_image="{base_image}" org.decoyhive.distro="{os_type}"\n'
            "WORKDIR /app\n"
            "COPY decoy_server.py /app/decoy_server.py\n"
            f'ENV DECOY_PORTS="{ports_csv}" DECOY_OS="{os_type}"\n'
            'CMD ["python", "/app/decoy_server.py"]\n'
        )
        ports_yaml = "\n".join(
            f'      - "{m["host_port"]}:{m["container_port"]}" # {m["service"]}'
            for m in port_mappings
        )
        compose_content = (
            "services:\n"
            "  honeypot:\n"
            "    build:\n"
            "      context: .\n"
            "      dockerfile: Dockerfile\n"
            "    container_name: decoyhive-honeypot\n"
            "    restart: unless-stopped\n"
            "    ports:\n"
            f"{ports_yaml}\n"
        )

        server_file = output_dir / "decoy_server.py"
        dockerfile = output_dir / "Dockerfile"
        compose_file = output_dir / "docker-compose.honeypot.yml"

        server_file.write_text(build_decoy_server_script(os_type), encoding="utf-8")
        dockerfile.write_text(dockerfile_content, encoding="utf-8")
        compose_file.write_text(compose_content, encoding="utf-8")

        logger.info(
            f"Generated Docker honeypot manifest mimicking {os_type}",
            extra={"extra_fields": {"event": "docker_honeypot_generated", "distro": os_type}},
        )

        return {
            "distro": os_type,
            "base_image": base_image,
            "port_mappings": port_mappings,
            "files": {
                "dockerfile": str(dockerfile),
                "decoy_server": str(server_file),
                "docker_compose": str(compose_file),
            },
            "dockerfile_preview": dockerfile_content,
            "docker_compose_preview": compose_content,
        }

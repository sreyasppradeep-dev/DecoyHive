"""Snort alert parsing and traffic redirection helpers for DecoyHive."""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import psutil

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.generator.firewall import FirewallDriver, get_firewall_driver  # noqa: E402
from backend.telemetry import (  # noqa: E402
    ACTIVE_REDIRECTS,
    DEFAULT_IDS_LOG,
    TRAFFIC_REDIRECTS_TOTAL,
    get_logger,
    start_span,
    sync_snort_metrics,
)

GENERATOR_DIR = Path(__file__).resolve().parent
SNORT_LOG_PATH = GENERATOR_DIR / "snort_config" / "logs" / "alert"

# Regex patterns to parse Snort fast-alert lines and IP pairs
LOG_REGEX = r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):?(\d{1,5})?\s*->\s*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):?(\d{1,5})?\b"
SNORT_FAST_REGEX = re.compile(
    r"^(?P<timestamp>\S+)?\s*\[\*\*\]\s*(?:\[\d+:(?P<sid>\d+):\d+\]\s*)?(?P<signature>[^\[\n]+?)\s*\[\*\*\]"
)

logger = get_logger("decoyhive.switcher", log_file=DEFAULT_IDS_LOG)
active_rules: dict[str, list[list[str]]] = {}


def _extract_ip_from_brief_output(output: str) -> str | None:
    """Extract the Vagrant private-network IPv4 from `ip -4 -br addr` or `ip a` output."""
    candidates: list[tuple[str, str]] = []
    for line in output.splitlines():
        brief_match = re.match(r"^\s*(\S+)\s+\S+\s+(\d+\.\d+\.\d+\.\d+)/\d+", line)
        if brief_match:
            candidates.append((brief_match.group(1), brief_match.group(2)))

    for preferred in ("eth1", "enp0s8"):
        for iface, ip in candidates:
            if iface == preferred:
                return ip

    for iface, ip in candidates:
        if iface != "lo" and not ip.startswith("10.0.2."):
            return ip

    legacy_match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", output)
    return legacy_match.group(1) if legacy_match else None


def get_honeypot_ip(mode: str = "auto") -> str | None:
    """Fetch honeypot IP from env override, Docker honeypot container, or Vagrant VM."""
    env_override = os.getenv("HONEYPOT_IP")
    if env_override:
        return env_override.strip()

    target_mode = mode if mode != "auto" else os.getenv("DECOYHIVE_MODE", "auto")

    if target_mode in ("docker", "auto"):
        try:
            docker_res = subprocess.run(
                [
                    "docker",
                    "inspect",
                    "-f",
                    "{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                    "decoyhive-honeypot",
                ],
                capture_output=True,
                text=True,
            )
            docker_ip = docker_res.stdout.strip()
            if docker_res.returncode == 0 and docker_ip:
                logger.info(
                    f"Docker honeypot IP detected: {docker_ip}",
                    extra={"extra_fields": {"event": "honeypot_ip_detected", "honeypot_ip": docker_ip, "mode": "docker"}},
                )
                return docker_ip
        except OSError:
            pass
        if target_mode == "docker":
            return None

    logger.info("Fetching honeypot IP from Vagrant")
    cmd = ["vagrant", "ssh", "-c", "ip -4 -br addr"]
    sudo_user = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and sudo_user and sudo_user != "root":
        cmd = ["sudo", "-H", "-u", sudo_user, *cmd]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=str(GENERATOR_DIR),
        )
        honeypot_ip = _extract_ip_from_brief_output(result.stdout)
        if honeypot_ip:
            logger.info(
                f"Honeypot IP detected: {honeypot_ip}",
                extra={"extra_fields": {"event": "honeypot_ip_detected", "honeypot_ip": honeypot_ip, "mode": "vagrant"}},
            )
            return honeypot_ip
        logger.error(
            "Failed to extract honeypot IP from Vagrant output",
            extra={"extra_fields": {"stderr": result.stderr.strip()}},
        )
        return None
    except Exception as e:
        logger.error(f"Exception while fetching honeypot IP: {e}")
        return None


def get_network_interfaces() -> list[str]:
    return list(psutil.net_if_addrs().keys())


def get_ip_address(interface: str) -> str | None:
    for addr in psutil.net_if_addrs().get(interface, []):
        if addr.family == socket.AF_INET:
            return addr.address
    return None


def parse_snort_alerts(
    alert_log_path: Path | str = SNORT_LOG_PATH,
    host_ip: str | None = None,
) -> list[dict[str, Any]]:
    """Parse Snort fast alert file into structured alert entries."""
    path = Path(alert_log_path)
    if not path.exists():
        return []

    alerts: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            ip_match = re.search(LOG_REGEX, line)
            if not ip_match:
                continue

            source_ip, source_port, dest_ip, dest_port = ip_match.groups()
            if host_ip and source_ip == host_ip:
                continue

            fast_match = SNORT_FAST_REGEX.search(line)
            alerts.append(
                {
                    "line": line_no,
                    "timestamp": fast_match.group("timestamp") if fast_match else None,
                    "sid": fast_match.group("sid") if fast_match else None,
                    "signature": fast_match.group("signature").strip() if fast_match else "Snort Alert",
                    "source_ip": source_ip,
                    "source_port": int(source_port) if source_port else None,
                    "dest_ip": dest_ip,
                    "dest_port": int(dest_port) if dest_port else None,
                    "raw": line,
                }
            )

    sync_snort_metrics(alerts, active_redirect_count=len(active_rules))
    return alerts


def extract_attacker_ips(
    host_ip: str,
    alert_log_path: Path | str = SNORT_LOG_PATH,
) -> set[str]:
    """Extract unique attacker source IPs from Snort alert logs."""
    alerts = parse_snort_alerts(alert_log_path=alert_log_path, host_ip=host_ip)
    return {alert["source_ip"] for alert in alerts}


def redirect_traffic(
    attacker_ip: str,
    honeypot_ip: str,
    cooldown: int = 60,
    driver: FirewallDriver | None = None,
) -> None:
    """Apply OS-specific firewall redirection from attacker_ip to honeypot_ip."""
    fw_driver = driver or get_firewall_driver()
    with start_span(
        "switcher.redirect_traffic",
        {"attacker_ip": attacker_ip, "honeypot_ip": honeypot_ip, "driver": fw_driver.name},
    ):
        logger.info(
            f"Redirecting traffic from {attacker_ip} -> {honeypot_ip} using {fw_driver.name}",
            extra={"extra_fields": {"event": "redirect_drop", "src_ip": attacker_ip, "driver": fw_driver.name}},
        )
        try:
            if fw_driver.name == "linux-iptables":
                subprocess.run(
                    ["sudo", "iptables", "-A", "INPUT", "-s", attacker_ip, "-j", "DROP"],
                    check=True,
                )
                TRAFFIC_REDIRECTS_TOTAL.labels(action="drop").inc()
                time.sleep(5)
                subprocess.run(
                    ["sudo", "iptables", "-D", "INPUT", "-s", attacker_ip, "-j", "DROP"],
                    check=True,
                )

            cmds = fw_driver.apply_redirect(attacker_ip, honeypot_ip)
            active_rules[attacker_ip] = cmds
            ACTIVE_REDIRECTS.set(len(active_rules))
            TRAFFIC_REDIRECTS_TOTAL.labels(action="dnat").inc()
            logger.info(
                f"Traffic from {attacker_ip} redirected to honeypot {honeypot_ip}",
                extra={
                    "extra_fields": {
                        "event": "redirect_applied",
                        "src_ip": attacker_ip,
                        "honeypot_ip": honeypot_ip,
                        "driver": fw_driver.name,
                    }
                },
            )
        except subprocess.CalledProcessError as e:
            TRAFFIC_REDIRECTS_TOTAL.labels(action="error").inc()
            logger.error(f"Firewall redirection failed: {e}")


def rule_exists(rule: list[str]) -> bool:
    """Check if an iptables rule exists before deleting."""
    try:
        result = subprocess.run(
            ["sudo", "iptables", "-C"] + rule, capture_output=True, text=True
        )
        return result.returncode == 0
    except subprocess.CalledProcessError:
        return False


def remove_redirection(
    attacker_ip: str,
    honeypot_ip: str,
    driver: FirewallDriver | None = None,
) -> None:
    if attacker_ip not in active_rules:
        return
    fw_driver = driver or get_firewall_driver()
    logger.info(f"Removing redirection for {attacker_ip} via {fw_driver.name}")
    try:
        if fw_driver.name == "linux-iptables":
            for cmd in fw_driver.build_remove_commands(attacker_ip, honeypot_ip):
                short_rule = cmd[2:] if cmd[:2] == ["sudo", "iptables"] else cmd
                if rule_exists(short_rule):
                    subprocess.run(cmd, check=True)
        else:
            fw_driver.remove_redirect(attacker_ip, honeypot_ip)

        del active_rules[attacker_ip]
        ACTIVE_REDIRECTS.set(len(active_rules))
        TRAFFIC_REDIRECTS_TOTAL.labels(action="remove").inc()
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to remove firewall rule for {attacker_ip}: {e}")


def _get_host_ip_interactive() -> str | None:
    available_interfaces = get_network_interfaces()
    print("Available network interfaces:", ", ".join(available_interfaces))
    interface = None
    for config_path in (GENERATOR_DIR / "config.json", _REPO_ROOT / "backend" / "analyzer" / "settings.json"):
        if config_path.exists():
            with config_path.open("r", encoding="utf-8") as f:
                interface = json.load(f).get("default_interface")
            if interface:
                break

    if interface is None:
        while True:
            interface = input(
                "Enter the network interface to monitor (e.g., eth0, wlan0, lo): "
            ).strip()
            if interface in available_interfaces and get_ip_address(interface):
                break
            print("Invalid interface or missing IPv4 address. Try again.")
    return get_ip_address(interface)


if __name__ == "__main__":
    honeypot_ip_addr = get_honeypot_ip()
    if not honeypot_ip_addr:
        print("[FATAL] Could not retrieve honeypot IP. Exiting.")
        sys.exit(1)

    host_ip_addr = _get_host_ip_interactive()
    if not host_ip_addr:
        print("[FATAL] Could not determine host machine IP. Exiting.")
        sys.exit(1)

    def _cleanup(signal_received=None, frame=None):
        for ip in list(active_rules.keys()):
            remove_redirection(ip, honeypot_ip_addr)
        sys.exit(0)

    signal.signal(signal.SIGINT, _cleanup)
    signal.signal(signal.SIGTERM, _cleanup)

    seen_ips: set[str] = set()
    while True:
        for ip in extract_attacker_ips(host_ip_addr):
            if ip not in seen_ips:
                seen_ips.add(ip)
                redirect_traffic(ip, honeypot_ip_addr)
        time.sleep(1)

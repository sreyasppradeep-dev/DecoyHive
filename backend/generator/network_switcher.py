"""Snort alert parsing and traffic redirection helpers for DecoyHive."""

from __future__ import annotations

import json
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


def get_honeypot_ip() -> str | None:
    """Fetch honeypot IP dynamically from Vagrant."""
    logger.info("Fetching honeypot IP from Vagrant")
    try:
        result = subprocess.run(
            ["vagrant", "ssh", "-c", "ip a | grep eth1 | grep inet"],
            capture_output=True,
            text=True,
            cwd=str(GENERATOR_DIR),
        )
        match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", result.stdout)
        if match:
            honeypot_ip = match.group(1)
            logger.info(
                f"Honeypot IP detected: {honeypot_ip}",
                extra={"extra_fields": {"event": "honeypot_ip_detected", "honeypot_ip": honeypot_ip}},
            )
            return honeypot_ip
        logger.error("Failed to extract honeypot IP from Vagrant output")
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


def redirect_traffic(attacker_ip: str, honeypot_ip: str, cooldown: int = 60) -> None:
    """Temporarily drop and then DNAT attacker traffic to the honeypot."""
    with start_span(
        "switcher.redirect_traffic",
        {"attacker_ip": attacker_ip, "honeypot_ip": honeypot_ip},
    ):
        logger.info(
            f"Temporarily dropping traffic from {attacker_ip}",
            extra={"extra_fields": {"event": "redirect_drop", "src_ip": attacker_ip}},
        )
        try:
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
            nat_rule = [
                "-t",
                "nat",
                "-A",
                "PREROUTING",
                "-s",
                attacker_ip,
                "-j",
                "DNAT",
                "--to-destination",
                honeypot_ip,
            ]
            forward_rule = [
                "-A",
                "FORWARD",
                "-s",
                attacker_ip,
                "-d",
                honeypot_ip,
                "-j",
                "ACCEPT",
            ]
            subprocess.run(["sudo", "iptables"] + nat_rule, check=True)
            subprocess.run(["sudo", "iptables"] + forward_rule, check=True)
            subprocess.run(
                [
                    "sudo",
                    "iptables",
                    "-t",
                    "nat",
                    "-A",
                    "POSTROUTING",
                    "-s",
                    honeypot_ip,
                    "-j",
                    "MASQUERADE",
                ],
                check=True,
            )

            active_rules[attacker_ip] = [nat_rule, forward_rule]
            ACTIVE_REDIRECTS.set(len(active_rules))
            TRAFFIC_REDIRECTS_TOTAL.labels(action="dnat").inc()
            logger.info(
                f"Traffic from {attacker_ip} redirected to honeypot {honeypot_ip}",
                extra={
                    "extra_fields": {
                        "event": "redirect_applied",
                        "src_ip": attacker_ip,
                        "honeypot_ip": honeypot_ip,
                    }
                },
            )
        except subprocess.CalledProcessError as e:
            TRAFFIC_REDIRECTS_TOTAL.labels(action="error").inc()
            logger.error(f"iptables command failed: {e}")


def rule_exists(rule: list[str]) -> bool:
    """Check if an iptables rule exists before deleting."""
    try:
        result = subprocess.run(
            ["sudo", "iptables", "-C"] + rule, capture_output=True, text=True
        )
        return result.returncode == 0
    except subprocess.CalledProcessError:
        return False


def remove_redirection(attacker_ip: str, honeypot_ip: str) -> None:
    if attacker_ip not in active_rules:
        return
    logger.info(f"Removing redirection for {attacker_ip}")
    try:
        delete_nat_command = [
            "-t",
            "nat",
            "-D",
            "PREROUTING",
            "-s",
            attacker_ip,
            "-j",
            "DNAT",
            "--to-destination",
            honeypot_ip,
        ]
        delete_forward_command = [
            "-D",
            "FORWARD",
            "-s",
            attacker_ip,
            "-d",
            honeypot_ip,
            "-j",
            "ACCEPT",
        ]
        delete_drop_command = ["-D", "INPUT", "-s", attacker_ip, "-j", "DROP"]

        for cmd in (delete_nat_command, delete_forward_command, delete_drop_command):
            if rule_exists(cmd):
                subprocess.run(["sudo", "iptables"] + cmd, check=True)

        del active_rules[attacker_ip]
        ACTIVE_REDIRECTS.set(len(active_rules))
        TRAFFIC_REDIRECTS_TOTAL.labels(action="remove").inc()
    except subprocess.CalledProcessError as e:
        logger.error(f"Failed to remove iptables rule for {attacker_ip}: {e}")


def _get_host_ip_interactive() -> str | None:
    available_interfaces = get_network_interfaces()
    print("Available network interfaces:", ", ".join(available_interfaces))
    config_path = Path("./config.json")
    interface = None
    if config_path.exists():
        with config_path.open("r", encoding="utf-8") as f:
            interface = json.load(f).get("default_interface")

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

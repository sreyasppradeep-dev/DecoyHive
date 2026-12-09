"""Snort IDS configuration generator and runner for DecoyHive."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import psutil

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.telemetry import (  # noqa: E402
    DEFAULT_IDS_LOG,
    IDS_GENERATIONS_TOTAL,
    get_logger,
    start_span,
)

GENERATOR_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_DIR = GENERATOR_DIR / "snort_config"
logger = get_logger("decoyhive.ids", log_file=DEFAULT_IDS_LOG)


def get_network_interfaces() -> list[str]:
    """Return available network interface names."""
    return list(psutil.net_if_addrs().keys())


def get_ip_address(interface: str) -> str | None:
    """Return the first IPv4 address for a given network interface."""
    for addr in psutil.net_if_addrs().get(interface, []):
        if addr.family == socket.AF_INET:
            return addr.address
    return None


def list_interfaces_with_ips() -> list[dict[str, Any]]:
    """Return all network interfaces with their IPv4 addresses."""
    interfaces = []
    for iface in get_network_interfaces():
        ip = get_ip_address(iface)
        interfaces.append({"name": iface, "ipv4": ip, "has_ipv4": ip is not None})
    return interfaces


def build_snort_rules(ip_address: str) -> str:
    """Generate Snort detection rules for scans, DoS, spoofing, and brute force."""
    return f"""
# Nmap Scan Detection (Require More Attempts)
alert tcp {ip_address} any -> any any (msg:"Nmap SYN Scan detected"; flags:S,12; threshold:type threshold, track by_src, count 10, seconds 20; sid:1000001;)
alert tcp {ip_address} any -> any any (msg:"Nmap FIN Scan detected"; flags:F; threshold:type threshold, track by_src, count 10, seconds 20; sid:1000002;)
alert tcp {ip_address} any -> any any (msg:"Nmap NULL Scan detected"; flags:0; threshold:type threshold, track by_src, count 10, seconds 20; sid:1000003;)
alert tcp {ip_address} any -> any any (msg:"Nmap Xmas Scan detected"; flags:FPU; threshold:type threshold, track by_src, count 10, seconds 20; sid:1000004;)
alert udp {ip_address} any -> any any (msg:"Nmap UDP Scan detected"; threshold:type threshold, track by_src, count 10, seconds 20; sid:1000005;)

# Port Scanning (Increase Count & Time Window)
alert tcp {ip_address} any -> any any (msg:"Port Scan Detected"; flags:S; threshold:type both, track by_src, count 15, seconds 10; sid:1000006;)

# DoS Attack Detection (Higher Threshold)
alert ip any any -> {ip_address} any (msg:"Possible DoS Attack on Host"; flow:to_client; threshold:type threshold, track by_dst, count 200, seconds 10; sid:1000008;)

# Spoofing Detection (No Change)
alert ip {ip_address} any -> {ip_address} any (msg:"Spoofing Attack Detected"; sid:1000009;)

# ICMP Attacks (Relax Thresholds)
alert icmp {ip_address} any -> any any (msg:"ICMP Fragmentation Attack"; fragbits:M+; sid:1000010;)
alert icmp {ip_address} any -> any any (msg:"ICMP with low TTL"; ttl:<5; sid:1000011;)
alert icmp {ip_address} any -> any any (msg:"ICMP Ping Flood Attack"; itype:8; threshold:type threshold, track by_src, count 50, seconds 10; sid:1000012;)

# SYN Flood Attack Detection (Higher Count)
alert tcp {ip_address} any -> any any (msg:"SYN Flood Attack Detected"; flags:S; threshold:type threshold, track by_src, count 200, seconds 10; sid:1000013;)

# SSH Brute Force Detection (Require More Attempts)
alert tcp any any -> {ip_address} 22 (msg:"Possible SSH Brute Force Attack"; flags:S; threshold:type threshold, track by_src, count 10, seconds 60; sid:2000001;)

# HTTP Brute Force Detection (Increase Time Window)
alert tcp any any -> {ip_address} any (msg:"Possible HTTP Brute Force Attack"; content:"401 Unauthorized"; http_uri; threshold:type threshold, track by_src, count 10, seconds 60; sid:2000002;)

# FTP Brute Force Detection (Relax Detection)
alert tcp any any -> {ip_address} 21 (msg:"Possible FTP Brute Force Attack"; content:"530 Login incorrect"; threshold:type threshold, track by_src, count 10, seconds 60; sid:2000003;)

# RDP Brute Force Detection (Higher Threshold)
alert tcp any any -> {ip_address} 3389 (msg:"Possible RDP Brute Force Attack"; flags:S; threshold:type threshold, track by_src, count 10, seconds 60; sid:2000004;)

# MySQL Brute Force Detection (Require More Attempts)
alert tcp any any -> {ip_address} 3306 (msg:"Possible MySQL Brute Force Attack"; content:"Access denied for user"; threshold:type threshold, track by_src, count 10, seconds 60; sid:2000005;)
""".strip() + "\n"


def build_snort_conf() -> str:
    return "include classification.config\ninclude local.rules\n"


def build_classification_config() -> str:
    return (
        "config classification: attempted-recon,Attempted Information Leak,2\n"
        "config classification: attempted-dos,Attempted Denial of Service,2\n"
        "config classification: successful-dos,Denial of Service,1\n"
        "config classification: attempted-user,Attempted User Privilege Gain,1\n"
        "config classification: spoof-detected,Spoofing Attempt Detected,1\n"
    )


def build_snort_compose(
    interface: str,
    config_dir: Path = DEFAULT_CONFIG_DIR,
    compose_dir: Path = GENERATOR_DIR,
) -> str:
    try:
        rel_dir = Path(os.path.relpath(config_dir, compose_dir))
    except ValueError:
        rel_dir = config_dir
    prefix = f"./{rel_dir}" if not str(rel_dir).startswith((".", "/")) else str(rel_dir)
    rules_path = f"{prefix}/local.rules"
    conf_path = f"{prefix}/snort.conf"
    classification_path = f"{prefix}/classification.config"
    logs_path = f"{prefix}/logs"
    return f"""services:
  snort:
    image: frapsoft/snort
    container_name: snort
    restart: unless-stopped
    network_mode: "host"
    volumes:
      - {rules_path}:/etc/snort/local.rules
      - {conf_path}:/etc/snort/snort.conf
      - {classification_path}:/etc/snort/classification.config
      - {logs_path}:/var/log/snort
    command: ["-A", "fast", "-q", "-c", "/etc/snort/snort.conf", "-i", "{interface}"]
"""


def generate_ids_files(
    interface: str,
    output_dir: Path = DEFAULT_CONFIG_DIR,
    compose_path: Path = GENERATOR_DIR / "docker-compose.yml",
) -> dict[str, Any]:
    """Generate Snort configuration files and docker-compose.yml for an interface."""
    ip_address = get_ip_address(interface)
    if not ip_address:
        raise ValueError(f"No IPv4 address found for interface '{interface}'")

    with start_span("generator.ids", {"interface": interface, "ip_address": ip_address}):
        logs_dir = output_dir / "logs"
        output_dir.mkdir(parents=True, exist_ok=True)
        logs_dir.mkdir(parents=True, exist_ok=True)

        rules_content = build_snort_rules(ip_address)
        conf_content = build_snort_conf()
        classification_content = build_classification_config()
        compose_content = build_snort_compose(interface, output_dir, compose_path.parent)

        rules_file = output_dir / "local.rules"
        conf_file = output_dir / "snort.conf"
        classification_file = output_dir / "classification.config"

        rules_file.write_text(rules_content, encoding="utf-8")
        conf_file.write_text(conf_content, encoding="utf-8")
        classification_file.write_text(classification_content, encoding="utf-8")
        compose_path.write_text(compose_content, encoding="utf-8")

        IDS_GENERATIONS_TOTAL.inc()
        logger.info(
            f"Generated Snort IDS configuration for {interface} ({ip_address})",
            extra={
                "extra_fields": {
                    "event": "ids_config_generated",
                    "interface": interface,
                    "ip_address": ip_address,
                }
            },
        )
        return {
            "interface": interface,
            "ip_address": ip_address,
            "config_dir": str(output_dir),
            "files": {
                "local_rules": str(rules_file),
                "snort_conf": str(conf_file),
                "classification_config": str(classification_file),
                "docker_compose": str(compose_path),
            },
            "local_rules_preview": rules_content,
            "docker_compose_preview": compose_content,
        }


def _select_interface_interactive() -> str:
    available_interfaces = get_network_interfaces()
    print("Available network interfaces:", ", ".join(available_interfaces))
    config_file = Path("./config.json")
    interface = None
    if config_file.exists():
        with config_file.open("r", encoding="utf-8") as f:
            interface = json.load(f).get("default_interface")

    if interface is None:
        while True:
            interface = input(
                "Enter the network interface to monitor (e.g., eth0, wlan0, lo): "
            ).strip()
            if interface in available_interfaces and get_ip_address(interface):
                break
            print("Invalid interface or missing IPv4 address. Please try again.")
    return interface


if __name__ == "__main__":
    import shutil

    selected_iface = _select_interface_interactive()
    result = generate_ids_files(selected_iface)
    print(f"Starting Snort IDS system on interface {selected_iface} (IP: {result['ip_address']})...")
    compose_cmd = (
        ["docker-compose"]
        if shutil.which("docker-compose")
        else ["docker", "compose"]
    )
    subprocess.run([*compose_cmd, "-f", result["files"]["docker_compose"], "up", "-d"], check=True)
    print("Snort IDS is now running.")

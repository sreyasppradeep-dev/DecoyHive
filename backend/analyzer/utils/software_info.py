import logging
import os
import platform
import socket
import subprocess
from pathlib import Path

import psutil

try:
    from backend.telemetry import DEFAULT_ANALYZER_LOG, get_logger
except ImportError:  # pragma: no cover - direct script execution fallback
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    from backend.telemetry import DEFAULT_ANALYZER_LOG, get_logger

os_name = platform.system()
logger = get_logger("decoyhive.analyzer", log_file=DEFAULT_ANALYZER_LOG)


def get_running_services():
    """Collect running services and open ports."""
    services = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == psutil.CONN_LISTEN:
                try:
                    service_name = socket.getservbyport(conn.laddr.port)
                    process_name = psutil.Process(conn.pid).name()
                    services.append(
                        {
                            "port": conn.laddr.port,
                            "service": service_name,
                            "pid": conn.pid,
                            "process_name": process_name,
                        }
                    )
                    logger.info(
                        f"Detected service: {service_name} on port {conn.laddr.port}, process: {process_name}"
                    )
                except (OSError, psutil.NoSuchProcess, psutil.AccessDenied) as e:
                    logger.warning(f"Error fetching service info: {e}")
    except Exception as e:
        logger.error(f"Failed to retrieve running services: {e}")
    return services


def get_filtered_software_from_running_services():
    """Get installed software based on running services."""
    installed_software = get_installed_software()
    running_services = [service["process_name"] for service in get_running_services()]
    return [s for s in installed_software if any(rs in s for rs in running_services)]


def run_command(command):
    """Helper function to run a shell command and log errors."""
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        return result.stdout.strip()
    except subprocess.CalledProcessError as e:
        logger.error(f"Command '{' '.join(command)}' failed: {e}")
    except FileNotFoundError:
        logger.error(f"Command not found: {command}")
    except Exception as e:
        logger.error(f"Unexpected error running command '{' '.join(command)}': {e}")
    return ""


def get_network_info():
    """Collect network configuration information across Linux, macOS, and Windows."""
    system = platform.system()
    if system == "Linux":
        return {
            "ip_address": run_command(["hostname", "-I"]) or run_command(["ip", "-4", "-br", "addr"]),
            "routing_table": run_command(["netstat", "-r"]) or run_command(["ip", "route"]),
            "dns_servers": run_command(["cat", "/etc/resolv.conf"]),
            "firewall_rules": run_command(["iptables", "-L"]),
        }
    if system == "Darwin":
        return {
            "ip_address": run_command(["ipconfig", "getifaddr", "en0"]),
            "routing_table": run_command(["netstat", "-rn"]),
            "dns_servers": run_command(["scutil", "--dns"]),
            "firewall_rules": run_command(["pfctl", "-sr"]),
        }
    if system == "Windows":
        return {
            "ip_address": run_command(["ipconfig"]),
            "routing_table": run_command(["route", "print"]),
            "dns_servers": run_command(["ipconfig", "/displaydns"]),
            "firewall_rules": run_command(["netsh", "advfirewall", "show", "allprofiles"]),
        }
    return {}


def get_user_info():
    """Collect user and permission information across Linux, macOS, and Windows."""
    system = platform.system()
    if system == "Linux":
        return {
            "users": run_command(["cat", "/etc/passwd"]),
            "groups": run_command(["cat", "/etc/group"]),
            "sudoers": run_command(["cat", "/etc/sudoers"]),
        }
    if system == "Darwin":
        return {
            "users": run_command(["dscl", ".", "list", "/Users"]),
            "groups": run_command(["dscl", ".", "list", "/Groups"]),
            "sudoers": run_command(["cat", "/etc/sudoers"]),
        }
    if system == "Windows":
        return {
            "users": run_command(["net", "user"]),
            "groups": run_command(["net", "localgroup"]),
            "sudoers": "",
        }
    return {}


def get_environment_variables():
    """Collect relevant environment variables while skipping unnecessary ones."""
    try:
        irrelevant_keys = {
            "LS_COLORS",
            "PWD",
            "OLDPWD",
            "SHLVL",
            "_",
            "PROMPT_COMMAND",
            "HISTCONTROL",
            "HISTFILE",
            "HISTSIZE",
            "PS1",
            "PS2",
            "PS4",
            "DISPLAY",
            "SESSION_MANAGER",
            "XDG_RUNTIME_DIR",
        }

        return {
            "system_env": {
                key: value
                for key, value in os.environ.items()
                if key not in irrelevant_keys
                and not key.startswith(("XDG_", "DBUS_", "GPG_", "SSH_", "VTE_"))
            }
        }
    except Exception as e:
        logger.error(f"Error retrieving environment variables: {e}")
        return {}


def get_cron_jobs():
    """Collect cron jobs and scheduled tasks."""
    system = platform.system()
    if system in ("Linux", "Darwin"):
        try:
            return {"cron_jobs": run_command(["crontab", "-l"])}
        except Exception as e:
            logger.error(f"Error collecting cron jobs: {e}")
            return {"cron_jobs": []}
    if system == "Windows":
        return {"cron_jobs": run_command(["schtasks", "/query", "/fo", "LIST"])}
    return {"cron_jobs": []}


def get_log_files():
    """Collect system logs."""
    system = platform.system()
    if system == "Linux":
        return {
            "syslog": run_command(["cat", "/var/log/syslog"]),
            "auth_log": run_command(["cat", "/var/log/auth.log"]),
            "application_logs": run_command(["ls", "/var/log"]),
        }
    if system == "Darwin":
        return {
            "syslog": run_command(["cat", "/var/log/system.log"]),
            "auth_log": "",
            "application_logs": run_command(["ls", "/var/log"]),
        }
    if system == "Windows":
        return {
            "syslog": run_command(["wevtutil", "el"]),
            "auth_log": "",
            "application_logs": "",
        }
    return {}


def get_installed_software_linux():
    """Get a list of installed software on Linux using the appropriate package manager."""
    results = {"debian": [], "rhl": [], "arch": [], "gentoo": []}
    try:
        if os.path.exists("/usr/bin/dpkg"):
            logger.info("Detecting Debian-based software...")
            results["debian"] = run_command(["dpkg", "--list"]).splitlines()
        if os.path.exists("/bin/rpm"):
            logger.info("Detecting Red Hat-based software...")
            results["rhl"] = run_command(["rpm", "-qa"]).splitlines()
        if os.path.exists("/usr/bin/pacman"):
            logger.info("Detecting Arch-based software...")
            results["arch"] = run_command(["pacman", "-Q"]).splitlines()
        if os.path.exists("/usr/bin/emerge"):
            logger.info("Detecting Gentoo-based software...")
            results["gentoo"] = run_command(["equery", "list", "*"]).splitlines()
    except Exception as e:
        logger.error(f"Error detecting installed software: {e}")

    if any(results.values()):
        return results
    else:
        logger.warning("Unsupported Linux distribution")
        return "Unsupported Linux distribution"


def get_installed_software():
    """Detect OS and get installed software accordingly."""
    try:
        system = platform.system()
        logger.info(f"Detected OS: {system}")

        if system == "Windows":
            logger.info("Detecting Windows software...")
            return {"windows": run_command(["winget", "list"]).splitlines()}
        if system == "Darwin":
            logger.info("Detecting macOS software...")
            return {"macos": run_command(["brew", "list"]).splitlines()}
        if system == "Linux":
            return get_installed_software_linux()
        else:
            logger.warning("Unsupported OS")
            return "Unsupported OS"
    except Exception as e:
        logger.error(f"Error detecting installed software: {e}")
        return "Error detecting installed software"

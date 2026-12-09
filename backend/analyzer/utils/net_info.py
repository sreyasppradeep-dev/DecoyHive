import platform
import subprocess


def _run_cmd(cmd: list[str]) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True)
        return res.stdout.strip()
    except OSError:
        return ""


def get_network_info():
    """Collect network configuration information across Linux, macOS, and Windows."""
    os_name = platform.system()
    if os_name == "Linux":
        ip_address = _run_cmd(["hostname", "-I"]) or _run_cmd(["ip", "-4", "-br", "addr"])
        routing_table = _run_cmd(["netstat", "-r"]) or _run_cmd(["ip", "route"])
        dns_servers = _run_cmd(["cat", "/etc/resolv.conf"])
        firewall_rules = _run_cmd(["iptables", "-L"])
        return {
            "ip_address": ip_address,
            "routing_table": routing_table,
            "dns_servers": dns_servers,
            "firewall_rules": firewall_rules,
        }
    if os_name == "Darwin":
        return {
            "ip_address": _run_cmd(["ipconfig", "getifaddr", "en0"]),
            "routing_table": _run_cmd(["netstat", "-rn"]),
            "dns_servers": _run_cmd(["scutil", "--dns"]),
            "firewall_rules": _run_cmd(["pfctl", "-sr"]),
        }
    if os_name == "Windows":
        return {
            "ip_address": _run_cmd(["ipconfig"]),
            "routing_table": _run_cmd(["route", "print"]),
            "dns_servers": _run_cmd(["ipconfig", "/displaydns"]),
            "firewall_rules": _run_cmd(["netsh", "advfirewall", "show", "allprofiles"]),
        }
    return {}

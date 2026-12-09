"""OS-abstracted firewall and traffic-redirection drivers for DecoyHive."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from abc import ABC, abstractmethod
from typing import Sequence


class FirewallDriver(ABC):
    """Base interface for host OS traffic redirection drivers."""

    name: str = "base"

    @abstractmethod
    def is_supported(self) -> bool:
        """Return True if this driver can run on the current host."""

    @abstractmethod
    def build_redirect_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        """Return OS commands required to redirect attacker traffic."""

    @abstractmethod
    def build_remove_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        """Return OS commands required to remove attacker redirection."""

    def apply_redirect(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        cmds = self.build_redirect_commands(attacker_ip, honeypot_ip, ports)
        for cmd in cmds:
            subprocess.run(cmd, check=True)
        return cmds

    def remove_redirect(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        cmds = self.build_remove_commands(attacker_ip, honeypot_ip, ports)
        for cmd in cmds:
            subprocess.run(cmd, check=True)
        return cmds


class LinuxIptablesDriver(FirewallDriver):
    name = "linux-iptables"

    def is_supported(self) -> bool:
        return platform.system() == "Linux" and shutil.which("iptables") is not None

    def build_redirect_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        return [
            ["sudo", "iptables", "-t", "nat", "-A", "PREROUTING", "-s", attacker_ip, "-j", "DNAT", "--to-destination", honeypot_ip],
            ["sudo", "iptables", "-A", "FORWARD", "-s", attacker_ip, "-d", honeypot_ip, "-j", "ACCEPT"],
            ["sudo", "iptables", "-t", "nat", "-A", "POSTROUTING", "-s", honeypot_ip, "-j", "MASQUERADE"],
        ]

    def build_remove_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        return [
            ["sudo", "iptables", "-t", "nat", "-D", "PREROUTING", "-s", attacker_ip, "-j", "DNAT", "--to-destination", honeypot_ip],
            ["sudo", "iptables", "-D", "FORWARD", "-s", attacker_ip, "-d", honeypot_ip, "-j", "ACCEPT"],
        ]


class MacOSPfDriver(FirewallDriver):
    name = "macos-pf"

    def is_supported(self) -> bool:
        return platform.system() == "Darwin" and shutil.which("pfctl") is not None

    def build_redirect_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        rule = f"rdr pass inet proto tcp from {attacker_ip} to any -> {honeypot_ip}"
        return [["sudo", "sh", "-c", f"echo '{rule}' | pfctl -a decoyhive -f -"]]

    def build_remove_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        return [["sudo", "pfctl", "-a", "decoyhive", "-F", "all"]]


class WindowsNetshDriver(FirewallDriver):
    name = "windows-netsh"

    def is_supported(self) -> bool:
        return platform.system() == "Windows" and shutil.which("netsh") is not None

    def build_redirect_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        target_ports = list(ports or [22, 80])
        cmds: list[list[str]] = [
            [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name=DecoyHive_Redirect_{attacker_ip}",
                "dir=in",
                "action=allow",
                f"remoteip={attacker_ip}",
            ]
        ]
        for port in target_ports:
            cmds.append(
                [
                    "netsh",
                    "interface",
                    "portproxy",
                    "add",
                    "v4tov4",
                    f"listenport={port}",
                    "listenaddress=0.0.0.0",
                    f"connectport={port}",
                    f"connectaddress={honeypot_ip}",
                ]
            )
        return cmds

    def build_remove_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        target_ports = list(ports or [22, 80])
        cmds: list[list[str]] = [
            [
                "netsh",
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                f"name=DecoyHive_Redirect_{attacker_ip}",
            ]
        ]
        for port in target_ports:
            cmds.append(
                [
                    "netsh",
                    "interface",
                    "portproxy",
                    "delete",
                    "v4tov4",
                    f"listenport={port}",
                    "listenaddress=0.0.0.0",
                ]
            )
        return cmds


class DryRunDriver(FirewallDriver):
    name = "dry-run"

    def is_supported(self) -> bool:
        return True

    def build_redirect_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        return [["echo", f"[DRY-RUN] Redirect {attacker_ip} -> {honeypot_ip}"]]

    def build_remove_commands(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        return [["echo", f"[DRY-RUN] Remove redirect for {attacker_ip}"]]

    def apply_redirect(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        return self.build_redirect_commands(attacker_ip, honeypot_ip, ports)

    def remove_redirect(
        self, attacker_ip: str, honeypot_ip: str, ports: Sequence[int] | None = None
    ) -> list[list[str]]:
        return self.build_remove_commands(attacker_ip, honeypot_ip, ports)


def get_firewall_driver(dry_run: bool | None = None) -> FirewallDriver:
    """Select the appropriate FirewallDriver for the current host OS."""
    if dry_run is None:
        dry_run = os.getenv("DECOYHIVE_DRY_RUN", "false").lower() in {"1", "true", "yes"}
    if dry_run:
        return DryRunDriver()

    system = platform.system()
    if system == "Linux":
        driver: FirewallDriver = LinuxIptablesDriver()
    elif system == "Darwin":
        driver = MacOSPfDriver()
    elif system == "Windows":
        driver = WindowsNetshDriver()
    else:
        driver = DryRunDriver()

    return driver if driver.is_supported() else DryRunDriver()

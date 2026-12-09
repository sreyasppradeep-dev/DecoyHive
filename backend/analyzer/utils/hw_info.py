import platform
import random
import subprocess

import psutil


def get_hardware_info():
    """Collect hardware information safely across Linux, macOS, and Windows."""

    def randomize_size(size_gb):
        return f"{size_gb * random.uniform(0.8, 1.2):.2f} GB"

    def randomize_mac(original_mac):
        if original_mac == "N/A" or len(original_mac.split(":")) != 6:
            return original_mac
        mac_parts = original_mac.split(":")
        randomized_mac = mac_parts[:3] + [
            f"{random.randint(0, 255):02x}" for _ in range(3)
        ]
        return ":".join(randomized_mac)

    def get_essential_cpu_flags():
        essential_flags = {
            "sse",
            "sse2",
            "sse4_1",
            "sse4_2",
            "avx",
            "avx2",
            "aes",
            "fma",
            "pclmulqdq",
            "popcnt",
        }
        system = platform.system()
        try:
            if system == "Linux":
                result = subprocess.run(["lscpu"], capture_output=True, text=True)
                for line in result.stdout.splitlines():
                    if "Flags:" in line:
                        return [
                            flag
                            for flag in line.split(":", 1)[1].strip().split()
                            if flag in essential_flags
                        ]
            elif system == "Darwin":
                result = subprocess.run(
                    ["sysctl", "-n", "machdep.cpu.features"],
                    capture_output=True,
                    text=True,
                )
                return [
                    flag.lower()
                    for flag in result.stdout.strip().split()
                    if flag.lower() in essential_flags
                ]
        except Exception:
            return []
        return []

    cpu_freq = psutil.cpu_freq()
    freq_str = f"{cpu_freq.max:.2f} MHz" if cpu_freq and cpu_freq.max else "N/A"

    cpu_info = {
        "model": platform.processor(),
        "architecture": platform.machine(),
        "cores": psutil.cpu_count(logical=False),
        "threads": psutil.cpu_count(logical=True),
        "frequency": freq_str,
        "flags": get_essential_cpu_flags(),
    }

    vm = psutil.virtual_memory()
    memory_info = {
        "total": f"{vm.total / (1024 ** 3):.2f} GB",
        "available": f"{vm.available / (1024 ** 3):.2f} GB",
    }

    root_path = "C:\\" if platform.system() == "Windows" else "/"
    try:
        root_total = randomize_size(psutil.disk_usage(root_path).total / (1024 ** 3))
    except OSError:
        root_total = "0.00 GB"

    partitions = []
    for part in psutil.disk_partitions():
        try:
            usage = psutil.disk_usage(part.mountpoint)
            partitions.append(
                {
                    "device": part.device,
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_size": randomize_size(usage.total / (1024 ** 3)),
                }
            )
        except OSError:
            continue

    disk_info = {
        "total": root_total,
        "partitions": partitions,
    }

    network_info = [
        {
            "name": name,
            "ip": addr.address,
            "mac": (
                randomize_mac(addr.address)
                if addr.family == psutil.AF_LINK
                else "N/A"
            ),
        }
        for name, addrs in psutil.net_if_addrs().items()
        for addr in addrs
    ]

    return {
        "cpu": cpu_info,
        "memory": memory_info,
        "disk": disk_info,
        "network_interfaces": network_info,
    }


if __name__ == "__main__":
    import json

    print(json.dumps(get_hardware_info(), indent=4))

import platform
from pathlib import Path


def _parse_linux_distro(os_release_path: Path = Path("/etc/os-release")) -> str:
    """Detect normalized Linux distro identifier from /etc/os-release."""
    if not os_release_path.exists():
        return "Unknown"

    fields: dict[str, str] = {}
    for line in os_release_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" in line and not line.startswith("#"):
            key, val = line.split("=", 1)
            fields[key.strip()] = val.strip().strip('"').strip("'")

    raw = fields.get("ID_LIKE") or fields.get("ID") or "Unknown"
    # e.g. "ubuntu debian" -> "ubuntu"
    return raw.split()[0].lower() if raw != "Unknown" else "Unknown"


def get_os_info(os_release_path: Path = Path("/etc/os-release")):
    """Collect operating system information across Linux, macOS, and Windows."""
    os_type = platform.system()
    release = platform.release()

    if os_type == "Linux":
        detected_distro = _parse_linux_distro(os_release_path)
    elif os_type == "Windows":
        detected_distro = "windows 11" if "11" in release else "windows 10"
    elif os_type == "Darwin":
        detected_distro = "macos"
    else:
        detected_distro = os_type.lower() or "Unknown"

    return {
        "os_type": os_type,
        "os_version": f"{os_type.lower()} {release}",
        "os_architecture": platform.machine(),
        "kernel_version": platform.version(),
        "detected_distro": detected_distro,
    }

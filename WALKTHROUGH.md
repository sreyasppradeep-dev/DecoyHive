# DecoyHive Implementation Walkthrough

This document walks through how DecoyHive's **Observability Stack**, **Control Plane Dashboard**, **Multi-OS System Analyzer**, **Docker/Vagrant Decoy Generators**, **OS Firewall Drivers**, and **One-Command Orchestrator** work end to end.

---

## 1. Architecture Overview

```text
+-------------------------------------------------------------------+
|  Single Launcher: scripts/decoyhive.py (scripts/up.sh | up.ps1)   |
+-------------------+---------------------------+-------------------+
                    |                           |
                    v                           v
      +---------------------------+   +-----------------------------+
      | FastAPI + React Control   |   | Observability Stack         |
      | Plane (:8000)             |   | (docker-compose.observ...)  |
      |  - Serves built dist/ UI  |   |  - Prometheus (:9090)       |
      |  - /api/* endpoints       |   |  - Loki (:3100)             |
      |  - /metrics (Prometheus)  |   |  - Tempo (:3200)            |
      |  - OTLP spans -> Alloy    |   |  - Alloy (:4317/:4318)      |
      +-------------+-------------+   |  - Grafana (:3000)          |
                    |                 +-----------------------------+
                    v
      +-------------------------------------------------------------+
      | Decoy & IDS Layer (backend/orchestrator.py)                 |
      |  - Docker Honeypot (docker_gen.py -> decoyhive-honeypot)    |
      |  - Vagrant VM (vagrant_gen.py -> VirtualBox guest)          |
      |  - Snort IDS (setup_ids.py -> snort container)              |
      |  - Traffic Switcher (network_switcher.py + firewall.py)     |
      +-------------------------------------------------------------+
```

---

## 2. Telemetry & Observability Pipeline

1. **Shared Telemetry ([`backend/telemetry.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/telemetry.py)):**
   - Emits single-line structured JSON logs (`JsonLogFormatter`) containing `timestamp`, `level`, `logger`, `message`, and active OpenTelemetry `trace_id` / `span_id`.
   - Falls back cleanly if a log file (such as `honeypot.log` from an earlier `sudo` run) is not writable by the current user.
   - Exposes Prometheus metrics (`decoyhive_analysis_runs_total`, `decoyhive_analysis_duration_seconds`, `decoyhive_detected_services_count`, `decoyhive_detected_users_count`, `decoyhive_snort_alerts_count`, `decoyhive_snort_unique_attackers_count`, `decoyhive_active_redirects`, `decoyhive_traffic_redirects_total`, `decoyhive_vagrant_generations_total`, `decoyhive_ids_generations_total`).
2. **Prometheus + Loki + Tempo + Alloy + Grafana ([`docker-compose.observability.yml`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/docker-compose.observability.yml)):**
   - **Alloy** ([`observability/alloy/config.alloy`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/observability/alloy/config.alloy)) tails analyzer logs, IDS logs, Snort `alert` files, and Docker container logs into **Loki**, and forwards OTLP traces to **Tempo**.
   - **Prometheus** ([`observability/prometheus/prometheus.yml`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/observability/prometheus/prometheus.yml)) scrapes `decoyhive-api` (`/metrics`), `node-exporter`, `cAdvisor`, and `alloy` with 15-day retention.
   - **Grafana** auto-provisions Prometheus, Loki (with `trace_id` derived fields), Tempo (`tracesToLogsV2` / `tracesToMetrics`), and 3 dashboards:
     - `decoyhive-overview` (Security & IDS Overview)
     - `decoyhive-infra` (Host & Container Infrastructure)
     - `decoyhive-api-traces` (API & Telemetry Health)

---

## 3. Multi-OS System Analyzer (`backend/analyzer/utils/`)

- **[`hw_info.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/analyzer/utils/hw_info.py):** Guards `psutil.cpu_freq()` against `None` and `psutil.disk_usage()` against `OSError`, checks `C:\` on Windows, and extracts CPU flags on Linux (`lscpu`) and macOS (`sysctl`).
- **[`os_info.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/analyzer/utils/os_info.py):** Parses `/etc/os-release` (`ID_LIKE` with `ID` fallback) and maps `Darwin` -> `"macos"` and `Windows` -> `"windows 10"` / `"windows 11"`.
- **[`net_info.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/analyzer/utils/net_info.py)** & **[`software_info.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/analyzer/utils/software_info.py):** Added macOS (`ifconfig`, `netstat -rn`, `scutil`, `pfctl`, `dscl`, `brew`) and Windows (`ipconfig`, `route print`, `netsh`, `net user`, `schtasks`, `winget`) collectors alongside Linux fallbacks.

---

## 4. Decoy Generators & OS Firewall Drivers (`backend/generator/`)

- **[`docker_gen.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/generator/docker_gen.py):** Generates `Dockerfile`, `decoy_server.py`, and `docker-compose.honeypot.yml` mimicking the analyzed distro and ports. Automatically probes host ports and remaps busy or reserved ports (e.g., `1716` -> `11716:1716`) to avoid bind collisions with host services.
- **[`vagrant_gen.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/generator/vagrant_gen.py):** Generates VirtualBox/Libvirt `Vagrantfile` configurations across Linux, FreeBSD, and Windows guest boxes (`generic/arch` for Arch Linux).
- **[`firewall.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/generator/firewall.py):** Provides OS-abstracted traffic redirection drivers (`LinuxIptablesDriver`, `MacOSPfDriver`, `WindowsNetshDriver`, and `DryRunDriver`).
- **[`network_switcher.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/generator/network_switcher.py):** Detects honeypot IPs across both Docker (`decoyhive-honeypot`) and Vagrant (`SUDO_USER`-aware `vagrant ssh`), parses Snort alerts, and delegates redirection to `get_firewall_driver()`.

---

## 5. Control Plane API, UI & One-Command Launcher

- **[`backend/orchestrator.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/orchestrator.py)** & **[`backend/api/routes/lifecycle.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/api/routes/lifecycle.py):** Implements `GET /api/lifecycle/status`, `POST /api/lifecycle/deploy`, `/stop`, `/ids/start`, and `/ids/stop` (protected by optional `DECOYHIVE_API_KEY`).
- **[`backend/api/main.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/backend/api/main.py):** Serves the built React SPA (`frontend/Dashboard/dist/`) directly on `:8000` alongside `/api/*` and `/metrics`.
- **[`frontend/Dashboard/`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/frontend/Dashboard):** Provides Overview (with One-Click Deploy/Stop), System Analysis, Decoy & IDS Generator (Vagrant, Docker, Snort), Alerts & Logs, and Settings views.
- **[`scripts/decoyhive.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/scripts/decoyhive.py)**, **[`scripts/up.sh`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/scripts/up.sh)**, **[`scripts/up.ps1`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/scripts/up.ps1):** Single-command `up`, `down`, and `status` workflows across Linux, macOS, and Windows.

---

## 6. Verification Summary

- `backend/.venv/bin/pytest backend/tests -v`: **11/11 passed** (covering API routes, telemetry, cross-platform analyzer, Docker honeypot port mapping, firewall drivers, API key guard, and SPA serving).
- `cd frontend/Dashboard && npm run lint && npm run build`: **0 lint errors**, TypeScript & Vite production build succeeded.
- `backend/.venv/bin/python scripts/decoyhive.py status` & live Docker honeypot deployment: `decoyhive-honeypot` container built and started cleanly with non-colliding host port mappings.

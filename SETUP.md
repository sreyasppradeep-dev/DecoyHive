# DecoyHive Setup Guide

DecoyHive is a honeypot analysis, decoy VM generation, Snort IDS monitoring, and observability platform. It combines:

- **Analyzer (`backend/analyzer/`):** Profiles the host system (listening services, OS, hardware, network, users, cron jobs) and exports `config_exports/config.json`.
- **Generator (`backend/generator/`):** Builds a spoofed `Vagrantfile`, generates Snort IDS rules & Docker Compose config, and redirects detected attacker IPs via `iptables` (`network_switcher.py`).
- **FastAPI Control Plane & Telemetry (`backend/api/`):** Exposes `/api/*` management endpoints, `/metrics` for Prometheus, and OpenTelemetry OTLP traces.
- **Observability Stack (`docker-compose.observability.yml` + `observability/`):** Runs **Prometheus**, **Loki**, **Tempo**, **Grafana Alloy**, **node_exporter**, **cAdvisor**, and **Grafana** with pre-provisioned datasources and dashboards.
- **React Control-Plane UI (`frontend/Dashboard/`):** Manages system scans, profiles, Vagrant/Snort config generation, alerts/logs inspection, and `settings.json`.

---

## Prerequisites

- **Python** `3.11+`
- **Node.js & npm** (for `frontend/Dashboard`)
- **Docker** & **`docker-compose`** (or `docker compose` plugin)
- **Vagrant** & **VirtualBox** (for VM-based honeypot deployment)
- **`sudo` / root privileges** (for full system profiling in `analyzer`, Snort packet capture, and `iptables` traffic redirection)

---

## Project Layout

```text
DecoyHive/
├── backend/
│   ├── telemetry.py                 # JSON logging, Prometheus metrics, OTel tracing
│   ├── requirements.txt
│   ├── endpoints.json               # Exported FastAPI OpenAPI schema
│   ├── analyzer/
│   │   ├── __main__.py              # System analysis & profile CRUD
│   │   ├── settings.json            # Analyzer configuration
│   │   ├── config_exports/          # Exported system profiles (config.json)
│   │   └── logs/                    # honeypot.log
│   ├── api/
│   │   ├── main.py                  # FastAPI app + /metrics + OTel instrumentation
│   │   └── routes/                  # health, analyze, settings, generator, monitoring
│   ├── generator/
│   │   ├── vagrant_gen.py           # Generates Vagrantfile from profile JSON
│   │   ├── setup_ids.py             # Generates Snort rules & docker-compose.yml
│   │   ├── network_switcher.py      # Polls Snort alerts & applies iptables DNAT
│   │   └── snort_config/            # local.rules, snort.conf, logs/alert
│   └── tests/                       # Pytest API & telemetry test suite
├── frontend/
│   └── Dashboard/                   # Vite + React + TypeScript control plane
├── observability/
│   ├── alloy/config.alloy           # Ships logs to Loki & OTLP traces to Tempo
│   ├── prometheus/prometheus.yml    # Scrapes API, node-exporter, cAdvisor, Alloy
│   ├── loki/loki-config.yml         # 15-day (360h) TSDB log storage
│   ├── tempo/tempo.yml              # 15-day (360h) OTLP trace storage
│   └── grafana/provisioning/        # Auto-wired datasources & 3 JSON dashboards
├── docker-compose.observability.yml
├── pyproject.toml
└── SETUP.md
```

---

## Quick Start (One-Command Automated Launcher)

DecoyHive includes a cross-platform orchestrator ([`scripts/decoyhive.py`](file:///mnt/toshiba-hdd/dev/personal/DecoyHive/scripts/decoyhive.py)) that builds the UI if needed, starts the observability stack, ensures a host profile exists, deploys a Docker or Vagrant decoy, and serves **both** the React Control Plane and FastAPI backend on `http://localhost:8000`:

- **Linux / macOS:**
  ```sh
  ./scripts/up.sh --mode auto
  ```
- **Windows (PowerShell):**
  ```powershell
  .\scripts\up.ps1 --mode auto
  ```
  *(In `docker` mode, any host port already bound by a local service or reserved control-plane port is automatically mapped to an available offset port such as `10000+port`, while keeping the authentic port inside the container.)*
- **With Snort IDS & traffic redirection enabled (Linux):**
  ```sh
  sudo backend/.venv/bin/python scripts/decoyhive.py up --mode vagrant --with-ids --with-redirect
  ```
- **Stop everything:**
  ```sh
  backend/.venv/bin/python scripts/decoyhive.py down --all
  ```

---

## Step-by-Step Setup

### 1. Create the Python Virtual Environment
From the repository root:

```sh
python3 -m venv backend/.venv
backend/.venv/bin/pip install -r backend/requirements.txt
```

### 2. Install Frontend Dependencies
```sh
cd frontend/Dashboard
npm install
cd ../..
```

### 3. Check Directory Permissions (If Previously Run as `root` or Mounted by Docker)
If `analyzer` was previously run with `sudo` or Docker created volume mount directories as `root`, grant your user ownership so the FastAPI backend and generators can write configs and logs:

```sh
mkdir -p backend/analyzer/config_exports backend/analyzer/logs backend/generator/logs backend/generator/snort_config/logs
sudo chown -R "$USER:$USER" backend/analyzer/config_exports backend/analyzer/logs backend/generator/logs backend/generator/snort_config
```

### 4. Start the Observability Stack (Grafana, Loki, Prometheus, Tempo, Alloy)
```sh
docker-compose -f docker-compose.observability.yml up -d
```

- **Grafana:** `http://localhost:3000` (default credentials: `admin` / `admin`, override via `GRAFANA_ADMIN_USER` / `GRAFANA_ADMIN_PASSWORD`)
- **Prometheus:** `http://localhost:9090` (verify all targets at `http://localhost:9090/targets`)
- **Loki:** `http://localhost:3100`
- **Tempo:** `http://localhost:3200`
- **Alloy:** `http://localhost:12345` (OTLP receivers on `4317` gRPC / `4318` HTTP)

Pre-provisioned Grafana dashboards under the **DecoyHive** folder:
1. `DecoyHive Security & IDS Overview` (`decoyhive-overview`)
2. `DecoyHive Host & Container Infrastructure` (`decoyhive-infra`)
3. `DecoyHive API & Telemetry Health` (`decoyhive-api-traces`)

### 5. Start the FastAPI Backend
From the repository root (enable `OTEL_ENABLED=true` to forward traces to Alloy/Tempo):

```sh
OTEL_ENABLED=true backend/.venv/bin/uvicorn backend.api.main:app --host 0.0.0.0 --port 8000
```

- Swagger API docs: `http://localhost:8000/docs`
- Prometheus metrics: `http://localhost:8000/metrics`

### 6. Start the React Control-Plane Dashboard
In a new terminal:

```sh
cd frontend/Dashboard
npm run dev
```

Open `http://localhost:5173`. Vite proxies `/api/*` and `/metrics` to `http://localhost:8000`.

### 7. Profile the Host & Generate Decoy Configs
1. **System Analysis:**
   - Open `http://localhost:5173/analysis` and click **Run System Scan**, or run the analyzer directly (recommended with `sudo` for full `iptables` / `/etc/sudoers` / system log visibility):
     ```sh
     sudo backend/.venv/bin/python backend/analyzer/__main__.py
     ```
2. **Generate `Vagrantfile`:**
   - Click **Generate Vagrantfile** at `http://localhost:5173/generator`, or run:
     ```sh
     backend/.venv/bin/python backend/generator/vagrant_gen.py backend/analyzer/config_exports/config.json
     ```
   - For Arch Linux hosts, `vagrant_gen.py` maps `"arch"` to `generic/arch` (which provides a VirtualBox image).

### 8. Boot the Vagrant Honeypot VM
```sh
cd backend/generator
vagrant up --provider=virtualbox
```

> **Troubleshooting VirtualBox `E_ACCESSDENIED` / `<inaccessible>` VM errors:**
> If `VBoxManage list vms` lists an orphaned `<inaccessible>` UUID whose `.vbox` file no longer exists, remove the stale registry entry and retry:
> ```sh
> VBoxManage list vms
> VBoxManage unregistervm <STALE_UUID>
> vagrant up --provider=virtualbox
> ```

### 9. Start Snort IDS & Traffic Redirection
1. **Generate & Start Snort IDS:**
   - Open `http://localhost:5173/generator`, choose your active network interface (e.g., `wlan0` or `eth0`), click **Generate Snort Config**, and start the Snort container:
     ```sh
     docker-compose -f backend/generator/docker-compose.yml up -d
     ```
   - *(Or run `backend/.venv/bin/python backend/generator/setup_ids.py` interactively from the repository root.)*

2. **Start `network_switcher.py` (Automated `iptables` Redirection):**
   - Watches `backend/generator/snort_config/logs/alert`, extracts attacker IPs, fetches the Vagrant VM's `eth1` IP, and applies `DROP` + `DNAT` + `FORWARD` + `MASQUERADE` rules:
     ```sh
     cd backend/generator
     sudo ../.venv/bin/python network_switcher.py
     ```
   - Ensure Linux IP forwarding is enabled on the host if routing traffic to the VM (`sudo sysctl -w net.ipv4.ip_forward=1`).

---

## Service Ports Reference

| Service | Port | Purpose |
| :--- | :--- | :--- |
| React Control Plane (`vite`) | `5173` | UI for scans, profiles, generators, logs, settings |
| FastAPI (`uvicorn`) | `8000` | `/api/*` REST API & `/metrics` |
| Grafana | `3000` | Dashboards, Loki logs, Tempo traces, alerts |
| Prometheus | `9090` | Metrics TSDB & target health |
| Loki | `3100` | Log aggregation |
| Tempo | `3200` | Distributed trace storage |
| Alloy | `4317`, `4318`, `12345` | OTLP gRPC/HTTP receivers & Alloy UI |
| Node Exporter | `9100` | Host OS metrics |
| cAdvisor | `8081` | Docker container metrics |

---

## Verification Commands

```sh
# Backend unit & API tests
backend/.venv/bin/pytest backend/tests -v

# Frontend lint & TypeScript/Vite build
cd frontend/Dashboard && npm run lint && npm run build

# Validate Docker Compose observability manifest
docker-compose -f docker-compose.observability.yml config --quiet
```

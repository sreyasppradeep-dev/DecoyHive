from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.analyzer import __main__ as analyzer_main
from backend.api.main import app
from backend.api.routes import generator as generator_route
from backend.api.routes import monitoring as monitoring_route
from backend.api.routes import settings as settings_route
from backend.generator import network_switcher, setup_ids
from backend.telemetry import JsonLogFormatter


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    export_dir = tmp_path / "config_exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    sample_profile = {
        "generated_at": "2026-12-09T15:00:00+00:00",
        "services": [
            {"port": 22, "service": "ssh", "pid": 100, "process_name": "sshd"},
            {"port": 8000, "service": "http-alt", "pid": 200, "process_name": "uvicorn"},
        ],
        "network": {"ip_address": "192.168.1.50", "routing_table": "default via 192.168.1.1"},
        "users": {"users": "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash"},
        "hardware": {
            "cpu": {"cores": 4, "threads": 8},
            "memory": {"total": "16.0 GB", "available": "8.0 GB"},
        },
        "os": {"os": "Linux", "detected_distro": "ubuntu"},
    }
    (export_dir / "config.json").write_text(json.dumps(sample_profile), encoding="utf-8")

    settings_file = tmp_path / "settings.json"
    settings_file.write_text(
        json.dumps(
            {
                "export_config_directory": str(export_dir),
                "output_directory": str(tmp_path / "output"),
                "log_file": "app.log",
                "logs_directory": str(tmp_path / "logs"),
                "log_level": "INFO",
                "enable_service_monitoring": True,
                "enable_network_monitoring": True,
                "enable_user_monitoring": True,
                "enable_software_monitoring": True,
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(analyzer_main, "get_export_dir", lambda _cfg=None: export_dir)
    monkeypatch.setattr(analyzer_main, "SETTINGS_PATH", settings_file)
    monkeypatch.setattr(settings_route, "load_config", lambda: analyzer_main.load_config(settings_file))
    monkeypatch.setattr(
        settings_route,
        "save_settings",
        lambda updates: analyzer_main.save_settings(updates, settings_path=settings_file),
    )

    gen_dir = tmp_path / "generator"
    snort_dir = gen_dir / "snort_config"
    snort_logs = snort_dir / "logs"
    snort_logs.mkdir(parents=True, exist_ok=True)
    alert_file = snort_logs / "alert"
    alert_file.write_text(
        '12/09-15:10:01.123456  [**] [1:1000001:0] Nmap SYN Scan detected [**] [Priority: 0] {TCP} 203.0.113.10:54321 -> 192.168.1.50:22\n',
        encoding="utf-8",
    )

    monkeypatch.setattr(generator_route, "GENERATOR_DIR", gen_dir)
    monkeypatch.setattr(generator_route, "DEFAULT_CONFIG_DIR", snort_dir)
    monkeypatch.setattr(setup_ids, "GENERATOR_DIR", gen_dir)
    monkeypatch.setattr(setup_ids, "DEFAULT_CONFIG_DIR", snort_dir)
    monkeypatch.setattr(
        generator_route,
        "generate_ids_files",
        lambda interface: setup_ids.generate_ids_files(
            interface=interface,
            output_dir=snort_dir,
            compose_path=gen_dir / "docker-compose.yml",
        ),
    )

    analyzer_log = tmp_path / "honeypot.log"
    analyzer_log.write_text(
        '2026-06-16 17:10:30,294 - INFO - Legacy analyzer startup\n'
        '{"timestamp": "2026-12-09T15:10:00+00:00", "level": "WARNING", "logger": "decoyhive.analyzer", "message": "Port scan warning", "trace_id": "abc123def456"}\n',
        encoding="utf-8",
    )
    ids_log = tmp_path / "decoyhive_ids.log"
    ids_log.write_text(
        '{"timestamp": "2026-12-09T15:11:00+00:00", "level": "INFO", "logger": "decoyhive.ids", "message": "Snort rules generated"}\n',
        encoding="utf-8",
    )

    monkeypatch.setattr(monitoring_route, "DEFAULT_ANALYZER_LOG", analyzer_log)
    monkeypatch.setattr(monitoring_route, "DEFAULT_IDS_LOG", ids_log)
    monkeypatch.setattr(
        monitoring_route,
        "parse_snort_alerts",
        lambda: network_switcher.parse_snort_alerts(alert_log_path=alert_file),
    )

    with TestClient(app) as test_client:
        yield test_client


def test_health_and_ready(client: TestClient) -> None:
    assert client.get("/api/health").json() == {"status": "ok"}
    assert client.get("/api/ready").json() == {"status": "ready"}


def test_analyze_profiles_and_run(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    latest = client.get("/api/analyze/latest")
    assert latest.status_code == 200
    assert latest.json()["profile"]["os"]["detected_distro"] == "ubuntu"

    monkeypatch.setattr(
        analyzer_main,
        "collect_system_profile",
        lambda _cfg: {
            "generated_at": "2026-12-09T16:00:00+00:00",
            "services": [{"port": 443, "service": "https", "pid": 300, "process_name": "nginx"}],
            "users": {"users": "root:x:0:0::/root:/bin/bash"},
            "hardware": {"cpu": {"cores": 2}, "memory": {"total": "8.0 GB"}},
            "os": {"os": "Linux", "detected_distro": "debian"},
        },
    )
    created = client.post("/api/analyze", json={"profile_id": "snap1"})
    assert created.status_code == 200
    assert created.json()["profile_id"] == "snap1"

    profiles = client.get("/api/analyze/profiles").json()["profiles"]
    assert any(p["profile_id"] == "snap1" for p in profiles)

    deleted = client.delete("/api/analyze/snap1")
    assert deleted.status_code == 200
    assert client.get("/api/analyze/snap1").status_code == 404


def test_settings_get_and_put(client: TestClient) -> None:
    res = client.get("/api/settings")
    assert res.status_code == 200
    assert res.json()["settings"]["log_level"] == "INFO"

    updated = client.put("/api/settings", json={"log_level": "DEBUG", "enable_user_monitoring": False})
    assert updated.status_code == 200
    assert updated.json()["settings"]["log_level"] == "DEBUG"
    assert updated.json()["settings"]["enable_user_monitoring"] is False


def test_generators_and_status(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    vag = client.post("/api/generate/vagrant", json={"profile_id": "config", "write_file": True})
    assert vag.status_code == 200
    assert 'config.vm.box = "ubuntu/focal64"' in vag.json()["vagrantfile"]

    monkeypatch.setattr(setup_ids, "get_ip_address", lambda iface: "127.0.0.1" if iface == "lo" else None)
    ids = client.post("/api/generate/ids", json={"interface": "lo"})
    assert ids.status_code == 200
    assert "Nmap SYN Scan detected" in ids.json()["local_rules_preview"]
    assert "image: frapsoft/snort" in ids.json()["docker_compose_preview"]

    status = client.get("/api/generate/status").json()
    assert status["vagrantfile_exists"] is True
    assert status["snort_rules_exists"] is True
    assert status["ids_compose_exists"] is True


def test_monitoring_alerts_logs_and_metrics(client: TestClient) -> None:
    alerts = client.get("/api/alerts").json()
    assert alerts["total_alerts"] == 1
    assert alerts["unique_attackers"] == ["203.0.113.10"]
    assert alerts["alerts"][0]["sid"] == "1000001"

    all_logs = client.get("/api/logs").json()
    assert all_logs["total"] == 3
    warn_logs = client.get("/api/logs?level=WARNING").json()
    assert warn_logs["total"] == 1
    assert warn_logs["entries"][0]["trace_id"] == "abc123def456"

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "decoyhive_detected_services_count" in metrics.text
    assert "http_requests_total" in metrics.text


def test_json_log_formatter() -> None:
    import logging

    formatter = JsonLogFormatter()
    record = logging.LogRecord("test", logging.INFO, __file__, 1, "hello", (), None)
    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["message"] == "hello"


def test_extract_honeypot_ip_from_brief_output() -> None:
    sample = (
        "lo               UNKNOWN        127.0.0.1/8 \n"
        "eth0             UP             10.0.2.15/24 metric 1024 \n"
        "eth1             UP             192.168.56.3/24 metric 1024 \n"
    )
    assert network_switcher._extract_ip_from_brief_output(sample) == "192.168.56.3"
    alt_sample = (
        "lo               UNKNOWN        127.0.0.1/8 \n"
        "enp0s3           UP             10.0.2.15/24 \n"
        "enp0s8           UP             192.168.56.10/24 \n"
    )
    assert network_switcher._extract_ip_from_brief_output(alt_sample) == "192.168.56.10"


def test_cross_platform_os_and_hw_info(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import platform
    import psutil
    from backend.analyzer.utils import hw_info, os_info

    release_file = tmp_path / "os-release"
    release_file.write_text('NAME="Debian GNU/Linux"\nID=debian\n', encoding="utf-8")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "release", lambda: "6.8.0")
    assert os_info.get_os_info(release_file)["detected_distro"] == "debian"

    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    assert os_info.get_os_info()["detected_distro"] == "macos"

    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(platform, "release", lambda: "11")
    assert os_info.get_os_info()["detected_distro"] == "windows 11"

    monkeypatch.setattr(psutil, "cpu_freq", lambda: None)
    info = hw_info.get_hardware_info()
    assert info["cpu"]["frequency"] == "N/A"


def test_docker_honeypot_and_firewall_drivers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from backend.generator import docker_gen, firewall

    monkeypatch.setattr(docker_gen, "_is_host_port_free", lambda p: p != 1716)
    sample = json.dumps(
        {
            "os": {"detected_distro": "ubuntu"},
            "services": [
                {"port": 22, "service": "ssh"},
                {"port": 8000, "service": "http-alt"},
                {"port": 1716, "service": "xmsg"},
                {"port": 9001, "service": "custom"},
            ],
        }
    )
    out = docker_gen.generate_docker_honeypot(sample, output_dir=tmp_path / "docker_hp")
    assert out["base_image"] == "ubuntu:24.04"
    compose_text = out["docker_compose_preview"]
    assert '"10022:22"' in compose_text
    assert '"18000:8000"' in compose_text
    assert '"11716:1716"' in compose_text
    assert '"9001:9001"' in compose_text

    assert firewall.get_firewall_driver(dry_run=True).name == "dry-run"
    assert firewall.LinuxIptablesDriver().build_redirect_commands("1.2.3.4", "10.0.0.2")[0][0] == "sudo"
    assert "pfctl" in firewall.MacOSPfDriver().build_redirect_commands("1.2.3.4", "10.0.0.2")[0][-1]
    assert firewall.WindowsNetshDriver().build_redirect_commands("1.2.3.4", "10.0.0.2", [22])[0][0] == "netsh"


def test_lifecycle_endpoints_and_api_key_guard(client: TestClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from backend import orchestrator
    from backend.api.routes import generator as gen_route

    docker_dir = tmp_path / "docker_honeypot"
    monkeypatch.setattr(gen_route, "DEFAULT_DOCKER_DIR", docker_dir)
    monkeypatch.setattr(orchestrator, "DEFAULT_DOCKER_DIR", docker_dir)

    gen_docker = client.post("/api/generate/docker", json={"profile_id": "config"})
    assert gen_docker.status_code == 200
    assert gen_docker.json()["distro"] == "ubuntu"

    status = client.get("/api/lifecycle/status")
    assert status.status_code == 200
    assert "host_os" in status.json()

    monkeypatch.setenv("DECOYHIVE_API_KEY", "secret-token")
    denied = client.post("/api/lifecycle/deploy", json={"mode": "docker", "execute": False})
    assert denied.status_code == 401

    allowed = client.post(
        "/api/lifecycle/deploy",
        headers={"X-API-Key": "secret-token"},
        json={"mode": "docker", "execute": False},
    )
    assert allowed.status_code == 200
    assert allowed.json()["decoy"]["mode"] == "docker"


def test_spa_serving_fallback(client: TestClient) -> None:
    root_res = client.get("/")
    assert root_res.status_code == 200
    assert "DecoyHive Control Plane" in root_res.text

    spa_res = client.get("/analysis")
    assert spa_res.status_code == 200
    assert "DecoyHive Control Plane" in spa_res.text

    missing_api = client.get("/api/nonexistent-endpoint")
    assert missing_api.status_code == 404


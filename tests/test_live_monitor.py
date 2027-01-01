"""Tests for Live Autonomous Telemetry and Socket Surveillance."""

import json
from pathlib import Path

import psutil
import pytest

from eri_core.live_monitor import (
    LiveConnectionRecord,
    build_live_network_artifact,
    get_live_system_connections,
    AutonomousTelemetryWatcher,
)
from eri_core.orchestrator import ERIOrchestrator
from integrations.network_adapter import NetworkAdapter


def test_get_live_system_connections():
    conns = get_live_system_connections(limit=20)
    assert isinstance(conns, list)
    if conns:
        assert isinstance(conns[0], LiveConnectionRecord)
        assert hasattr(conns[0], "process_name")
        assert hasattr(conns[0], "remote_ip")


def test_get_live_system_connections_reports_permission_errors(monkeypatch):
    def deny_connections(**kwargs):
        raise psutil.AccessDenied()

    monkeypatch.setattr("eri_core.live_monitor.psutil.net_connections", deny_connections)

    with pytest.raises(RuntimeError, match="Unable to inspect host network connections"):
        get_live_system_connections()


def test_build_live_network_artifact():
    mock_conns = [
        LiveConnectionRecord(
            pid=1234,
            process_name="suspicious_updater.exe",
            local_ip="192.168.1.100",
            local_port=54321,
            remote_ip="185.220.101.7",  # Known malicious C2 in threat intel
            remote_port=443,
            status="ESTABLISHED",
            is_private=False,
            is_suspicious=True,
            threat_description="Matched Cobalt Strike C2",
        ),
        LiveConnectionRecord(
            pid=5678,
            process_name="browser.exe",
            local_ip="192.168.1.100",
            local_port=54322,
            remote_ip="8.8.8.8",
            remote_port=443,
            status="ESTABLISHED",
            is_private=False,
            is_suspicious=False,
        ),
    ]
    artifact = build_live_network_artifact(mock_conns)
    assert artifact["live_telemetry"] is True
    assert "host" not in artifact
    assert "destination" not in artifact
    assert "protocol" not in artifact
    assert "interval_minutes" not in artifact
    assert "suspicious_updater.exe" in artifact["active_processes"]


def test_network_adapter_analyzes_live_telemetry(tmp_path):
    mock_conns = [
        LiveConnectionRecord(
            pid=9999,
            process_name="curl.exe",
            local_ip="10.0.0.5",
            local_port=49152,
            remote_ip="185.220.101.7",
            remote_port=443,
            status="ESTABLISHED",
            is_suspicious=True,
            threat_description="Matched Cobalt Strike C2",
        )
    ]
    artifact = build_live_network_artifact(mock_conns)
    telemetry_file = tmp_path / "live_snapshot.json"
    telemetry_file.write_text(json.dumps(artifact), encoding="utf-8")

    adapter = NetworkAdapter()
    result = adapter.analyze(telemetry_file)

    assert result.status == "completed"
    assert any(f["type"] == "live_socket_surveillance" for f in result.findings)
    assert any(f["type"] == "anomalous_outbound_connection" for f in result.findings)
    assert any(e["value"] == "185.220.101.7" for e in result.entities)


def test_telemetry_watcher(tmp_path):
    watcher = AutonomousTelemetryWatcher(watch_dir=tmp_path)
    # Empty dir
    assert watcher.check_for_new_artifacts() == []

    # Drop a file
    alert_file = tmp_path / "alert_101.log"
    alert_file.write_text("Failed login user=admin ip=10.0.0.1", encoding="utf-8")

    new_artifacts = watcher.check_for_new_artifacts()
    assert len(new_artifacts) == 1
    assert new_artifacts[0].name == "alert_101.log"

    # Repeated poll returns nothing (already processed)
    assert watcher.check_for_new_artifacts() == []

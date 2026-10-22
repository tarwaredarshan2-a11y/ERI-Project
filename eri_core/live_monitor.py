"""Live autonomous security watchdog & real-time telemetry monitor for ERI.

Enables ERI to operate as a real-world continuous security monitoring platform:
1. Live Network Connection Inspector: monitors real-time active system sockets (psutil).
2. Live Process-to-Network Threat Correlator: maps active processes to external IP endpoints.
3. Live Telemetry Drop Ingestor: continuously watches `data/live_telemetry/` for auto-ingestion.
4. Autonomous Investigation Dispatcher: triggers ERI multi-agent investigations on anomalies.
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from eri_core.pcap_parser import KNOWN_MALICIOUS_IPS, _is_private_ip


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class LiveConnectionRecord:
    pid: int | None
    process_name: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    status: str
    reverse_dns: str | None = None
    is_private: bool = False
    is_suspicious: bool = False
    threat_description: str | None = None


def get_live_system_connections(limit: int = 50) -> list[LiveConnectionRecord]:
    """Inspect active system sockets, resolving process names and external IP destinations."""
    records: list[LiveConnectionRecord] = []
    try:
        raw_conns = psutil.net_connections(kind="inet")
    except Exception as e:
        return []

    for conn in raw_conns:
        if not conn.raddr:
            continue

        r_ip = str(conn.raddr.ip)
        r_port = int(conn.raddr.port)
        l_ip = str(conn.laddr.ip) if conn.laddr else "0.0.0.0"
        l_port = int(conn.laddr.port) if conn.laddr else 0
        pid = conn.pid

        # Determine Process Name
        p_name = "System"
        if pid:
            try:
                p_name = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                p_name = f"PID:{pid}"

        # Filter out purely internal loopback connections for threat surveillance
        is_loopback = r_ip.startswith("127.") or r_ip in ("::1", "localhost")
        if is_loopback:
            continue

        is_priv = _is_private_ip(r_ip)
        is_suspicious = False
        threat_desc = None

        # Threat Intelligence Matching
        if r_ip in KNOWN_MALICIOUS_IPS:
            intel = KNOWN_MALICIOUS_IPS[r_ip]
            is_suspicious = True
            threat_desc = f"Matched Threat Intel: {intel['threat_name']} (Score: {intel['score']})"
        elif r_port in {4444, 1337, 6667, 8888, 9001} and not is_priv:
            is_suspicious = True
            threat_desc = f"Anomalous outbound port {r_port} commonly utilized by C2 frameworks."

        records.append(
            LiveConnectionRecord(
                pid=pid,
                process_name=p_name,
                local_ip=l_ip,
                local_port=l_port,
                remote_ip=r_ip,
                remote_port=r_port,
                status=conn.status,
                is_private=is_priv,
                is_suspicious=is_suspicious,
                threat_description=threat_desc,
            )
        )

        if len(records) >= limit:
            break

    return records


def build_live_network_artifact(connections: list[LiveConnectionRecord]) -> dict[str, Any]:
    """Convert live observed connections into an ERI-compatible network investigation payload."""
    unique_remotes = sorted({c.remote_ip for c in connections if not c.is_private})
    suspicious_conns = [c for c in connections if c.is_suspicious]

    primary_target = (
        suspicious_conns[0].remote_ip if suspicious_conns
        else (unique_remotes[0] if unique_remotes else "127.0.0.1")
    )

    payload = {
        "host": "192.168.1.100",  # Local host identifier
        "destination": primary_target,
        "connections": len(connections),
        "protocol": "TCP/TLS",
        "interval_minutes": 1,
        "monitored_live_connections": [
            {
                "process": c.process_name,
                "local": f"{c.local_ip}:{c.local_port}",
                "remote": f"{c.remote_ip}:{c.remote_port}",
                "status": c.status,
                "is_suspicious": c.is_suspicious,
                "threat": c.threat_description,
            }
            for c in connections[:25]
        ],
        "active_processes": sorted(list({c.process_name for c in connections})),
        "total_active_external_hosts": len(unique_remotes),
        "audit_timestamp": utc_now(),
        "live_telemetry": True,
    }
    return payload


class AutonomousTelemetryWatcher:
    """Monitors `data/live_telemetry/` directory for automatic artifact ingestion."""

    def __init__(self, watch_dir: str | Path | None = None) -> None:
        self.watch_dir = Path(watch_dir) if watch_dir else Path(__file__).resolve().parents[1] / "data" / "live_telemetry"
        self.watch_dir.mkdir(parents=True, exist_ok=True)
        self._stop_event = threading.Event()
        self._processed_files: set[str] = set()

    def check_for_new_artifacts(self) -> list[Path]:
        """Poll the watch directory for uninspected security artifacts."""
        new_files: list[Path] = []
        for file_path in self.watch_dir.iterdir():
            if file_path.is_file() and file_path.name not in self._processed_files:
                if not file_path.name.endswith(".tmp"):
                    new_files.append(file_path)
                    self._processed_files.add(file_path.name)
        return new_files

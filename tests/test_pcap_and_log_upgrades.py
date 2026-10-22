"""Tests for genuine PCAP parsing, deterministic log analysis, and demo presets."""

import pytest
from pathlib import Path

from eri_core.pcap_parser import create_sample_c2_pcap, parse_pcap_bytes, analyze_pcap_traffic
from eri_core.log_analyzer import analyze_security_logs
from eri_core.demo_cases import DEMO_SCENARIOS, get_demo_artifact_bytes
from eri_core.correlation import generate_correlation_graph_dot, correlate
from eri_core.orchestrator import ERIOrchestrator
from integrations.network_adapter import NetworkAdapter
from integrations.log_adapter import LogAdapter


def test_pcap_parser_and_beaconing_detection():
    data = create_sample_c2_pcap()
    assert len(data) > 100
    packets = parse_pcap_bytes(data)
    assert len(packets) >= 8

    traffic = analyze_pcap_traffic(packets)
    assert traffic["packet_count"] >= 8
    assert len(traffic["beaconing"]) > 0

    beacon = traffic["beaconing"][0]
    assert beacon["beacon_like"] is True
    assert beacon["destination_host"] == "185.220.101.7"
    assert beacon["jitter_percent"] < 10.0  # Very tight interval
    assert len(traffic["dns_queries"]) > 0
    assert any("duckdns.org" in d["domain"] for d in traffic["dns_queries"])


def test_network_adapter_analyzes_genuine_pcap(tmp_path):
    pcap_path = tmp_path / "test_beacon.pcap"
    pcap_path.write_bytes(create_sample_c2_pcap())

    adapter = NetworkAdapter()
    result = adapter.analyze(pcap_path)

    assert result.status == "completed"
    assert result.source_agent == "network-security-agent"
    assert any(f["type"] == "beaconing_detection" for f in result.findings)
    assert any(f["type"] == "dns_query_analysis" for f in result.findings)
    assert any(f["type"] == "ip_reputation" for f in result.findings)
    assert any(e["value"] == "185.220.101.7" for e in result.entities)
    assert result.metadata["format_analyzed"] == "PCAP"


def test_log_analyzer_detects_brute_force():
    sample_log = (
        "2026-10-22 10:00:01 sshd: Failed password for root from 192.168.1.50 port 3421\n"
        "2026-10-22 10:00:03 sshd: Failed password for root from 192.168.1.50 port 3422\n"
        "2026-10-22 10:00:05 sshd: Failed password for root from 192.168.1.50 port 3423\n"
        "2026-10-22 10:00:08 sshd: Accepted password for root from 192.168.1.50 port 3424\n"
    )
    analysis = analyze_security_logs(sample_log)
    assert analysis["entry_count"] == 4
    assert analysis["brute_force_detected"] is True
    assert analysis["brute_force_attacks"][0]["subsequent_success_observed"] is True
    assert analysis["brute_force_attacks"][0]["severity"] == "CRITICAL"
    assert any(e["value"] == "192.168.1.50" for e in analysis["entities"])


def test_log_adapter_supports_local_analysis(tmp_path):
    log_path = tmp_path / "auth.log"
    log_path.write_text(
        "10:01:00 Failed login user=admin ip=10.0.0.99\n"
        "10:01:02 Failed login user=admin ip=10.0.0.99\n"
        "10:01:04 Failed login user=admin ip=10.0.0.99\n",
        encoding="utf-8",
    )
    adapter = LogAdapter()
    result = adapter.analyze(log_path, allow_local_analysis=True)

    assert result.status == "completed"
    assert result.source_agent == "log-security-agent"
    assert any(f["type"] == "authentication_anomaly" for f in result.findings)
    assert any(e["value"] == "10.0.0.99" for e in result.entities)


def test_demo_scenarios_generate_valid_artifacts(tmp_path):
    orchestrator = ERIOrchestrator()
    for scenario_id in DEMO_SCENARIOS:
        filename, raw_bytes = get_demo_artifact_bytes(scenario_id)
        assert len(raw_bytes) > 0
        file_path = tmp_path / filename
        file_path.write_bytes(raw_bytes)

        report = orchestrator.investigate(
            file_path,
            synthetic=True,
            allow_local_analysis=True,
        )
        assert report["assessment"]["status"] in {"completed", "partial"}
        assert len(report["execution_trace"]) >= 1
        assert "observations" in report["assessment"]
        assert "interpretations" in report["assessment"]


def test_correlation_graph_dot_generation():
    from eri_core.evidence_schema import EvidenceRecord
    ev1 = EvidenceRecord(
        evidence_id="EVD-0001",
        source_agent="email-security-agent",
        input_ref="email:test.eml",
        finding_type="attachment_analysis",
        raw_finding={"severity": "HIGH"},
        analysis_status="completed",
        entities=[{"type": "ip", "value": "185.220.101.7"}],
    )
    ev2 = EvidenceRecord(
        evidence_id="EVD-0002",
        source_agent="network-security-agent",
        input_ref="network:test.pcap",
        finding_type="beaconing_detection",
        raw_finding={"severity": "HIGH"},
        analysis_status="completed",
        entities=[{"type": "ip", "value": "185.220.101.7"}],
    )
    correlations = correlate([ev1, ev2])
    dot = generate_correlation_graph_dot([ev1, ev2], correlations)
    assert "digraph ERI_Evidence_Graph" in dot
    assert "EVD-0001" in dot
    assert "EVD-0002" in dot
    assert "185.220.101.7" in dot

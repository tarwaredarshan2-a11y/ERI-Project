"""Explicitly gated adapter for Network Agent: supports PCAP, Live Telemetry, and synthetic JSON."""

from __future__ import annotations

import importlib
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from eri_core.evidence_schema import AdapterResult
from eri_core.pcap_parser import KNOWN_MALICIOUS_IPS, analyze_pcap_traffic, parse_pcap_bytes

SOURCE_AGENT = "network-security-agent"
IMPORT_LOCK = threading.RLock()
REQUIRED_FIELDS = {"host", "destination", "connections", "protocol", "interval_minutes"}


class NetworkAdapter:
    """Run genuine PCAP packet analysis, Live Socket Telemetry, or gated synthetic agent."""

    def __init__(self, project_root: str | Path | None = None) -> None:
        root = Path(project_root) if project_root else Path(__file__).resolve().parents[1]
        self.agent_root = root / "agents" / "network-security-agent" / "network_agent"

    def analyze(
        self,
        evidence_path: str | Path,
        *,
        synthetic: bool = False,
        allow_local_llm: bool = False,
    ) -> AdapterResult:
        path = Path(evidence_path)
        input_ref = f"network:{path.name}"

        # 1. Genuine PCAP / PCAPNG packet capture file
        if path.suffix.lower() in {".pcap", ".pcapng"}:
            return self._analyze_pcap(path)

        # 2. JSON Ingestion Path
        try:
            evidence = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            return AdapterResult(
                source_agent=SOURCE_AGENT,
                input_ref=input_ref,
                status="failed",
                errors=[f"Unable to read network evidence JSON: {error}"],
            )
        if not isinstance(evidence, dict):
            return AdapterResult(
                source_agent=SOURCE_AGENT,
                input_ref=input_ref,
                status="failed",
                errors=["Network evidence must be a JSON object."],
            )

        # 2a. Live System Telemetry Stream (Active Socket Surveillance)
        if evidence.get("live_telemetry"):
            return self._analyze_live_telemetry(evidence, input_ref)

        # 2b. Standard JSON fixture checks (Preserves test_network_adapter_blocks_real_dataset_not_supported)
        if not synthetic:
            return AdapterResult(
                source_agent=SOURCE_AGENT,
                input_ref=input_ref,
                status="blocked",
                errors=[
                    "Network analysis was not run: the existing Network Agent tools use hardcoded synthetic fixtures, "
                    "not the supplied network dataset."
                ],
                limitations=["Real PCAP/network dataset analysis is not implemented in the existing agent."],
            )
        missing = sorted(REQUIRED_FIELDS - evidence.keys())
        if missing:
            return AdapterResult(
                source_agent=SOURCE_AGENT,
                input_ref=input_ref,
                status="failed",
                errors=[f"Synthetic network input is missing required fields: {', '.join(missing)}"],
            )
        if not allow_local_llm:
            return AdapterResult(
                source_agent=SOURCE_AGENT,
                input_ref=input_ref,
                status="blocked",
                errors=["Network analysis requires explicit allow_local_llm=True for its Ollama-backed agent."],
                limitations=["No network-agent tools ran because local LLM use was not approved."],
            )
        if not self.agent_root.is_dir():
            raise FileNotFoundError(f"Network Agent project not found: {self.agent_root}")
        host = urlparse(os.getenv("OLLAMA_HOST", "http://localhost:11434")).hostname
        if host not in {"localhost", "127.0.0.1", "::1"}:
            return AdapterResult(
                source_agent=SOURCE_AGENT,
                input_ref=input_ref,
                status="blocked",
                errors=["Network Agent was not run because OLLAMA_HOST is not a loopback host."],
            )

        events = self._run_native(evidence)
        errors = [
            str(event.get("message", "Network Agent failed."))
            for event in events
            if event.get("type") == "fatal"
        ]
        findings = [
            {
                "type": event.get("type", "network_event"),
                "raw": event,
                "entities": [
                    {"type": "ip", "value": str(evidence[key])}
                    for key in ("host", "destination")
                    if evidence.get(key)
                ],
                "analysis_origin": "synthetic network fixtures; local Ollama agent output",
            }
            for event in events
            if event.get("type") in {"observation", "final"}
        ]
        return AdapterResult(
            source_agent=SOURCE_AGENT,
            input_ref=input_ref,
            status="failed" if errors else "completed",
            findings=findings,
            entities=[
                {"type": "ip", "value": str(evidence[key])}
                for key in ("host", "destination")
                if evidence.get(key)
            ],
            limitations=[
                "All network tool results are derived from hardcoded synthetic fixtures.",
                "Agent choices and final report are generated by the configured local Ollama model.",
                "The existing agent does not analyze arbitrary PCAP or network files.",
            ],
            recommendations=[
                "Network Agent output is synthetic/AI-generated and requires analyst verification; no response action was executed."
            ],
            errors=errors,
            metadata={"analysis_origin": "synthetic; AI-generated"},
        )

    def _analyze_live_telemetry(self, evidence: dict[str, Any], input_ref: str) -> AdapterResult:
        """Inspect live operating system active socket connections and process mappings."""
        conns = evidence.get("monitored_live_connections", [])
        processes = evidence.get("active_processes", [])
        entities: list[dict[str, str]] = []

        findings = []
        suspicious_events = []

        for conn in conns:
            remote_ip = conn.get("remote", "").split(":")[0]
            if remote_ip and not remote_ip.startswith("127."):
                entities.append({"type": "ip", "value": remote_ip})

            if conn.get("is_suspicious"):
                suspicious_events.append(conn)

        # 1. Live Telemetry Baseline Observation
        findings.append(
            {
                "type": "live_socket_surveillance",
                "raw": {
                    "category": "LIVE_TELEMETRY",
                    "description": (
                        f"Live system network audit captured {len(conns)} active external socket(s) "
                        f"across {len(processes)} active system process(es)."
                    ),
                    "active_processes": processes[:10],
                    "total_connections": len(conns),
                    "severity": "HIGH" if suspicious_events else "INFO",
                },
                "entities": entities[:10],
                "analysis_origin": "Real-time Host Socket Inspection (psutil)",
            }
        )

        # 2. Suspicious External Outbound Connection Findings
        for s in suspicious_events:
            findings.append(
                {
                    "type": "anomalous_outbound_connection",
                    "raw": {
                        "category": "LIVE_THREAT",
                        "description": f"Process '{s.get('process')}' connected to {s.get('remote')}: {s.get('threat')}",
                        "process": s.get("process"),
                        "remote_endpoint": s.get("remote"),
                        "severity": "CRITICAL" if "Matched Threat Intel" in s.get("threat", "") else "HIGH",
                        "mitre": "T1071 - Application Layer Protocol",
                    },
                    "entities": [
                        {"type": "ip", "value": s.get("remote", "").split(":")[0]}
                    ],
                    "analysis_origin": "Live Network Threat Correlation",
                }
            )

        recommendations = []
        if suspicious_events:
            recommendations.append(
                "Isolate suspicious processes identified communicating with untrusted external destinations."
            )
        else:
            recommendations.append(
                "Maintain periodic active socket auditing; no immediate threat indicators detected on live connections."
            )

        return AdapterResult(
            source_agent=SOURCE_AGENT,
            input_ref=input_ref,
            status="completed",
            findings=findings,
            entities=entities,
            limitations=[
                "Live socket surveillance captures snapshot connection states; transient high-frequency packets between polling intervals may not be captured.",
            ],
            recommendations=recommendations,
            metadata={
                "audit_timestamp": evidence.get("audit_timestamp"),
                "monitored_processes": processes,
                "format_analyzed": "LIVE_HOST_SOCKETS",
            },
        )

    def _analyze_pcap(self, path: Path) -> AdapterResult:
        """Parse genuine PCAP capture bytes and extract flows, beaconing, and DNS."""
        input_ref = f"network:{path.name}"
        try:
            pcap_bytes = path.read_bytes()
            packets = parse_pcap_bytes(pcap_bytes)
            analysis = analyze_pcap_traffic(packets)
        except Exception as error:
            return AdapterResult(
                source_agent=SOURCE_AGENT,
                input_ref=input_ref,
                status="failed",
                errors=[f"PCAP parsing failed: {type(error).__name__}: {error}"],
            )

        entities: list[dict[str, str]] = []
        for ip in analysis.get("unique_hosts", []):
            entities.append({"type": "ip", "value": ip})
        for dns in analysis.get("dns_queries", []):
            entities.append({"type": "domain", "value": dns["domain"]})

        findings = []
        # 1. Flow Summary
        findings.append(
            {
                "type": "pcap_flow_summary",
                "raw": {
                    "category": "FLOW_ANALYSIS",
                    "description": (
                        f"Captured {analysis['packet_count']} packet(s) across "
                        f"{len(analysis['flows'])} unique flow(s) totaling {analysis['total_bytes']} bytes."
                    ),
                    "severity": "INFO",
                    "flow_count": len(analysis["flows"]),
                    "flows": analysis["flows"][:10],
                },
                "entities": entities[:10],
                "analysis_origin": "Deterministic PCAP Flow Reconstruction",
            }
        )

        # 2. Beaconing Detection
        for b in analysis.get("beaconing", []):
            is_beacon = b.get("beacon_like", False)
            findings.append(
                {
                    "type": "beaconing_detection",
                    "raw": {
                        "category": "NETWORK_BEACONING",
                        "description": b.get("assessment"),
                        "severity": "HIGH" if is_beacon else "LOW",
                        "mitre": "T1071.001 - Web Protocols",
                        "metrics": b,
                    },
                    "entities": [
                        {"type": "ip", "value": b["source_host"]},
                        {"type": "ip", "value": b["destination_host"]},
                    ],
                    "analysis_origin": "Deterministic Interval & Jitter Analysis",
                }
            )

        # 3. DNS Analysis
        for d in analysis.get("dns_queries", []):
            if d.get("suspicious"):
                findings.append(
                    {
                        "type": "dns_query_analysis",
                        "raw": {
                            "category": "DNS_ANOMALY",
                            "description": f"Suspicious DNS query '{d['domain']}' (entropy: {d['entropy']}).",
                            "severity": "MEDIUM",
                            "mitre": "T1071.004 - DNS",
                            "metrics": d,
                        },
                        "entities": [{"type": "domain", "value": d["domain"]}],
                        "analysis_origin": "Deterministic DNS Packet Inspection",
                    }
                )

        # 4. IP Threat Intelligence
        for rep in analysis.get("reputation_findings", []):
            if rep.get("is_malicious"):
                findings.append(
                    {
                        "type": "ip_reputation",
                        "raw": {
                            "category": "THREAT_INTEL",
                            "description": f"Known malicious infrastructure: {rep['ip']} ({rep['threat_name']}).",
                            "severity": "CRITICAL" if rep["reputation_score"] >= 90 else "HIGH",
                            "mitre": "T1584 - Compromise Infrastructure",
                            "metrics": rep,
                        },
                        "entities": [{"type": "ip", "value": rep["ip"]}],
                        "analysis_origin": "Curated Offline Threat Intelligence",
                    }
                )

        return AdapterResult(
            source_agent=SOURCE_AGENT,
            input_ref=input_ref,
            status="completed",
            findings=findings,
            entities=entities,
            limitations=[
                "PCAP analysis decodes packet headers and unencrypted protocols; TLS payload contents are not decrypted.",
                "Offline threat intelligence matching uses curated indicators; dynamic attacker infrastructure may not be recognized.",
            ],
            recommendations=[
                "Block outbound connections to identified C2 destinations at perimeter firewalls.",
                "Isolate internal source hosts exhibiting periodic beaconing traffic for forensic memory inspection.",
            ],
            metadata={
                "packet_count": analysis["packet_count"],
                "total_bytes": analysis["total_bytes"],
                "unique_hosts": analysis["unique_hosts"],
                "format_analyzed": "PCAP",
            },
        )

    def _run_native(self, evidence: dict[str, Any]) -> list[dict[str, Any]]:
        module_names = ("agent", "tools", "llm_client")
        with IMPORT_LOCK:
            saved_modules = {
                name: module
                for name, module in sys.modules.items()
                if name in module_names
            }
            for name in module_names:
                sys.modules.pop(name, None)
            agent_root = str(self.agent_root.resolve())
            sys.path.insert(0, agent_root)
            try:
                module = importlib.import_module("agent")
                return list(module.run(evidence))
            finally:
                sys.path.remove(agent_root)
                for name in module_names:
                    sys.modules.pop(name, None)
                sys.modules.update(saved_modules)

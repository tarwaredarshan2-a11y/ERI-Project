"""
ERI Network Security Agent
Safe synthetic network-security tools.

NO real IP is contacted.
NO scanning is performed.
NO packets are sent.
"""

IP_REPUTATION = {
    "185.220.101.7": {
        "score": 92,
        "malicious": True,
        "categories": ["Possible C2", "Malware infrastructure"],
    },
    "45.155.205.233": {
        "score": 88,
        "malicious": True,
        "categories": ["Possible C2", "Botnet infrastructure"],
    },
    "8.8.8.8": {
        "score": 2,
        "malicious": False,
        "categories": [],
    },
}

RELATED_HOSTS = {
    "185.220.101.7": [
        "192.168.1.24",
        "192.168.1.31",
        "192.168.1.42",
    ],
    "45.155.205.233": [
        "192.168.1.24"
    ],
    "8.8.8.8": [
        "192.168.1.50"
    ],
}

NETWORK_LOGS = {
    "192.168.1.24": [
        {
            "time": "14:05",
            "event": "outbound_connection",
            "dst": "185.220.101.7",
            "port": 443,
            "bytes_out": 2100,
            "bytes_in": 320,
        },
        {
            "time": "14:10",
            "event": "outbound_connection",
            "dst": "185.220.101.7",
            "port": 443,
            "bytes_out": 2200,
            "bytes_in": 310,
        },
        {
            "time": "14:15",
            "event": "outbound_connection",
            "dst": "185.220.101.7",
            "port": 443,
            "bytes_out": 2150,
            "bytes_in": 330,
        },
        {
            "time": "14:20",
            "event": "outbound_connection",
            "dst": "185.220.101.7",
            "port": 443,
            "bytes_out": 2180,
            "bytes_in": 300,
        },
        {
            "time": "14:25",
            "event": "outbound_connection",
            "dst": "185.220.101.7",
            "port": 443,
            "bytes_out": 2190,
            "bytes_in": 315,
        },
        {
            "time": "14:30",
            "event": "outbound_connection",
            "dst": "185.220.101.7",
            "port": 443,
            "bytes_out": 2170,
            "bytes_in": 325,
        },
        {
            "time": "14:31",
            "event": "large_upload",
            "dst": "45.155.205.233",
            "port": 443,
            "bytes_out": 48000000,
            "bytes_in": 1200,
        },
    ]
}

DNS_DATA = {
    "192.168.1.24": [
        "xk29fj2.duckdns.org",
        "update-cdn-cache.net",
        "api.company.com",
        "login.microsoft.com",
    ]
}


def analyze_pcap(host, destination=None):
    logs = NETWORK_LOGS.get(host, [])

    if destination:
        logs = [
            x for x in logs
            if x["dst"] == destination
        ]

    return {
        "tool": "analyze_pcap",
        "host": host,
        "destination": destination,
        "connection_count": len(logs),
        "unique_destinations": sorted(
            list(set(x["dst"] for x in logs))
        ),
        "protocol": "TCP/TLS",
        "bytes_out": sum(x["bytes_out"] for x in logs),
        "bytes_in": sum(x["bytes_in"] for x in logs),
        "status": "Synthetic PCAP-derived evidence",
    }


def detect_beaconing(
    host,
    destination,
    connections=12,
    interval_minutes=5.0,
):
    connections = int(connections)
    interval_seconds = float(interval_minutes) * 60

    jitter_seconds = 4.0

    jitter_percent = (
        jitter_seconds / interval_seconds * 100
        if interval_seconds
        else 100
    )

    beacon_like = (
        connections >= 8
        and jitter_percent < 15
    )

    return {
        "tool": "detect_beaconing",
        "host": host,
        "destination": destination,
        "connections_analyzed": connections,
        "mean_interval_seconds": round(
            interval_seconds,
            2
        ),
        "jitter_seconds": jitter_seconds,
        "jitter_percent": round(
            jitter_percent,
            2
        ),
        "beacon_like": beacon_like,
        "explanation": (
            "Periodic communication resembles beaconing; "
            "this alone does not prove C2."
            if beacon_like
            else
            "Traffic does not show a strong periodic beacon pattern."
        ),
    }


def check_ip_reputation(ip):
    data = IP_REPUTATION.get(
        ip,
        {
            "score": 5,
            "malicious": False,
            "categories": [],
        },
    )

    return {
        "tool": "check_ip_reputation",
        "ip": ip,
        "reputation_score": data["score"],
        "known_malicious": data["malicious"],
        "categories": data["categories"],
        "source": "SIMULATED THREAT INTELLIGENCE",
    }


def find_related_hosts(destination):
    hosts = RELATED_HOSTS.get(
        destination,
        []
    )

    return {
        "tool": "find_related_hosts",
        "destination": destination,
        "related_hosts": hosts,
        "host_count": len(hosts),
    }


def analyze_ports(host):
    if host == "192.168.1.24":
        ports = [
            22,
            23,
            80,
            135,
            139,
            443,
            445,
            3389,
            8080,
        ]

        return {
            "tool": "analyze_ports",
            "host": host,
            "ports": ports,
            "port_count": len(ports),
            "scan_detected": True,
            "explanation":
                "Multiple ports show synthetic probing "
                "consistent with reconnaissance.",
        }

    return {
        "tool": "analyze_ports",
        "host": host,
        "ports": [443],
        "port_count": 1,
        "scan_detected": False,
        "explanation":
            "No multi-port scanning pattern detected.",
    }


def analyze_dns(host):
    domains = DNS_DATA.get(
        host,
        []
    )

    suspicious = [
        d for d in domains
        if d in [
            "xk29fj2.duckdns.org",
            "update-cdn-cache.net",
        ]
    ]

    return {
        "tool": "analyze_dns",
        "host": host,
        "queries_analyzed": len(domains),
        "suspicious_domains": suspicious,
        "nxdomain_spike": False,
        "explanation":
            "Synthetic DNS evidence contains suspicious/high-entropy domains."
            if suspicious
            else
            "No significant DNS anomaly detected.",
    }


def search_network_logs(host, destination=None):
    logs = NETWORK_LOGS.get(
        host,
        []
    )

    if destination:
        logs = [
            x for x in logs
            if x["dst"] == destination
        ]

    large_uploads = [
        x for x in logs
        if x["event"] == "large_upload"
    ]

    return {
        "tool": "search_network_logs",
        "host": host,
        "destination": destination,
        "matching_events": logs,
        "historical_events": len(logs),
        "large_upload_events": large_uploads,
        "possible_exfiltration":
            len(large_uploads) > 0,
    }


def request_log_agent_investigation(
    host,
    reason,
):
    """
    Simulated future A2A integration.
    No real endpoint is contacted.
    """

    if host == "192.168.1.24":
        findings = [
            "Unsigned executable observed before first beacon",
            "Process-to-network relationship matches flagged destination",
        ]

        return {
            "tool":
                "request_log_agent_investigation",
            "from_agent":
                "Network Agent",
            "to_agent":
                "Log Agent (SIMULATED)",
            "host": host,
            "endpoint_findings": findings,
            "verdict":
                "Endpoint evidence corroborates the network hypothesis.",
            "reason": reason,
        }

    return {
        "tool":
            "request_log_agent_investigation",
        "from_agent":
            "Network Agent",
        "to_agent":
            "Log Agent (SIMULATED)",
        "host": host,
        "endpoint_findings":
            ["No suspicious endpoint evidence."],
        "verdict":
            "No endpoint corroboration.",
        "reason": reason,
    }


def get_mitre_context(topic):
    knowledge = {
        "beaconing": {
            "id": "T1071.001",
            "name":
                "Application Layer Protocol: Web Protocols",
            "description":
                "Periodic HTTPS communication can be associated with C2.",
        },
        "port_scan": {
            "id": "T1046",
            "name":
                "Network Service Scanning",
            "description":
                "Multi-port probing can indicate reconnaissance.",
        },
        "exfiltration": {
            "id": "T1041",
            "name":
                "Exfiltration Over C2 Channel",
            "description":
                "Outbound transfer may be associated with exfiltration.",
        },
    }

    return {
        "tool": "get_mitre_context",
        "topic": topic,
        "context":
            knowledge.get(
                topic,
                {
                    "id": "N/A",
                    "name": "No local mapping",
                    "description": "",
                },
            ),
    }


TOOLS = {
    "analyze_pcap":
        analyze_pcap,

    "detect_beaconing":
        detect_beaconing,

    "check_ip_reputation":
        check_ip_reputation,

    "find_related_hosts":
        find_related_hosts,

    "analyze_ports":
        analyze_ports,

    "analyze_dns":
        analyze_dns,

    "search_network_logs":
        search_network_logs,

    "request_log_agent_investigation":
        request_log_agent_investigation,

    "get_mitre_context":
        get_mitre_context,
}


TOOL_DESCRIPTIONS = {
    "analyze_pcap":
        "Summarize network traffic.",

    "detect_beaconing":
        "Analyze connection periodicity and jitter.",

    "check_ip_reputation":
        "Check simulated destination reputation.",

    "find_related_hosts":
        "Find other internal hosts contacting the destination.",

    "analyze_ports":
        "Check for multi-port reconnaissance.",

    "analyze_dns":
        "Analyze DNS activity for suspicious domains.",

    "search_network_logs":
        "Search historical network activity.",

    "request_log_agent_investigation":
        "Request simulated endpoint corroboration.",

    "get_mitre_context":
        "Retrieve supporting MITRE ATT&CK context.",

    "finalize":
        "Finalize when sufficient evidence is available.",
}
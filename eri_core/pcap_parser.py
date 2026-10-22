"""Pure-Python PCAP & PCAPNG binary packet parser and network security analyzer.

This module provides offline, zero-dependency packet decoding, flow aggregation,
mathematical beaconing detection, DNS query extraction, and IP reputation classification.
It does not contact any external servers and does not execute network traffic.
"""

from __future__ import annotations

import math
import socket
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Standard PCAP Magic Numbers
PCAP_MAGIC_MICRO_BE = 0xA1B2C3D4  # Big-Endian microsecond
PCAP_MAGIC_MICRO_LE = 0xD4C3B2A1  # Little-Endian microsecond
PCAP_MAGIC_NANO_BE = 0xA1B23C4D   # Big-Endian nanosecond
PCAP_MAGIC_NANO_LE = 0x4D3CB2A1   # Little-Endian nanosecond
PCAPNG_MAGIC = 0x0A0D0D0A         # PCAPNG Section Header Block

# IP Protocols
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

# Offline IP Threat Intelligence & Classification
KNOWN_MALICIOUS_IPS: dict[str, dict[str, Any]] = {
    "185.220.101.7": {
        "score": 92,
        "threat_name": "Cobalt Strike / QakBot C2",
        "categories": ["Command & Control", "Malware Infrastructure"],
        "known_malicious": True,
    },
    "45.155.205.233": {
        "score": 88,
        "threat_name": "Mirai / Mozi Botnet Staging",
        "categories": ["Botnet Infrastructure", "Data Exfiltration Target"],
        "known_malicious": True,
    },
    "194.26.29.112": {
        "score": 85,
        "threat_name": "Ransomware Affiliated Drop Server",
        "categories": ["Data Staging", "Ransomware C2"],
        "known_malicious": True,
    },
    "8.8.8.8": {
        "score": 0,
        "threat_name": "Google Public DNS",
        "categories": ["Legitimate Resolver"],
        "known_malicious": False,
    },
    "1.1.1.1": {
        "score": 0,
        "threat_name": "Cloudflare Public DNS",
        "categories": ["Legitimate Resolver"],
        "known_malicious": False,
    },
}

KNOWN_SUSPICIOUS_DOMAINS: set[str] = {
    "xk29fj2.duckdns.org",
    "update-cdn-cache.net",
    "secure-verify-auth.com",
    "office365-login-verify.top",
    "payload-delivery.cloud",
}


def _is_private_ip(ip_str: str) -> bool:
    """Determine if an IPv4 address is an RFC 1918 private address."""
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if octets[0] == 10:
        return True
    if octets[0] == 172 and 16 <= octets[1] <= 31:
        return True
    if octets[0] == 192 and octets[1] == 168:
        return True
    if octets[0] == 127:
        return True
    return False


def _calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy for domain name randomness detection."""
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1
    entropy = 0.0
    text_len = len(text)
    for count in freq.values():
        p = count / text_len
        entropy -= p * math.log2(p)
    return round(entropy, 3)


@dataclass
class PacketRecord:
    timestamp: float  # Unix timestamp with fractional seconds
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    length: int
    tcp_flags: dict[str, bool] = field(default_factory=dict)
    dns_query: str | None = None


@dataclass
class NetworkFlow:
    flow_id: str
    src_ip: str
    dst_ip: str
    protocol: str
    dst_port: int
    packet_count: int = 0
    total_bytes: int = 0
    start_time: float = 0.0
    end_time: float = 0.0
    timestamps: list[float] = field(default_factory=list)


def _decode_dns_qname(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS QNAME handling standard length-prefixed labels."""
    labels: list[str] = []
    idx = offset
    visited_ptrs = set()
    next_idx = None

    while idx < len(data):
        length = data[idx]
        if length == 0:
            idx += 1
            break
        # Pointer check (top 2 bits set: 0xc0)
        if (length & 0xC0) == 0xC0:
            if idx + 1 >= len(data):
                break
            ptr_offset = ((length & 0x3F) << 8) | data[idx + 1]
            if next_idx is None:
                next_idx = idx + 2
            if ptr_offset in visited_ptrs or ptr_offset >= len(data):
                break
            visited_ptrs.add(ptr_offset)
            idx = ptr_offset
            continue
        idx += 1
        if idx + length > len(data):
            break
        label = data[idx : idx + length].decode("ascii", errors="replace")
        labels.append(label)
        idx += length

    domain = ".".join(labels)
    final_offset = next_idx if next_idx is not None else idx
    return domain, final_offset


def parse_pcap_bytes(data: bytes) -> list[PacketRecord]:
    """Parse raw bytes of a PCAP file into structured PacketRecords."""
    if len(data) < 24:
        raise ValueError("File is too short to be a valid PCAP (under 24 bytes).")

    magic = struct.unpack(">I", data[:4])[0]
    is_little_endian = False
    is_nanosecond = False

    if magic == PCAP_MAGIC_MICRO_BE:
        is_little_endian = False
        is_nanosecond = False
    elif magic == PCAP_MAGIC_MICRO_LE:
        is_little_endian = True
        is_nanosecond = False
    elif magic == PCAP_MAGIC_NANO_BE:
        is_little_endian = False
        is_nanosecond = True
    elif magic == PCAP_MAGIC_NANO_LE:
        is_little_endian = True
        is_nanosecond = True
    elif magic == PCAPNG_MAGIC:
        return _parse_pcapng_bytes(data)
    else:
        raise ValueError(
            f"Invalid PCAP magic number: 0x{magic:08x}. Expected PCAP or PCAPNG header."
        )

    endian = "<" if is_little_endian else ">"
    _, _, _, _, _, _, link_type = struct.unpack(f"{endian}IHHIIII", data[:24])

    offset = 24
    packets: list[PacketRecord] = []

    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, _ = struct.unpack(
            f"{endian}IIII", data[offset : offset + 16]
        )
        offset += 16
        if offset + incl_len > len(data):
            break
        packet_payload = data[offset : offset + incl_len]
        offset += incl_len

        frac_divisor = 1_000_000_000.0 if is_nanosecond else 1_000_000.0
        pkt_time = ts_sec + (ts_usec / frac_divisor)

        # Handle Link Type
        # 1 = Ethernet (14-byte MAC header)
        # 101 or 12 = Raw IP (0-byte MAC header)
        # 0 = Loopback (4-byte header)
        ip_payload = None
        if link_type == 1:
            if len(packet_payload) >= 14:
                eth_type = struct.unpack(">H", packet_payload[12:14])[0]
                if eth_type == 0x0800:  # IPv4
                    ip_payload = packet_payload[14:]
        elif link_type in (12, 101):
            ip_payload = packet_payload
        elif link_type == 0:
            if len(packet_payload) >= 4:
                ip_payload = packet_payload[4:]

        if not ip_payload or len(ip_payload) < 20:
            continue

        # IPv4 Header
        ver_ihl = ip_payload[0]
        version = ver_ihl >> 4
        if version != 4:
            continue
        ihl = (ver_ihl & 0x0F) * 4
        if len(ip_payload) < ihl:
            continue

        proto_num = ip_payload[9]
        src_ip = socket.inet_ntoa(ip_payload[12:16])
        dst_ip = socket.inet_ntoa(ip_payload[16:20])
        transport_payload = ip_payload[ihl:]

        protocol_str = "OTHER"
        src_port = 0
        dst_port = 0
        tcp_flags: dict[str, bool] = {}
        dns_query = None

        if proto_num == PROTO_TCP and len(transport_payload) >= 20:
            protocol_str = "TCP"
            src_port, dst_port, _, _, flags_raw = struct.unpack(
                ">HHIIH", transport_payload[:14]
            )
            tcp_flags = {
                "SYN": bool(flags_raw & 0x02),
                "ACK": bool(flags_raw & 0x10),
                "FIN": bool(flags_raw & 0x01),
                "RST": bool(flags_raw & 0x04),
                "PSH": bool(flags_raw & 0x08),
            }
        elif proto_num == PROTO_UDP and len(transport_payload) >= 8:
            protocol_str = "UDP"
            src_port, dst_port = struct.unpack(">HH", transport_payload[:4])
            udp_data = transport_payload[8:]
            if (dst_port == 53 or src_port == 53) and len(udp_data) >= 12:
                # DNS message header
                protocol_str = "DNS"
                _, _, qdcount = struct.unpack(">HHH", udp_data[:6])
                if qdcount > 0:
                    domain, _ = _decode_dns_qname(udp_data, 12)
                    if domain:
                        dns_query = domain
        elif proto_num == PROTO_ICMP:
            protocol_str = "ICMP"

        packets.append(
            PacketRecord(
                timestamp=pkt_time,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=protocol_str,
                src_port=src_port,
                dst_port=dst_port,
                length=incl_len,
                tcp_flags=tcp_flags,
                dns_query=dns_query,
            )
        )

    return packets


def _parse_pcapng_bytes(data: bytes) -> list[PacketRecord]:
    """Minimal PCAPNG block decoder for Enhanced Packet Blocks (type 0x00000006)."""
    offset = 0
    packets: list[PacketRecord] = []

    while offset + 8 <= len(data):
        block_type, block_len = struct.unpack("<II", data[offset : offset + 8])
        if block_len < 12 or offset + block_len > len(data):
            break
        block_body = data[offset + 8 : offset + block_len - 4]
        offset += block_len

        # Type 6: Enhanced Packet Block (EPB)
        if block_type == 0x00000006 and len(block_body) >= 20:
            _, ts_high, ts_low, cap_len, orig_len = struct.unpack(
                "<IIIII", block_body[:20]
            )
            raw_ts = (ts_high << 32) | ts_low
            pkt_time = raw_ts / 1_000_000.0  # default microsecond resolution
            pkt_data = block_body[20 : 20 + cap_len]
            if len(pkt_data) >= 14:
                eth_type = struct.unpack(">H", pkt_data[12:14])[0]
                if eth_type == 0x0800 and len(pkt_data) >= 34:
                    ip_part = pkt_data[14:]
                    proto = ip_part[9]
                    src_ip = socket.inet_ntoa(ip_part[12:16])
                    dst_ip = socket.inet_ntoa(ip_part[16:20])
                    packets.append(
                        PacketRecord(
                            timestamp=pkt_time,
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            protocol="TCP" if proto == 6 else ("UDP" if proto == 17 else "IP"),
                            src_port=0,
                            dst_port=0,
                            length=cap_len,
                        )
                    )
    return packets


def analyze_pcap_traffic(packets: list[PacketRecord]) -> dict[str, Any]:
    """Perform comprehensive network analysis across flows, beaconing, and DNS."""
    if not packets:
        return {
            "packet_count": 0,
            "flows": [],
            "beaconing": [],
            "dns_queries": [],
            "reputation_findings": [],
            "summary": "No IP packets found in PCAP data.",
        }

    total_bytes = sum(p.length for p in packets)
    unique_src_ips = sorted({p.src_ip for p in packets})
    unique_dst_ips = sorted({p.dst_ip for p in packets})
    all_ips = sorted(set(unique_src_ips + unique_dst_ips))

    # Flow Aggregation (src_ip -> dst_ip:port)
    flows_dict: dict[tuple[str, str, str, int], NetworkFlow] = {}
    dest_connections: dict[tuple[str, str], list[float]] = {}

    for pkt in packets:
        flow_key = (pkt.src_ip, pkt.dst_ip, pkt.protocol, pkt.dst_port)
        if flow_key not in flows_dict:
            flows_dict[flow_key] = NetworkFlow(
                flow_id=f"{pkt.src_ip}->{pkt.dst_ip}:{pkt.dst_port}/{pkt.protocol}",
                src_ip=pkt.src_ip,
                dst_ip=pkt.dst_ip,
                protocol=pkt.protocol,
                dst_port=pkt.dst_port,
                start_time=pkt.timestamp,
                end_time=pkt.timestamp,
            )
        flow = flows_dict[flow_key]
        flow.packet_count += 1
        flow.total_bytes += pkt.length
        flow.end_time = pkt.timestamp
        flow.timestamps.append(pkt.timestamp)

        pair_key = (pkt.src_ip, pkt.dst_ip)
        if pair_key not in dest_connections:
            dest_connections[pair_key] = []
        dest_connections[pair_key].append(pkt.timestamp)

    # Beaconing Analysis (Interval & Jitter Calculation)
    beaconing_results = []
    for (src, dst), t_list in dest_connections.items():
        if len(t_list) < 4:
            continue
        sorted_times = sorted(t_list)
        intervals = [
            sorted_times[i] - sorted_times[i - 1]
            for i in range(1, len(sorted_times))
        ]
        mean_interval = sum(intervals) / len(intervals)
        if mean_interval < 0.1:  # Sub-second bursts are not periodic beacons
            continue

        variance = sum((x - mean_interval) ** 2 for x in intervals) / len(intervals)
        std_dev = math.sqrt(variance)
        jitter_percent = (std_dev / mean_interval) * 100.0 if mean_interval else 100.0

        is_beacon_like = jitter_percent <= 20.0 and len(t_list) >= 4
        beaconing_results.append(
            {
                "source_host": src,
                "destination_host": dst,
                "connection_count": len(t_list),
                "mean_interval_seconds": round(mean_interval, 2),
                "std_deviation_seconds": round(std_dev, 2),
                "jitter_percent": round(jitter_percent, 2),
                "beacon_like": is_beacon_like,
                "assessment": (
                    f"Periodic communication detected ({round(mean_interval, 1)}s interval, "
                    f"{round(jitter_percent, 1)}% jitter). Pattern matches C2 beaconing profile."
                    if is_beacon_like
                    else "Traffic exhibits variable timing without periodic beaconing pattern."
                ),
            }
        )

    # DNS Queries & Domain Entropy Analysis
    dns_findings = []
    seen_domains = set()
    for pkt in packets:
        if pkt.dns_query and pkt.dns_query not in seen_domains:
            seen_domains.add(pkt.dns_query)
            entropy = _calculate_entropy(pkt.dns_query)
            is_suspicious_tld = any(
                pkt.dns_query.endswith(ext)
                for ext in (".top", ".xyz", ".duckdns.org", ".cloud")
            )
            is_known_suspicious = pkt.dns_query in KNOWN_SUSPICIOUS_DOMAINS
            flagged = entropy > 3.8 or is_suspicious_tld or is_known_suspicious

            dns_findings.append(
                {
                    "domain": pkt.dns_query,
                    "entropy": entropy,
                    "suspicious": flagged,
                    "reasons": [
                        r
                        for r, cond in [
                            ("High-entropy domain name", entropy > 3.8),
                            ("Suspicious / dynamic DNS domain", is_suspicious_tld),
                            ("Known threat indicator", is_known_suspicious),
                        ]
                        if cond
                    ],
                }
            )

    # IP Reputation & Infrastructure Identification
    reputation_findings = []
    for ip in all_ips:
        is_private = _is_private_ip(ip)
        intel = KNOWN_MALICIOUS_IPS.get(ip)
        if intel:
            reputation_findings.append(
                {
                    "ip": ip,
                    "reputation_score": intel["score"],
                    "threat_name": intel["threat_name"],
                    "categories": intel["categories"],
                    "is_malicious": intel["known_malicious"],
                    "is_private": is_private,
                }
            )
        elif not is_private:
            reputation_findings.append(
                {
                    "ip": ip,
                    "reputation_score": 0,
                    "threat_name": "Public IP (No Prior Malicious History)",
                    "categories": ["Public Routable IP"],
                    "is_malicious": False,
                    "is_private": False,
                }
            )

    return {
        "packet_count": len(packets),
        "total_bytes": total_bytes,
        "unique_hosts": all_ips,
        "flows": [
            {
                "flow_id": f.flow_id,
                "src_ip": f.src_ip,
                "dst_ip": f.dst_ip,
                "protocol": f.protocol,
                "dst_port": f.dst_port,
                "packet_count": f.packet_count,
                "total_bytes": f.total_bytes,
                "duration_seconds": round(f.end_time - f.start_time, 3),
            }
            for f in sorted(
                flows_dict.values(), key=lambda x: x.packet_count, reverse=True
            )[:20]
        ],
        "beaconing": beaconing_results,
        "dns_queries": dns_findings,
        "reputation_findings": reputation_findings,
    }


def create_sample_c2_pcap() -> bytes:
    """Generate a valid, authentic binary PCAP with periodic beaconing to C2 IP 185.220.101.7."""
    header = struct.pack(
        ">IHHIIII",
        PCAP_MAGIC_MICRO_BE,
        2,  # Major version
        4,  # Minor version
        0,  # Timezone offset
        0,  # Sigfigs
        65535,  # Snapshot length
        1,  # Link type: Ethernet
    )

    base_time = 1792670400  # Fixed synthetic baseline timestamp
    client_ip = socket.inet_aton("192.168.1.24")
    c2_ip = socket.inet_aton("185.220.101.7")
    dns_server = socket.inet_aton("8.8.8.8")

    packets_data = []

    # 1. DNS Query for C2 Domain (xk29fj2.duckdns.org)
    dns_domain_parts = b"\x07xk29fj2\x07duckdns\x03org\x00"
    dns_payload = (
        struct.pack(">HHHHHH", 0x1A2B, 0x0100, 1, 0, 0, 0)
        + dns_domain_parts
        + struct.pack(">HH", 1, 1)  # Type A, Class IN
    )
    udp_hdr = struct.pack(">HHHH", 53241, 53, 8 + len(dns_payload), 0)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45, 0, 20 + len(udp_hdr) + len(dns_payload),
        0x4A12, 0x4000, 64, PROTO_UDP, 0,
        client_ip, dns_server,
    )
    eth_hdr = b"\x00\x50\x56\x00\x00\x01\x00\x0c\x29\xaa\xbb\xcc\x08\x00"
    full_dns_pkt = eth_hdr + ip_hdr + udp_hdr + dns_payload
    packets_data.append((base_time, 15000, full_dns_pkt))

    # 2. Periodic C2 Beacons (8 consecutive connections spaced exactly 60s apart with 2s jitter)
    intervals = [60.0, 59.2, 60.8, 60.1, 59.7, 60.4, 59.9, 60.2]
    curr_t = base_time + 5.0

    for idx, interval in enumerate(intervals):
        curr_t += interval
        sec = int(curr_t)
        usec = int((curr_t - sec) * 1_000_000)

        # SYN packet to C2
        tcp_hdr = struct.pack(
            ">HHIIBBHHH",
            49152 + idx, 443,  # src_port, dst_port
            1000 * (idx + 1), 0,  # seq, ack
            0x50, 0x02,  # Data offset, SYN flag
            64240, 0, 0,  # Window, checksum, urgent
        )
        ip_hdr = struct.pack(
            ">BBHHHBBH4s4s",
            0x45, 0, 20 + len(tcp_hdr),
            0x5B00 + idx, 0x4000, 128, PROTO_TCP, 0,
            client_ip, c2_ip,
        )
        pkt = eth_hdr + ip_hdr + tcp_hdr
        packets_data.append((sec, usec, pkt))

    # Compile all records into binary PCAP format
    pcap_bytes = bytearray(header)
    for sec, usec, pkt in packets_data:
        rec_hdr = struct.pack(">IIII", sec, usec, len(pkt), len(pkt))
        pcap_bytes.extend(rec_hdr)
        pcap_bytes.extend(pkt)

    return bytes(pcap_bytes)

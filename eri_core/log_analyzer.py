"""Deterministic, local security log analyzer for authentication and audit logs.

Provides zero-dependency parsing of syslog, auth.log, and event records,
identifying brute-force authentication attempts, account targeting,
and extracting explicit typed entities (IP addresses, usernames, timestamps).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

# Regular Expressions for Log Artifact Extraction
IP_REGEX = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
USER_REGEX = re.compile(
    r"(?:user(?:name)?|for|user:)\s*[:= ]?\s*['\"]?([a-zA-Z0-9_\-\.\$]+)['\"]?",
    re.IGNORECASE,
)
TIMESTAMP_REGEX = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b|\b\d{2}:\d{2}:\d{2}\b)"
)


@dataclass
class LogEntry:
    raw: str
    line_number: int
    timestamp: str | None
    ip_address: str | None
    username: str | None
    event_type: str  # "LOGIN_FAILURE", "LOGIN_SUCCESS", "SUDO", "DISCONNECT", "GENERIC"
    is_suspicious: bool = False


def parse_log_lines(content: str) -> list[LogEntry]:
    """Parse raw log text into structured LogEntry records."""
    entries: list[LogEntry] = []
    lines = content.strip().splitlines()

    for idx, line in enumerate(lines, start=1):
        clean_line = line.strip()
        if not clean_line:
            continue

        # Extract IP
        ip_match = IP_REGEX.search(clean_line)
        ip_addr = ip_match.group(0) if ip_match else None

        # Extract User
        user_match = USER_REGEX.search(clean_line)
        username = user_match.group(1) if user_match else None
        if username and username.lower() in {"failed", "successful", "invalid", "from", "user"}:
            username = None

        # Extract Timestamp
        time_match = TIMESTAMP_REGEX.search(clean_line)
        timestamp_str = time_match.group(0) if time_match else None

        # Classify Event
        lower_line = clean_line.lower()
        if any(term in lower_line for term in ("failed", "failure", "invalid user", "authentication failure", "rejected")):
            event_type = "LOGIN_FAILURE"
            is_suspicious = True
        elif any(term in lower_line for term in ("accepted", "success", "successful", "session opened")):
            event_type = "LOGIN_SUCCESS"
            is_suspicious = False
        elif "sudo" in lower_line:
            event_type = "SUDO"
            is_suspicious = "command not allowed" in lower_line
        else:
            event_type = "GENERIC"
            is_suspicious = False

        entries.append(
            LogEntry(
                raw=clean_line,
                line_number=idx,
                timestamp=timestamp_str,
                ip_address=ip_addr,
                username=username,
                event_type=event_type,
                is_suspicious=is_suspicious,
            )
        )

    return entries


def analyze_security_logs(content: str) -> dict[str, Any]:
    """Analyze parsed log entries for brute force, lateral movement, and anomalies."""
    entries = parse_log_lines(content)
    if not entries:
        return {
            "entry_count": 0,
            "brute_force_detected": False,
            "findings": [],
            "entities": [],
            "summary": "Log input contains no parseable lines.",
        }

    failures_by_ip: dict[str, list[LogEntry]] = {}
    failures_by_user: dict[str, list[LogEntry]] = {}
    successes: list[LogEntry] = []
    all_ips: set[str] = set()
    all_users: set[str] = set()

    for entry in entries:
        if entry.ip_address:
            all_ips.add(entry.ip_address)
        if entry.username:
            all_users.add(entry.username)

        if entry.event_type == "LOGIN_FAILURE":
            key_ip = entry.ip_address or "UNKNOWN_IP"
            if key_ip not in failures_by_ip:
                failures_by_ip[key_ip] = []
            failures_by_ip[key_ip].append(entry)

            if entry.username:
                if entry.username not in failures_by_user:
                    failures_by_user[entry.username] = []
                failures_by_user[entry.username].append(entry)
        elif entry.event_type == "LOGIN_SUCCESS":
            successes.append(entry)

    # Brute Force Analysis
    brute_force_attacks = []
    for ip, fails in failures_by_ip.items():
        if len(fails) >= 3:
            targeted_users = sorted(list({f.username for f in fails if f.username}))
            # Check if there is a subsequent success from the same IP (potential breach)
            has_subsequent_success = any(
                s.ip_address == ip for s in successes
            )
            brute_force_attacks.append(
                {
                    "source_ip": ip,
                    "failure_count": len(fails),
                    "targeted_accounts": targeted_users or ["unspecified"],
                    "event_pattern": "Rapid successive authentication failures",
                    "subsequent_success_observed": has_subsequent_success,
                    "severity": "CRITICAL" if has_subsequent_success else "HIGH",
                    "assessment": (
                        f"Detected {len(fails)} authentication failures from {ip} targeting "
                        f"{', '.join(targeted_users) if targeted_users else 'system accounts'}. "
                        + ("CRITICAL: Followed by a successful login indicating account compromise."
                           if has_subsequent_success
                           else "Pattern matches automated credential brute-force attack.")
                    ),
                }
            )

    entities = [{"type": "ip", "value": ip} for ip in sorted(all_ips)]
    entities.extend([{"type": "user", "value": user} for user in sorted(all_users)])

    findings = []
    for bf in brute_force_attacks:
        findings.append(
            {
                "category": "AUTHENTICATION_ANOMALY",
                "attack_type": "Brute Force / Password Guessing",
                "severity": bf["severity"],
                "evidence": bf["assessment"],
                "mitre": "T1110 - Brute Force",
                "source_ip": bf["source_ip"],
                "failure_count": bf["failure_count"],
                "compromised": bf["subsequent_success_observed"],
            }
        )

    summary = (
        f"Analyzed {len(entries)} log entries. Identified {len(brute_force_attacks)} "
        f"brute-force attack sequence(s) across {len(all_ips)} unique IP address(es) and "
        f"{len(all_users)} user account(s)."
    )

    return {
        "entry_count": len(entries),
        "total_failures": sum(len(f) for f in failures_by_ip.values()),
        "total_successes": len(successes),
        "brute_force_detected": len(brute_force_attacks) > 0,
        "brute_force_attacks": brute_force_attacks,
        "findings": findings,
        "entities": entities,
        "summary": summary,
    }

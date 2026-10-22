"""Shared, dependency-free records for ERI investigations."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class EvidenceRecord:
    """One source-attributed observation returned by an existing agent."""

    evidence_id: str
    source_agent: str
    input_ref: str
    finding_type: str
    raw_finding: Any
    analysis_status: str
    errors: list[str] = field(default_factory=list)
    entities: list[dict[str, str]] = field(default_factory=list)
    observed_at: str | None = None
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FollowUpInput:
    """Private in-memory input for a bounded follow-up agent call."""

    agent: str
    reason: str
    input_ref: str
    filename: str
    content: bytes


@dataclass
class AdapterResult:
    """Normalized agent result while retaining the native finding payloads."""

    source_agent: str
    input_ref: str
    status: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    entities: list[dict[str, str]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    follow_ups: list[FollowUpInput] = field(default_factory=list, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_agent": self.source_agent,
            "input_ref": self.input_ref,
            "status": self.status,
            "findings": self.findings,
            "entities": self.entities,
            "limitations": self.limitations,
            "recommendations": self.recommendations,
            "errors": self.errors,
            "metadata": self.metadata,
        }


def normalize_entities(entities: list[dict[str, str]]) -> list[dict[str, str]]:
    """Normalize explicit entity values for exact-match correlation."""
    normalized = []
    case_insensitive_types = {"domain", "email", "ip", "sha256", "sha1", "md5"}
    for entity in entities:
        kind = entity.get("type", "").strip().lower()
        value = entity.get("value", "").strip()
        if kind and value:
            if kind in case_insensitive_types:
                value = value.casefold()
            normalized.append({"type": kind, "value": value})
    return normalized

"""
core/schema.py
Versioned ERI (Evidence-based Risk Intelligence) Security Event Schema (v1.0.0)
Standardized JSON schema for inter-agent communication across the ERI framework.
"""
from typing import List, Dict, Any, Optional
from enum import Enum
from pydantic import BaseModel, Field
import uuid
from datetime import datetime, timezone


class SeverityLevel(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatVerdict(str, Enum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNKNOWN = "UNKNOWN"


class EvidenceFinding(BaseModel):
    finding_id: str = Field(default_factory=lambda: f"FIND-{uuid.uuid4().hex[:8]}")
    category: str = Field(..., description="Category: STRUCTURE, ENTROPY, OBFUSCATION, EXPLOIT, API, METADATA")
    description: str = Field(..., description="Human-readable explanation of the finding")
    evidence: str = Field(..., description="Specific raw pattern, tag, offset, or attribute observed")
    severity: SeverityLevel = Field(..., description="Severity level based on impact and certainty")
    mitre_technique: Optional[str] = Field(None, description="MITRE ATT&CK technique ID and name, if applicable")
    is_heuristic: bool = Field(True, description="True if based on static heuristics rather than deterministic signature")


class ExtractedIndicator(BaseModel):
    indicator_type: str = Field(..., description="Type of IOC: C2_IP, URL, DOMAIN, SUSPICIOUS_STRING, FILE_HASH")
    value: str = Field(..., description="Extracted indicator value")
    context: str = Field(..., description="Context where this indicator was detected")


class FileMetadata(BaseModel):
    filename: str
    size_bytes: int
    claimed_extension: str
    detected_mime: str
    detected_format: str
    magic_header: str
    sha256: str
    sha1: str
    md5: str
    is_extension_spoofed: bool


class RiskAssessment(BaseModel):
    score: float = Field(..., ge=0.0, le=100.0, description="Risk certainty score from 0.0 to 100.0")
    verdict: ThreatVerdict = Field(..., description="Overall assessment verdict")
    prior_probability: float = Field(..., description="Prior baseline probability (e.g. 10.0%)")
    confidence_interval: List[float] = Field(..., description="95% confidence interval [lower, upper]")
    cumulative_likelihood_ratio: float = Field(..., description="Total cumulative evidence weight")
    primary_factors: List[str] = Field(default_factory=list, description="Top evidence factors driving the verdict")


class EventProvenance(BaseModel):
    source_agent: str = Field(default="eri-file-security-agent")
    requesting_agent: Optional[str] = Field(default="central-orchestrator")
    ingestion_path: Optional[str] = Field(default="direct-upload")
    attack_scenario: Optional[str] = None


class SOARAction(BaseModel):
    step: str
    action: str
    status: str


class ERISecurityEvent(BaseModel):
    schema_version: str = Field(default="1.0.0", description="Semantic version of this ERI event schema")
    event_id: str = Field(default_factory=lambda: f"EVT-{uuid.uuid4().hex}", description="Globally unique event ID")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="ISO-8601 UTC timestamp of analysis completion"
    )
    agent_id: str = Field(default="eri-file-security-agent", description="Identifier of the publishing security agent")
    provenance: EventProvenance
    file_metadata: FileMetadata
    format_analyzed: str
    findings: List[EvidenceFinding] = Field(default_factory=list)
    indicators: List[ExtractedIndicator] = Field(default_factory=list)
    risk_assessment: RiskAssessment
    soar_actions: List[SOARAction] = Field(default_factory=list)
    limitations: List[str] = Field(
        default_factory=lambda: [
            "Pure static analysis only; binary detonation was not executed.",
            "Dynamic behavioral sandbox traces and threat feeds are simulated when offline.",
            "ClamAV daemon not bound; signature scanning uses built-in pattern heuristics."
        ]
    )

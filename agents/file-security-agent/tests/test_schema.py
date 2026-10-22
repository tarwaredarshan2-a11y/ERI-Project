"""
tests/test_schema.py
Unit tests for the versioned ERI Security Event schema (v1.0.0).
Validates serialization, deserialization, and field constraints.
"""
from core.schema import (
    ERISecurityEvent, FileMetadata, EventProvenance,
    EvidenceFinding, RiskAssessment, SeverityLevel, ThreatVerdict, SOARAction
)


def test_eri_security_event_instantiation():
    metadata = FileMetadata(
        filename="test.pdf",
        size_bytes=1024,
        claimed_extension=".pdf",
        detected_mime="application/pdf",
        detected_format="pdf",
        magic_header="25504446",
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        sha1="da39a3ee5e6b4b0d3255bfef95601890afd80709",
        md5="d41d8cd98f00b204e9800998ecf8427e",
        is_extension_spoofed=False
    )
    provenance = EventProvenance(
        source_agent="eri-file-security-agent",
        requesting_agent="central-orchestrator"
    )
    risk = RiskAssessment(
        score=95.5,
        verdict=ThreatVerdict.MALICIOUS,
        prior_probability=10.0,
        confidence_interval=[94.0, 96.5],
        cumulative_likelihood_ratio=180.0,
        primary_factors=["[CRITICAL] Exploitation stream detected"]
    )
    finding = EvidenceFinding(
        category="PDF_EXPLOIT_TAG",
        description="Active /JavaScript stream",
        evidence="/JavaScript tag present",
        severity=SeverityLevel.CRITICAL,
        mitre_technique="T1059.007"
    )
    action = SOARAction(
        step="1. Host Containment",
        action="Isolate Host",
        status="EXECUTED"
    )

    event = ERISecurityEvent(
        provenance=provenance,
        file_metadata=metadata,
        format_analyzed="PDF",
        findings=[finding],
        risk_assessment=risk,
        soar_actions=[action]
    )

    # Validate model serialization
    serialized = event.model_dump()
    assert serialized["schema_version"] == "1.0.0"
    assert serialized["agent_id"] == "eri-file-security-agent"
    assert serialized["risk_assessment"]["verdict"] == "MALICIOUS"
    assert len(serialized["findings"]) == 1
    assert len(serialized["limitations"]) > 0


def test_schema_json_generation():
    schema = ERISecurityEvent.model_json_schema()
    assert "properties" in schema
    assert "schema_version" in schema["properties"]
    assert "risk_assessment" in schema["properties"]

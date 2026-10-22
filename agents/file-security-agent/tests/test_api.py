"""
tests/test_api.py
API integration and endpoint behavior tests using FastAPI TestClient.
Tests health, capabilities, schema, analysis, and error handling.
"""
import base64
from fastapi.testclient import TestClient
from api import app

client = TestClient(app)


def test_root_endpoint():
    resp = client.get("/")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ONLINE"
    assert data["agent"] == "eri-file-security-agent"


def test_health_endpoint():
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "HEALTHY"
    assert data["agent_id"] == "eri-file-security-agent"
    assert "timestamp" in data


def test_capabilities_endpoint():
    resp = client.get("/api/v1/capabilities")
    assert resp.status_code == 200
    data = resp.json()
    assert "PDF" in data["supported_formats"]
    assert "EXE" in data["supported_formats"]
    assert "MP4" in data["supported_formats"]
    assert len(data["implemented_techniques"]) >= 5
    assert "limitations" in data


def test_schema_endpoint():
    resp = client.get("/api/v1/schema")
    assert resp.status_code == 200
    schema = resp.json()
    assert schema.get("title") == "ERISecurityEvent"


def test_analyze_multipart_upload():
    # Multipart upload of clean PDF
    pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
    files = {"file": ("document.pdf", pdf_bytes, "application/pdf")}
    resp = client.post("/api/v1/analyze", files=files)
    assert resp.status_code == 200
    event = resp.json()
    assert event["schema_version"] == "1.0.0"
    assert event["file_metadata"]["filename"] == "document.pdf"
    assert event["risk_assessment"]["verdict"] in ["CLEAN", "SUSPICIOUS"]


def test_analyze_base64_payload_malicious():
    # Base64 payload of weaponized PDF
    exploit_pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R /JavaScript 3 0 R /Launch (cmd.exe) >>\nendobj\n"
    b64_str = base64.b64encode(exploit_pdf).decode("utf-8")
    payload = {
        "requesting_agent": "email-security-agent",
        "filename": "invoice_exploit.pdf",
        "file_bytes_b64": b64_str
    }
    resp = client.post("/api/v1/analyze_payload", json=payload)
    assert resp.status_code == 200
    event = resp.json()
    assert event["schema_version"] == "1.0.0"
    assert event["risk_assessment"]["verdict"] == "MALICIOUS"
    assert event["risk_assessment"]["score"] >= 75.0
    assert len(event["findings"]) >= 2
    assert len(event["soar_actions"]) >= 1


def test_analyze_payload_invalid_base64():
    payload = {
        "requesting_agent": "test-agent",
        "filename": "corrupt.bin",
        "file_bytes_b64": "!!!not_valid_base64!!!"
    }
    resp = client.post("/api/v1/analyze_payload", json=payload)
    assert resp.status_code == 400
    assert "Invalid Base64" in resp.json()["detail"]


def test_analyze_payload_empty_filename_validation():
    # Pydantic validation failure if missing required fields
    payload = {
        "requesting_agent": "test-agent",
        "file_bytes_b64": "AA=="
    }
    resp = client.post("/api/v1/analyze_payload", json=payload)
    assert resp.status_code == 422

"""
tests/test_client.py
Tests the client integration workflow using httpx ASGITransport against api.app.
"""
import base64
import pytest
import httpx
from api import app


@pytest.mark.anyio
async def test_client_orchestrator_integration_workflow():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. Health check
        h_resp = await client.get("/api/v1/health")
        assert h_resp.status_code == 200
        assert h_resp.json()["status"] == "HEALTHY"

        # 2. Capabilities check
        c_resp = await client.get("/api/v1/capabilities")
        assert c_resp.status_code == 200
        assert len(c_resp.json()["supported_formats"]) >= 8

        # 3. Schema check
        s_resp = await client.get("/api/v1/schema")
        assert s_resp.status_code == 200
        assert s_resp.json()["title"] == "ERISecurityEvent"

        # 4. Analyze payload
        sample_pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R /JavaScript 3 0 R >>\nendobj\n"
        b64 = base64.b64encode(sample_pdf_bytes).decode("utf-8")
        payload = {
            "requesting_agent": "email-security-agent",
            "filename": "suspicious_invoice.pdf",
            "file_bytes_b64": b64
        }
        a_resp = await client.post("/api/v1/analyze_payload", json=payload)
        assert a_resp.status_code == 200
        event = a_resp.json()
        assert event["schema_version"] == "1.0.0"
        assert event["agent_id"] == "eri-file-security-agent"
        assert event["provenance"]["requesting_agent"] == "email-security-agent"
        assert event["risk_assessment"]["verdict"] == "MALICIOUS"

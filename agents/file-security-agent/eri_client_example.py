"""
eri_client_example.py
Demonstration client for Central ERI Orchestrator integration.
Demonstrates how the Central ERI Orchestrator, Email Agent, Network Agent,
or Log Agent can send untrusted file payloads and receive versioned ERI Security Events.
"""
import base64
import json
import sys
import httpx

SERVER_URL = "http://127.0.0.1:8000"


def test_integration():
    print("=" * 70)
    print("  ERI Central Orchestrator Integration Client - Verification")
    print("=" * 70)

    with httpx.Client(base_url=SERVER_URL, timeout=10.0) as client:
        # 1. Health Check
        print("\n[1] Checking File Security Agent Health...")
        try:
            health_resp = client.get("/api/v1/health")
            print(f"    Status Code: {health_resp.status_code}")
            print(f"    Response:    {health_resp.json()}")
        except Exception as e:
            print(f"    [!] Failed to connect to {SERVER_URL}: {e}")
            print("    Please start the API with: python -m uvicorn api:app --port 8000")
            return False

        # 2. Query Capabilities
        print("\n[2] Querying Agent Capabilities...")
        cap_resp = client.get("/api/v1/capabilities")
        caps = cap_resp.json()
        print(f"    Supported Formats: {caps['supported_formats']}")
        print(f"    Analysis Mode:     {caps['analysis_mode']}")
        print(f"    Techniques Count:  {len(caps['implemented_techniques'])}")

        # 3. Query Security Event JSON Schema
        print("\n[3] Retrieving Versioned ERI Security Event Schema...")
        schema_resp = client.get("/api/v1/schema")
        schema = schema_resp.json()
        print(f"    Schema Title:   {schema.get('title')}")
        print(f"    Required Keys:  {schema.get('required', [])}")

        # 4. Analyze Sample Weaponized PDF via Base64 Payload
        print("\n[4] Sending Sample File Payload for Analysis...")
        sample_pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 2 0 R /JavaScript 3 0 R >>\nendobj\n"
        sample_b64 = base64.b64encode(sample_pdf_bytes).decode("utf-8")

        payload = {
            "requesting_agent": "email-security-agent",
            "filename": "suspicious_invoice.pdf",
            "file_bytes_b64": sample_b64
        }

        analyze_resp = client.post("/api/v1/analyze_payload", json=payload)
        print(f"    Status Code: {analyze_resp.status_code}")
        event = analyze_resp.json()

        print("\n" + "=" * 70)
        print("  RECEIVED ERI SECURITY EVENT")
        print("=" * 70)
        print(f"Event ID:        {event['event_id']}")
        print(f"Schema Version:  {event['schema_version']}")
        print(f"Timestamp:       {event['timestamp']}")
        print(f"Publishing Agent:{event['agent_id']}")
        print(f"Source Agent:    {event['provenance']['requesting_agent']}")
        print(f"File Name:       {event['file_metadata']['filename']}")
        print(f"SHA-256:         {event['file_metadata']['sha256']}")
        print(f"Verdict:         {event['risk_assessment']['verdict']}")
        print(f"Risk Score:      {event['risk_assessment']['score']}%")
        print(f"Findings Count:  {len(event['findings'])}")

        print("\nEvidence Findings Breakdown:")
        for idx, f in enumerate(event["findings"], 1):
            print(f"  {idx}. [{f['severity']}] {f['category']}: {f['description']}")
            print(f"     Evidence: {f['evidence']} | MITRE: {f.get('mitre_technique')}")

        print("\nRecommended SOAR Actions:")
        for action in event["soar_actions"]:
            print(f"  - {action['step']}: {action['action']} [{action['status']}]")

        print("\nLimitations Disclosed:")
        for lim in event["limitations"]:
            print(f"  * {lim}")

        print("\n[SUCCESS] ERI Central Orchestrator Integration Verified.")
        return True


if __name__ == "__main__":
    test_integration()

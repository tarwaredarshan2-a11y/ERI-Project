# 🛡️ ERI File Security Agent (Evidence-based Risk Intelligence)

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-1.0.0-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Streamlit App](https://img.shields.io/badge/Streamlit-1.30%2B-FF4B4B.svg?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![Pytest Tests](https://img.shields.io/badge/Tests-39%20Passing-brightgreen.svg?logo=pytest&logoColor=white)](https://pytest.org/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20Aligned-red.svg)](https://attack.mitre.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **Autonomous, Format-Agnostic File Security & Forensic Analysis Engine.**  
> Built as **Part 2 of 4** in the **ERI (Evidence-based Risk Intelligence) Multi-Agent Security Platform** alongside the **Email Security Agent**, **Network Security Agent**, and **Log Security Agent**.

---

## 📌 Table of Contents

- [Overview](#-overview)
- [ERI Multi-Agent Architecture](#-eri-multi-agent-architecture)
- [Supported File Formats & Forensic Techniques](#-supported-file-formats--forensic-techniques)
- [Evidence-Based Bayesian Risk Engine](#-evidence-based-bayesian-risk-engine)
- [Implemented, Simulated & Unavailable Features](#-implemented-simulated--unavailable-features)
- [Project Directory Structure](#-project-directory-structure)
- [Installation & Quickstart](#-installation--quickstart)
- [Running the Project](#-running-the-project)
- [Running Automated Tests](#-running-automated-tests)
- [FastAPI Endpoints & API Usage](#-fastapi-endpoints--api-usage)
- [Versioned ERI Security Event Schema (v1.0.0)](#-versioned-eri-security-event-schema-v100)
- [Central ERI Orchestrator Integration](#-central-eri-orchestrator-integration)
- [Known Limitations & Operational Constraints](#-known-limitations--operational-constraints)
- [License](#-license)

---

## 🔍 Overview

The **ERI File Security Agent** provides universal, zero-execution static forensics across common file types. It serves two operational modes:

1. **Standalone Analyst Dashboard (`app.py`)**: A Streamlit web dashboard for SOC analysts to upload files, observe step-by-step ReAct agent reasoning traces, inspect semi-circular Plotly risk gauges, and review recommended SOAR containment playbooks.
2. **Headless REST Microservice (`api.py`)**: A high-speed FastAPI service that receives raw file uploads or Base64 JSON payloads from the **Central ERI Orchestrator**, analyzes them deterministically, and returns a standardized, versioned `ERISecurityEvent` JSON payload.

### Core Guarantees:
* **Zero Execution**: Untrusted files are never executed on the host system.
* **Evidence-Based Math**: Uses Bayes' Theorem ($P(\text{Malicious} \mid \text{Evidence})$) with empirical Likelihood Ratios (LR) instead of opaque predictions.
* **Format-Agnostic**: Identifies true file types via offset `0x00` raw magic bytes, immediately catching extension masquerading (MITRE T1036).
* **Decoupled Integration**: Operates independently without importing internal code from the Email, Network, or Log agents.

---

## 🌐 ERI Multi-Agent Architecture

```text
               ┌────────────────────────────────────────────────────────┐
               │              CENTRAL ERI ORCHESTRATOR                  │
               └──────────┬──────────────────┬──────────────────┬───────┘
                          │                  │                  │
               ┌──────────▼─────────┐ ┌──────▼──────────┐ ┌─────▼──────────┐
               │ Email Security     │ │ Network Security│ │ Log Security   │
               │ Agent              │ │ Agent           │ │ Agent          │
               │ (Phishing/Headers) │ │ (PCAP/Traffic)  │ │ (SIEM/Audit)   │
               └──────────┬─────────┘ └──────┬──────────┘ └─────┬──────────┘
                          │                  │                  │
                          │ Attachment Bytes │ Download Payload │ File Path
                          └──────────────────┼──────────────────┘
                                             │
                                             ▼ HTTP POST /api/v1/analyze_payload
                      ┌───────────────────────────────────────────────┐
                      │    FILE SECURITY AGENT (THIS REPOSITORY)      │
                      │                                               │
                      │  1. Ingestion & Magic Byte Header Check       │
                      │  2. Format Parsers (PDF, DOCX, EXE, ZIP...)   │
                      │  3. Bayesian Threat Probability Engine        │
                      │  4. Automated SOAR Playbook Generation        │
                      └──────────────────────┬────────────────────────┘
                                             │
                                             ▼ Returns ERISecurityEvent JSON
                              • Verdict: CLEAN / SUSPICIOUS / MALICIOUS
                              • Risk Score: 0.0 - 100.0% (95% CI)
                              • Extracted IOCs (C2 IPs, Hashes)
                              • SOAR Actions (EDR Isolation, Firewall Block)
```

---

## 🔬 Supported File Formats & Forensic Techniques

| Format | Extensions | Primary Static Analysis Techniques Applied |
| :--- | :--- | :--- |
| **PDF Documents** | `.pdf` | Scans object streams for `/JavaScript`, `/JS`, `/Launch`, `/OpenAction`, `/EmbeddedFiles`, and `/URI` beacon tags; extracts URLs; checks object marker integrity. |
| **Office Documents** | `.docx`, `.xlsx`, `.doc` | In-memory OpenXML ZIP inspection for `vbaProject.bin`, macro triggers (`AutoOpen`, `Shell`, `powershell`, `WScript.Shell`), DDE/DDEAUTO execution, and external template injection (`.rels`). |
| **Compressed Archives** | `.zip`, `.rar`, `.7z` | In-memory archive walk; detects Zip Slip path traversal (`../`), double-extension evasion (`invoice.pdf.exe`), nested archives, and zip-bomb compression ratio anomalies. |
| **Images** | `.png`, `.jpg`, `.jpeg` | PNG chunk parsing (`IHDR`, `IEND`); JPEG End-of-Image (`0xFFD9`) and COM segment inspection; detects appended trailer steganography payloads (`MZ` headers or scripts). |
| **Media Containers** | `.mp4`, `.mp3` | MP4 ISO Base Media box traversal (`ftyp`, `moov`, `mdat`); MP3 ID3v2 metadata inspection; detects trailing/embedded scripts and Win32 process injection API strings. |
| **PE Executables** | `.exe`, `.dll` | Parsed via `pefile`: calculates Shannon section entropy ($>7.0$ packed flag); detects known packer sections (`UPX0`, `.aspack`); inspects Import Address Table (IAT) for process injection, evasion, and ransomware APIs. |
| **Scripts** | `.ps1`, `.bat`, `.vbs`, `.js` | Heuristic AST regex de-obfuscation: hidden console windows (`-w hidden`), Base64 encoding (`-enc`), dynamic memory execution (`IEX`), AMSI memory patching (`AmsiUtils`), and shadow copy wiping (`vssadmin`). |

---

## 📊 Evidence-Based Bayesian Risk Engine

Rather than guessing or returning black-box predictions, risk is computed using **Bayes' Theorem**:

$$\text{Prior Odds} = \frac{P(\text{Malicious})}{1 - P(\text{Malicious})}$$

$$\text{Posterior Odds} = \text{Prior Odds} \times \prod_{i=1}^{n} \text{LR}_i$$

$$\text{Posterior Probability } P(\text{Malicious} \mid \text{Evidence}) = \frac{\text{Posterior Odds}}{1 + \text{Posterior Odds}}$$

### Likelihood Ratio (LR) Multipliers:
* **CRITICAL Severity Evidence** (Process Injection APIs, PDF `/Launch`, Template Injection, Steganographic `MZ` payload, Zip Slip): **$\times 25.0$**
* **HIGH Severity Evidence** (High Section Entropy $>7.0$, Obfuscated PowerShell, Embedded Executable in Archive, Double Extension): **$\times 8.5$**
* **MEDIUM Severity Evidence** (Malformed container structure, Suspicious metadata string): **$\times 3.0$**
* **LOW / INFO Evidence**: **$\times 1.5$** / **$\times 1.0$**

### Deterministic Verdict Thresholds:
* **$P \ge 75.0\%$**: `MALICIOUS` (Triggers SOAR EDR containment, process termination, and firewall IP blocking)
* **$40.0\% \le P < 75.0\%$**: `SUSPICIOUS` (Quarantine vault and Tier-2 analyst review)
* **$P < 40.0\%$**: `CLEAN` (Whitelisted for standard execution)

---

## ⚖️ Implemented, Simulated & Unavailable Features

To maintain scientific integrity and transparency in security evaluations:

* **✅ Fully Implemented (Real Static Forensics)**:
  - Magic byte verification at offset `0x00` and MITRE T1036 masquerading detection.
  - Full structural and heuristic analyzers for PDF, DOCX, ZIP, JPG, PNG, EXE, MP4, MP3, and scripts.
  - Shannon section entropy and `pefile` IAT import parsing.
  - Bayesian risk evaluation engine and Pydantic v1.0.0 security event serialization.
* **⚠️ Simulated Features (Clearly Labeled)**:
  - **CAPE Dynamic Sandbox Trace**: Because files are never detonated on the host machine, dynamic process execution trees (PID 4120, PID 4890) and network socket connections are simulated for safe demonstration.
  - **External Cloud Threat Intel**: VirusTotal, AlienVault OTX, and AbuseIPDB feeds operate with simulated telemetry when running in offline mode without live API credentials.
* **🚫 Unavailable Tools (Documented Limitations)**:
  - **ClamAV Daemon**: Not bound by default; built-in static pattern heuristics provide standalone coverage.
  - **Live Dynamic Detonation**: Kernel-level memory injection detection requires an external dedicated hypervisor.

---

## 📁 Project Directory Structure

```text
malware-investigator-mvp/
├── README.md                   # This documentation
├── requirements.txt            # Python dependencies
├── app.py                      # Standalone Streamlit SOC Analyst UI
├── api.py                      # FastAPI REST Gateway for inter-agent integration
├── eri_client_example.py       # Working standalone Central Orchestrator client
│
├── core/                       # Core Decision & Pipeline Layer
│   ├── __init__.py
│   ├── schema.py               # Versioned ERI Security Event Pydantic Schema (v1.0.0)
│   ├── orchestrator.py         # Static Analysis Pipeline Coordinator
│   ├── risk_engine.py          # Evidence-Based Bayesian Risk Engine
│   ├── bayesian_engine.py      # Legacy Bayesian Engine Adapter
│   ├── soar_engine.py          # Automated SOAR Playbook Generator
│   └── memory.py               # Historical Threat Case Memory
│
├── engines/                    # Specialized Static Forensic Parsers
│   ├── __init__.py
│   ├── identification.py       # Magic bytes & extension spoofing detector
│   ├── pe_analyzer.py          # PE binary entropy & IAT API parser
│   ├── pdf_analyzer.py         # PDF stream & exploit tag parser
│   ├── doc_analyzer.py         # Office OpenXML/OLE macro parser
│   ├── archive_analyzer.py     # ZIP traversal, Zip Slip, and double extension parser
│   ├── image_analyzer.py       # JPG/PNG structure & trailer steganography parser
│   ├── media_analyzer.py       # MP4/MP3 container & embedded payload parser
│   ├── script_analyzer.py      # PowerShell / Script AST de-obfuscator
│   └── threat_intel.py         # Threat intelligence aggregator
│
├── examples/                   # Orchestrator Integration Payloads
│   ├── eri_request_example.json
│   └── eri_response_example.json
│
└── tests/                      # Automated Test Suite (39 Tests)
    ├── __init__.py
    ├── test_identification.py  # Magic bytes & spoofing tests
    ├── test_analyzers.py       # PDF, DOCX, ZIP, JPG, PNG, EXE, MP4, MP3 tests
    ├── test_risk_engine.py     # Bayesian risk math & threshold tests
    ├── test_schema.py          # Pydantic schema validation tests
    ├── test_api.py             # FastAPI endpoint behavior & error handling
    └── test_client.py          # Orchestrator client workflow tests
```

---

## 🚀 Installation & Quickstart

### Prerequisites
* Python 3.10, 3.11, 3.12, 3.13, or 3.14

### Installation
Clone the repository and install dependencies:
```powershell
git clone https://github.com/tarwaredarshan2-a11y/malware-investigator-mvp.git
cd malware-investigator-mvp
python -m pip install -r requirements.txt
```

---

## ⚙️ Running the Project

### 1. Launch the FastAPI Microservice (For Orchestrator / Teammates)
```powershell
python -m uvicorn api:app --host 0.0.0.0 --port 8000 --reload
```
* **Interactive OpenAPI Swagger Docs:** `http://localhost:8000/docs`
* **Health Check:** `http://localhost:8000/api/v1/health`
* **Capabilities Discovery:** `http://localhost:8000/api/v1/capabilities`
* **JSON Event Schema:** `http://localhost:8000/api/v1/schema`

### 2. Launch the Streamlit SOC Dashboard (For Human Analysts)
In a separate terminal:
```powershell
python -m streamlit run app.py
```
* **Dashboard URL:** `http://localhost:8501`

---

## 🧪 Running Automated Tests

Run the full automated test suite using `pytest`:
```powershell
python -m pytest tests/ -v
```

### Verified Test Results:
```text
============================= test session starts =============================
collected 39 items

tests/test_analyzers.py::test_clean_pdf_analysis PASSED                  [  2%]
tests/test_analyzers.py::test_malicious_pdf_analysis PASSED              [  5%]
tests/test_analyzers.py::test_clean_docx_analysis PASSED                 [  7%]
tests/test_analyzers.py::test_malicious_docx_macro_analysis PASSED       [ 10%]
tests/test_analyzers.py::test_clean_zip_archive PASSED                   [ 12%]
tests/test_analyzers.py::test_zip_double_extension_evasion PASSED        [ 15%]
tests/test_analyzers.py::test_zip_slip_path_traversal PASSED             [ 17%]
tests/test_analyzers.py::test_clean_png PASSED                           [ 20%]
tests/test_analyzers.py::test_steganographic_png_trailer PASSED          [ 23%]
tests/test_analyzers.py::test_steganographic_jpeg_trailer PASSED         [ 25%]
tests/test_analyzers.py::test_pe_injection_apis_and_entropy PASSED       [ 28%]
tests/test_analyzers.py::test_entropy_calculation PASSED                 [ 30%]
tests/test_analyzers.py::test_clean_mp4_container PASSED                 [ 33%]
tests/test_analyzers.py::test_mp4_with_embedded_shellcode PASSED         [ 35%]
tests/test_analyzers.py::test_mp3_with_injection_apis PASSED             [ 38%]
tests/test_api.py::test_root_endpoint PASSED                             [ 41%]
tests/test_api.py::test_health_endpoint PASSED                           [ 43%]
tests/test_api.py::test_capabilities_endpoint PASSED                     [ 46%]
tests/test_api.py::test_schema_endpoint PASSED                           [ 48%]
tests/test_api.py::test_analyze_multipart_upload PASSED                  [ 51%]
tests/test_api.py::test_analyze_base64_payload_malicious PASSED          [ 53%]
tests/test_api.py::test_analyze_payload_invalid_base64 PASSED            [ 56%]
tests/test_api.py::test_analyze_payload_empty_filename_validation PASSED [ 58%]
tests/test_client.py::test_client_orchestrator_integration_workflow PASSED [ 61%]
tests/test_identification.py::test_hash_calculation PASSED               [ 64%]
tests/test_identification.py::test_pe_magic_identification PASSED        [ 66%]
tests/test_identification.py::test_pdf_magic_identification PASSED       [ 69%]
tests/test_identification.py::test_extension_spoofing_pe_as_pdf PASSED   [ 71%]
tests/test_identification.py::test_png_magic_identification PASSED       [ 74%]
tests/test_identification.py::test_jpg_magic_identification PASSED       [ 76%]
tests/test_identification.py::test_mp4_magic_identification PASSED       [ 79%]
tests/test_identification.py::test_mp3_magic_identification PASSED       [ 82%]
tests/test_identification.py::test_empty_file_handling PASSED            [ 84%]
tests/test_risk_engine.py::test_empty_findings_clean_verdict PASSED      [ 87%]
tests/test_risk_engine.py::test_critical_finding_malicious_verdict PASSED [ 89%]
tests/test_risk_engine.py::test_medium_finding_suspicious_verdict PASSED [ 92%]
tests/test_risk_engine.py::test_confidence_interval_bounds PASSED        [ 94%]
tests/test_schema.py::test_eri_security_event_instantiation PASSED       [ 97%]
tests/test_schema.py::test_schema_json_generation PASSED                 [100%]

============================= 39 passed in 1.52s ==============================
```

---

## 📡 FastAPI Endpoints & API Usage

| Method | Endpoint | Description | Request Type | Response Type |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` | Root agent discovery & endpoints | None | JSON |
| `GET` | `/api/v1/health` | Health check & readiness | None | JSON (`HEALTHY`) |
| `GET` | `/api/v1/capabilities`| Formats, techniques & limits | None | JSON |
| `GET` | `/api/v1/schema` | JSON Schema for `ERISecurityEvent` | None | JSON Schema |
| `POST`| `/api/v1/analyze` | Multipart file upload for analysts | `multipart/form-data` | `ERISecurityEvent` |
| `POST`| `/api/v1/analyze_payload`| Base64 JSON payload for agents | `application/json` | `ERISecurityEvent` |

---

## 📄 Versioned ERI Security Event Schema (v1.0.0)

Every analysis produces a compliant, versioned `ERISecurityEvent`:

```json
{
  "schema_version": "1.0.0",
  "event_id": "EVT-8a7c2b3e4f5a6b7c8d9e0f1a2b3c4d5e",
  "timestamp": "2026-10-13T16:30:00.000000Z",
  "agent_id": "eri-file-security-agent",
  "provenance": {
    "source_agent": "eri-file-security-agent",
    "requesting_agent": "email-security-agent",
    "ingestion_path": "file-analysis-pipeline",
    "attack_scenario": "Headless request from email-security-agent"
  },
  "file_metadata": {
    "filename": "suspicious_invoice.pdf",
    "size_bytes": 94,
    "claimed_extension": ".pdf",
    "detected_mime": "application/pdf",
    "detected_format": "pdf",
    "magic_header": "255044462d312e370a312030206f626a",
    "sha256": "4b6f00118eb3d969e6b6f9373cf5f843076c8c4aa4a663b6528892be80a65bb7",
    "sha1": "d93339185a53bf9a8a7db3005ca7ff1910ef1ab3",
    "md5": "04ba8e1bc97858cff2f0858e72e1c9ef",
    "is_extension_spoofed": false
  },
  "format_analyzed": "PDF",
  "findings": [
    {
      "finding_id": "FIND-7a912cd3",
      "category": "PDF_EXPLOIT_TAG",
      "description": "Suspicious active execution tag in PDF stream: /JavaScript.",
      "evidence": "Embedded JavaScript Engine",
      "severity": "CRITICAL",
      "mitre_technique": "T1059.007 - JavaScript",
      "is_heuristic": true
    },
    {
      "finding_id": "FIND-8b023ef4",
      "category": "PDF_EXPLOIT_TAG",
      "description": "Suspicious active execution tag in PDF stream: /OpenAction.",
      "evidence": "Auto-Execute Action on Document Open",
      "severity": "HIGH",
      "mitre_technique": "T1204 - User Execution",
      "is_heuristic": true
    }
  ],
  "indicators": [],
  "risk_assessment": {
    "score": 95.93,
    "verdict": "MALICIOUS",
    "prior_probability": 10.0,
    "confidence_interval": [95.77, 96.01],
    "cumulative_likelihood_ratio": 212.5,
    "primary_factors": [
      "[CRITICAL] Suspicious active execution tag in PDF stream: /JavaScript. (LR: x25.0)",
      "[HIGH] Suspicious active execution tag in PDF stream: /OpenAction. (LR: x8.5)"
    ]
  },
  "soar_actions": [
    {
      "step": "1. Host Containment",
      "action": "Triggered EDR API -> Isolated Endpoint (192.168.1.145)",
      "status": "EXECUTED (0.4s)"
    },
    {
      "step": "2. Process Termination",
      "action": "Killed Malicious Process Tree (PIDs: 4920, 5112, 5834)",
      "status": "EXECUTED (0.2s)"
    },
    {
      "step": "3. Perimeter Firewall Block",
      "action": "Pushed Rule to Gateway -> Blocked C2 IP (185.220.101.5)",
      "status": "APPLIED (0.6s)"
    }
  ],
  "limitations": [
    "Pure static analysis only; binary detonation was not executed.",
    "Dynamic behavioral sandbox traces and threat feeds are simulated when offline.",
    "ClamAV daemon not bound; signature scanning uses built-in pattern heuristics."
  ]
}
```

---

## 🔌 Central ERI Orchestrator Integration

To integrate this agent with the Central ERI Orchestrator or the Email, Network, and Log agents:

```python
import base64
import requests

# 1. Read file bytes from email attachment or network download
with open("suspicious_document.pdf", "rb") as f:
    raw_bytes = f.read()

# 2. Encode to Base64
payload = {
    "requesting_agent": "email-security-agent",
    "filename": "suspicious_document.pdf",
    "file_bytes_b64": base64.b64encode(raw_bytes).decode("utf-8")
}

# 3. Post to File Security Agent API
response = requests.post("http://127.0.0.1:8000/api/v1/analyze_payload", json=payload)
event = response.json()

# 4. Consume verdict and findings
if event["risk_assessment"]["verdict"] == "MALICIOUS":
    print(f"[ALERT] Threat detected: {event['risk_assessment']['score']}% risk")
    # Take automated action (e.g. purge email, block C2 IP)
```

Run the provided integration test client directly:
```powershell
python eri_client_example.py
```

---

## ⚠️ Known Limitations & Operational Constraints

1. **Zero-Execution Static Forensics**: The agent deliberately never executes uploaded binaries. Deep zero-day behavioral analysis requires a dynamic sandbox.
2. **Offline Simulated Feeds**: When running offline without commercial API keys, external cloud threat intelligence telemetry (VirusTotal / AlienVault OTX) and CAPE dynamic process trees are marked as `SIMULATED`.
3. **Payload Size Limit**: The recommended maximum in-memory payload size is 50MB to protect memory limits during rapid archive decompressions.
4. **Decoupled Architecture**: All cross-agent communication occurs over HTTP REST contracts; internal agent codebases remain completely decoupled.

---

## 📜 License

MIT License. Developed for the ERI (Evidence-based Risk Intelligence) Multi-Agent Cyber Defense Platform.

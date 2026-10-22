"""
api.py
FastAPI Microservice for Central ERI Orchestrator Integration.
Exposes health checks, capabilities, schema, and analysis endpoints.
"""
import base64
from datetime import datetime, timezone
from fastapi import FastAPI, UploadFile, File, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from core.orchestrator import AIOrchestrator
from core.schema import ERISecurityEvent

app = FastAPI(
    title="ERI File Security Agent Microservice",
    description="Evidence-based Risk Intelligence (ERI) File Security Agent REST API for inter-agent correlation.",
    version="1.0.0"
)

# Enable CORS for cross-agent web and microservice communication
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

orchestrator = AIOrchestrator()


class AnalyzePayloadRequest(BaseModel):
    requesting_agent: str = Field(default="central-orchestrator", json_schema_extra={"example": "email-security-agent"}, description="Calling agent ID")
    filename: str = Field(..., json_schema_extra={"example": "invoice_attachment.pdf"}, description="Filename including extension")
    file_bytes_b64: str = Field(..., description="Base64 encoded raw binary file bytes")


@app.get("/", tags=["Discovery"])
def root():
    return {
        "agent": "eri-file-security-agent",
        "status": "ONLINE",
        "version": "1.0.0",
        "documentation": "/docs",
        "health": "/api/v1/health",
        "capabilities": "/api/v1/capabilities",
        "schema": "/api/v1/schema"
    }


@app.get("/api/v1/health", tags=["Health"])
def health_check():
    return {
        "status": "HEALTHY",
        "agent_id": "eri-file-security-agent",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "orchestrator_ready": True
    }


@app.get("/api/v1/capabilities", tags=["Discovery"])
def get_capabilities():
    return {
        "agent_id": "eri-file-security-agent",
        "supported_formats": ["PDF", "DOCX", "ZIP", "JPG", "PNG", "EXE", "MP4", "MP3", "PS1", "BAT"],
        "analysis_mode": "Zero-Execution Static Forensics",
        "implemented_techniques": [
            "Offset 0x00 magic byte inspection and extension masquerading detection (MITRE T1036)",
            "PE binary header, section entropy, and IAT dangerous Win32 API parsing (pefile)",
            "PDF stream object parsing for /JavaScript, /Launch, and /OpenAction exploit tags",
            "Office OpenXML (DOCX/XLSX) and OLE macro scanning with template injection detection",
            "ZIP archive in-memory traversal, Zip Slip path traversal, and double-extension detection",
            "JPEG/PNG EXIF comment analysis and appended trailer steganography detection",
            "MP4 ISO box traversal (ftyp, moov, mdat) and embedded script scanning",
            "MP3 ID3v2 tag metadata inspection and appended code payload detection",
            "Script AST heuristic de-obfuscation (PowerShell, Batch, VBScript)",
            "Evidence-based Bayesian risk assessment with 95% confidence intervals"
        ],
        "simulated_features": [
            "Dynamic CAPE sandbox process tree execution telemetry (safe static-only enforcement)",
            "External cloud threat intelligence feeds (VirusTotal, AlienVault OTX, AbuseIPDB) in offline mode"
        ],
        "unavailable_tools": [
            "ClamAV daemon (not running locally; built-in static pattern heuristics active)",
            "YARA C-bindings (pure-Python pattern heuristics active)"
        ],
        "limitations": [
            "Uploaded files are never executed. Zero-day memory-only evasion requires live sandbox detonation.",
            "Maximum recommended in-memory analysis payload size is 50MB."
        ]
    }


@app.get("/api/v1/schema", tags=["Discovery"])
def get_event_schema():
    """Returns the versioned JSON Schema for the ERISecurityEvent."""
    return ERISecurityEvent.model_json_schema()


@app.post("/api/v1/analyze", response_model=ERISecurityEvent, tags=["Analysis"])
async def analyze_uploaded_file(file: UploadFile = File(...)):
    """
    Multipart Form Upload Endpoint.
    Used for manual file uploads from analysts, browser interfaces, and test clients.
    """
    try:
        content = await file.read()
        res = orchestrator.run_investigation(
            file_name=file.filename or "unknown.bin",
            file_bytes=content,
            attack_scenario="API Multipart Upload",
            source_agent="analyst-upload"
        )
        return res["eri_event"]
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"File investigation failed: {str(e)}"
        )


@app.post("/api/v1/analyze_payload", response_model=ERISecurityEvent, tags=["Analysis"])
def analyze_base64_payload(payload: AnalyzePayloadRequest):
    """
    Headless JSON Base64 Endpoint.
    Used by the Central ERI Orchestrator, Email Security Agent, Network Security Agent, and Log Agent.
    """
    try:
        raw_bytes = base64.b64decode(payload.file_bytes_b64)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid Base64 encoded file payload."
        )

    try:
        res = orchestrator.run_investigation(
            file_name=payload.filename,
            file_bytes=raw_bytes,
            attack_scenario=f"Headless request from {payload.requesting_agent}",
            source_agent=payload.requesting_agent
        )
        return res["eri_event"]
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Investigation failed: {str(e)}"
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

"""
engines/pdf_analyzer.py
Static PDF inspection: scans for active execution tags, obfuscated streams,
embedded payloads, and auto-execution triggers.
"""
import re
from typing import Dict, Any, List

PDF_SUSPICIOUS_TAGS = [
    (b"/JavaScript", "Embedded JavaScript Engine", "T1059.007 - JavaScript"),
    (b"/JS", "Direct JavaScript Execution Stream", "T1059.007 - JavaScript"),
    (b"/Launch", "Executable Process Launch Command", "T1204.002 - Malicious File"),
    (b"/OpenAction", "Auto-Execute Action on Document Open", "T1204 - User Execution"),
    (b"/AA", "Additional Actions Auto-Trigger", "T1204 - User Execution"),
    (b"/EmbeddedFiles", "Hidden Dropper / Embedded File Payload", "T1027 - Obfuscated Files"),
    (b"/RichMedia", "Embedded Flash / Rich Media Vector", "T1203 - Exploitation for Client Execution"),
    (b"/XFA", "XML Forms Architecture Dynamic Scripting", "T1059 - Command and Scripting Interpreter"),
    (b"/URI", "External Network Beaconing URI", "T1071.001 - Web Protocols")
]

SUSPICIOUS_JS_PATTERNS = [
    (rb"eval\s*\(", "Dynamic Code Evaluation (eval)"),
    (rb"unescape\s*\(", "Shellcode String Unescape"),
    (rb"String\.fromCharCode", "String Obfuscation Array"),
    (rb"powershell(\.exe)?", "PowerShell Invocation from PDF"),
    (rb"cmd(\.exe)?", "Command Shell Invocation from PDF"),
]


def analyze_pdf(file_bytes: bytes, filename: str = "document.pdf") -> Dict[str, Any]:
    is_valid_pdf = file_bytes.startswith(b"%PDF")
    suspicious_tags: List[Dict[str, str]] = []
    js_indicators: List[str] = []
    extracted_urls: List[str] = []
    structural_anomalies: List[str] = []

    # 1. Inspect tags
    for tag_bytes, desc, mitre in PDF_SUSPICIOUS_TAGS:
        if tag_bytes in file_bytes:
            suspicious_tags.append({
                "tag": tag_bytes.decode("latin-1", errors="ignore"),
                "description": desc,
                "mitre": mitre
            })

    # 2. Inspect embedded JS patterns
    for pat, desc in SUSPICIOUS_JS_PATTERNS:
        if re.search(pat, file_bytes, re.IGNORECASE):
            js_indicators.append(desc)

    # 3. Extract any URI targets
    for match in re.finditer(rb"/URI\s*\((https?://[^)]+)\)", file_bytes, re.IGNORECASE):
        url = match.group(1).decode("utf-8", errors="ignore")
        if url not in extracted_urls:
            extracted_urls.append(url)

    # 4. Check object counts for structural obfuscation
    obj_count = len(re.findall(rb"\b\d+\s+\d+\s+obj\b", file_bytes))
    endobj_count = len(re.findall(rb"\bendobj\b", file_bytes))
    if obj_count > 0 and abs(obj_count - endobj_count) > 2:
        structural_anomalies.append(f"Mismatched object markers: {obj_count} obj vs {endobj_count} endobj")

    is_malicious = (
        len(suspicious_tags) >= 2 or
        b"/JavaScript" in file_bytes or
        b"/Launch" in file_bytes or
        bool(js_indicators)
    )

    return {
        "is_valid_pdf": is_valid_pdf,
        "format": "Adobe Portable Document Format (PDF)",
        "suspicious_tags": suspicious_tags,
        "js_indicators": js_indicators,
        "extracted_urls": extracted_urls,
        "structural_anomalies": structural_anomalies,
        "is_malicious": is_malicious
    }

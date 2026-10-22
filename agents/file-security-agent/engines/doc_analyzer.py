"""
engines/doc_analyzer.py
Static Microsoft Office OpenXML (DOCX/XLSX) and OLE document inspection.
Detects VBA macros, external template injection, DDE triggers, and process spawning.
"""
import io
import re
import zipfile
from typing import Dict, Any, List

VBA_KEYWORDS = [
    (b"AutoOpen", "Auto-Executing Word Macro Trigger", "T1204.002 - Malicious File"),
    (b"Document_Open", "Auto-Executing Word Document Macro", "T1204.002 - Malicious File"),
    (b"Workbook_Open", "Auto-Executing Excel Workbook Macro", "T1204.002 - Malicious File"),
    (b"AutoExec", "Auto-Executing Access / Word Macro", "T1204.002 - Malicious File"),
    (b"Auto_Open", "Auto-Executing Legacy Macro", "T1204.002 - Malicious File"),
    (b"Shell", "Process Spawning via Shell Execution", "T1059.005 - Visual Basic"),
    (b"WScript.Shell", "Windows Script Host Execution Hook", "T1059.005 - Visual Basic"),
    (b"CreateObject", "Dynamic COM / OLE Object Instantiation", "T1059.005 - Visual Basic"),
    (b"powershell", "PowerShell Execution from Macro", "T1059.001 - PowerShell"),
    (b"cmd.exe", "Command Shell Spawning", "T1059.003 - Windows Command Shell"),
]


def analyze_office_doc(file_bytes: bytes, filename: str = "document.docx") -> Dict[str, Any]:
    is_zip_based = file_bytes.startswith(b"PK\x03\x04")
    is_ole_based = file_bytes.startswith(b"\xd0\xcf\x11\xe0")

    macro_indicators: List[Dict[str, str]] = []
    template_injections: List[str] = []
    has_vba_bin = False
    contained_xml_parts: List[str] = []

    # 1. Deep ZIP inspection if OpenXML (.docx / .xlsx)
    if is_zip_based:
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes)) as z:
                contained_xml_parts = z.namelist()
                for part in contained_xml_parts:
                    part_lower = part.lower()
                    if "vbaproject.bin" in part_lower:
                        has_vba_bin = True
                        vba_data = z.read(part)
                        for kw, desc, mitre in VBA_KEYWORDS:
                            if kw.lower() in vba_data.lower():
                                macro_indicators.append({
                                    "keyword": kw.decode("latin-1"),
                                    "description": desc,
                                    "mitre": mitre
                                })

                    # Check for External Template Injection (CVE-2017-0199 style)
                    if part_lower.endswith(".rels"):
                        try:
                            rels_content = z.read(part).decode("utf-8", errors="ignore")
                            for match in re.finditer(r'Target="([^"]+)"[^>]+TargetMode="External"', rels_content, re.IGNORECASE):
                                url = match.group(1)
                                if url.startswith("http://") or url.startswith("https://"):
                                    template_injections.append(url)
                        except Exception:
                            pass
        except Exception:
            pass

    # 2. Raw byte scan for macros (applies to OLE .doc or if ZIP parse failed)
    if not macro_indicators:
        for kw, desc, mitre in VBA_KEYWORDS:
            if kw in file_bytes:
                macro_indicators.append({
                    "keyword": kw.decode("latin-1"),
                    "description": desc,
                    "mitre": mitre
                })

    if b"vbaProject.bin" in file_bytes:
        has_vba_bin = True

    # 3. Check for DDE execution
    dde_detected = bool(re.search(rb"\b(DDE|DDEAUTO)\b", file_bytes, re.IGNORECASE))
    if dde_detected:
        macro_indicators.append({
            "keyword": "DDE/DDEAUTO",
            "description": "Dynamic Data Exchange (DDE) Command Execution",
            "mitre": "T1204.002 - Malicious File"
        })

    is_malicious = (
        len(macro_indicators) >= 2 or
        (has_vba_bin and len(macro_indicators) >= 1) or
        bool(template_injections) or
        dde_detected
    )

    return {
        "is_valid_office": is_zip_based or is_ole_based,
        "format": "Microsoft Office OpenXML (ZIP)" if is_zip_based else ("Microsoft Office OLE" if is_ole_based else "Office Document"),
        "has_vba_macros": has_vba_bin or len(macro_indicators) > 0,
        "macro_indicators": macro_indicators,
        "template_injections": template_injections,
        "is_malicious": is_malicious
    }

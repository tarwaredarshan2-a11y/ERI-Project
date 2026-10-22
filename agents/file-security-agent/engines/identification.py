"""
engines/identification.py
Inspects raw magic bytes (offset 0x00) and detects MITRE T1036 Masquerading.
"""
import hashlib
from typing import Dict, Any

MAGIC_SIGNATURES = [
    (b"%PDF", "pdf", "application/pdf", "Adobe PDF Document"),
    (b"MZ", "pe", "application/x-dsexec", "Windows PE Executable"),
    (b"PK\x03\x04", "zip", "application/zip", "ZIP Archive / OpenXML Container"),
    (b"\xd0\xcf\x11\xe0", "ole", "application/x-ole-storage", "OLE Compound Document"),
    (b"\x89PNG\r\n\x1a\n", "png", "image/png", "Portable Network Graphics (PNG)"),
    (b"\xff\xd8\xff", "jpg", "image/jpeg", "JPEG Image"),
    (b"ID3", "mp3", "audio/mpeg", "MP3 Audio (ID3v2)"),
    (b"\xff\xfb", "mp3", "audio/mpeg", "MP3 Audio (MPEG-1 Layer 3)"),
    (b"\xff\xf3", "mp3", "audio/mpeg", "MP3 Audio (MPEG-2 Layer 3)"),
    (b"ftyp", "mp4", "video/mp4", "MP4 Container (ISO Base Media)"),
]

OFFICE_OPENXML_EXTENSIONS = {"docx", "xlsx", "pptx"}
OFFICE_OLE_EXTENSIONS = {"doc", "xls", "ppt"}
SCRIPT_EXTENSIONS = {"ps1", "bat", "vbs", "js", "sh", "cmd"}


def calculate_hashes(file_bytes: bytes) -> Dict[str, str]:
    return {
        "md5": hashlib.md5(file_bytes).hexdigest(),
        "sha1": hashlib.sha1(file_bytes).hexdigest(),
        "sha256": hashlib.sha256(file_bytes).hexdigest(),
    }


def detect_file_type(file_bytes: bytes, filename: str) -> Dict[str, Any]:
    ext = filename.lower().split('.')[-1] if '.' in filename else ""
    detected_format = "unknown"
    mime = "application/octet-stream"
    description = "Unknown Binary"
    header_hex = file_bytes[:16].hex() if file_bytes else ""

    if not file_bytes:
        return {
            "format": "empty",
            "mime": "inode/x-empty",
            "description": "Empty File",
            "is_spoofed": False,
            "header_hex": "",
            "claimed_ext": ext,
        }

    # Match magic bytes
    for sig, fmt, m, desc in MAGIC_SIGNATURES:
        if sig == b"ftyp":
            if len(file_bytes) >= 8 and file_bytes[4:8] == b"ftyp":
                detected_format, mime, description = fmt, m, desc
                break
        elif file_bytes.startswith(sig):
            detected_format, mime, description = fmt, m, desc
            break

    # Contextual check: If it's a ZIP-based file claiming to be DOCX/XLSX
    if detected_format == "zip" and ext in OFFICE_OPENXML_EXTENSIONS:
        # Check if it has OpenXML indicators
        if b"[Content_Types].xml" in file_bytes[:4096]:
            detected_format = "docx"
            mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document" if ext == "docx" else "application/zip"
            description = "Microsoft Office OpenXML Document"

    # Contextual check: If it's an OLE container claiming to be DOC/XLS
    if detected_format == "ole" and ext in OFFICE_OLE_EXTENSIONS:
        detected_format = "doc"
        mime = "application/msword" if ext == "doc" else "application/vnd.ms-excel"
        description = "Microsoft Office OLE Document"

    # Plain Text / Script heuristic detection
    if detected_format == "unknown":
        sample = file_bytes[:1024]
        if b"\x00" not in sample:
            printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
            if printable / len(sample) > 0.85:
                detected_format = "script" if ext in SCRIPT_EXTENSIONS else "text"
                mime = "text/plain"
                description = "Script or Plain Text Content"

    # Extension mismatch logic (MITRE T1036)
    valid_mappings = {
        "pdf": {"pdf"},
        "exe": {"pe"},
        "dll": {"pe"},
        "zip": {"zip"},
        "docx": {"docx", "zip", "ole"},
        "xlsx": {"docx", "zip", "ole"},
        "doc": {"doc", "ole"},
        "png": {"png"},
        "jpg": {"jpg"},
        "jpeg": {"jpg"},
        "mp4": {"mp4"},
        "mp3": {"mp3"},
        "ps1": {"script", "text"},
        "bat": {"script", "text"},
        "vbs": {"script", "text"},
        "js": {"script", "text"},
        "sh": {"script", "text"},
        "txt": {"text", "script"},
    }

    is_spoofed = False
    if ext in valid_mappings:
        if detected_format not in valid_mappings[ext]:
            is_spoofed = True

    return {
        "format": detected_format,
        "mime": mime,
        "description": description,
        "is_spoofed": is_spoofed,
        "header_hex": header_hex,
        "claimed_ext": ext,
    }

"""
engines/media_analyzer.py
Static analysis for MP4 video containers and MP3 audio streams.
Inspects container atom boxes, audio frame sync headers, and checks for trailing/embedded payloads.
"""
import struct
from typing import Dict, Any, List


def analyze_media(file_bytes: bytes, filename: str = "media.mp4") -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    indicators: List[str] = []
    ext = filename.lower().split('.')[-1] if '.' in filename else ""

    is_mp4 = len(file_bytes) >= 8 and file_bytes[4:8] == b"ftyp"
    is_mp3 = (
        file_bytes.startswith(b"ID3") or
        file_bytes.startswith(b"\xff\xfb") or
        file_bytes.startswith(b"\xff\xf3") or
        file_bytes.startswith(b"\xff\xf2")
    )

    format_name = "Unknown Media"

    if is_mp4:
        format_name = "MP4 Video Container (ISO Base Media)"
        # Box walking
        offset = 0
        boxes: List[str] = []
        file_len = len(file_bytes)

        try:
            while offset + 8 <= file_len:
                box_size = struct.unpack(">I", file_bytes[offset:offset + 4])[0]
                box_type = file_bytes[offset + 4:offset + 8].decode("latin-1", errors="ignore")
                boxes.append(box_type)

                if box_size == 0:
                    # Box extends to end of file
                    break
                elif box_size == 1:
                    # 64-bit extended size
                    if offset + 16 <= file_len:
                        box_size = struct.unpack(">Q", file_bytes[offset + 8:offset + 16])[0]
                    else:
                        break

                if box_size < 8:
                    break

                offset += box_size
                if len(boxes) > 64:
                    break
        except Exception:
            pass

        # 1. Structural check: Valid MP4 must have 'moov' (movie metadata) or 'mdat' (media data)
        if "moov" not in boxes and "mdat" not in boxes:
            findings.append({
                "category": "STRUCTURE",
                "description": "Malformed MP4 container: missing core 'moov' or 'mdat' atom boxes.",
                "evidence": f"Detected atoms: {boxes[:6]}",
                "severity": "MEDIUM",
                "mitre": "T1036 - Masquerading"
            })

        # 2. Check for script interpreter invocations hidden in MP4 container
        lower_bytes = file_bytes.lower()
        if b"powershell" in lower_bytes or b"cmd.exe" in lower_bytes or b"/bin/sh" in lower_bytes:
            findings.append({
                "category": "EMBEDDED_SCRIPT",
                "description": "Command interpreter execution string detected inside MP4 container stream.",
                "evidence": "Found 'powershell', 'cmd.exe', or '/bin/sh' byte patterns",
                "severity": "HIGH",
                "mitre": "T1059 - Command and Scripting Interpreter"
            })
            indicators.append("Embedded_Script_In_MP4")

        # 3. Check for embedded PE binary inside MP4 container
        mz_pos = file_bytes.find(b"MZ\x90\x00")
        if mz_pos != -1 and mz_pos > 8:
            findings.append({
                "category": "EMBEDDED_EXECUTABLE",
                "description": f"Embedded Windows PE executable detected at offset 0x{mz_pos:X} within MP4 container.",
                "evidence": f"MZ header detected at offset 0x{mz_pos:X}",
                "severity": "CRITICAL",
                "mitre": "T1027 - Obfuscated Files or Information"
            })
            indicators.append("Embedded_PE_In_MP4")

    elif is_mp3:
        format_name = "MP3 Audio (MPEG Audio Layer III)"

        # 1. Inspect ID3v2 metadata if present
        if file_bytes.startswith(b"ID3"):
            header_sample = file_bytes[:min(2048, len(file_bytes))]
            if b"powershell" in header_sample.lower() or b"cmd.exe" in header_sample.lower() or b"javascript:" in header_sample.lower():
                findings.append({
                    "category": "SUSPICIOUS_METADATA",
                    "description": "Script execution command embedded within MP3 ID3 metadata tags.",
                    "evidence": "Script keywords found in ID3 tag frames",
                    "severity": "HIGH",
                    "mitre": "T1027 - Obfuscated Files or Information"
                })
                indicators.append("Script_In_MP3_ID3")

        # 2. Check for appended executable code or injection APIs
        if b"VirtualAlloc" in file_bytes or b"CreateRemoteThread" in file_bytes:
            findings.append({
                "category": "EMBEDDED_CODE",
                "description": "Win32 process injection API signature detected inside MP3 audio file.",
                "evidence": "Memory injection API string in audio payload",
                "severity": "CRITICAL",
                "mitre": "T1055 - Process Injection"
            })
            indicators.append("Win32_APIs_In_MP3")

        # 3. Check for trailing PE binary
        mz_pos = file_bytes.find(b"MZ\x90\x00")
        if mz_pos != -1 and mz_pos > 10:
            findings.append({
                "category": "EMBEDDED_EXECUTABLE",
                "description": f"Windows executable payload appended after MP3 stream at offset 0x{mz_pos:X}.",
                "evidence": f"Appended executable header at 0x{mz_pos:X}",
                "severity": "CRITICAL",
                "mitre": "T1027 - Obfuscated Files or Information"
            })
            indicators.append("Appended_PE_In_MP3")

    else:
        findings.append({
            "category": "STRUCTURE",
            "description": "Media file does not conform to valid MP4 (ftyp) or MP3 audio stream headers.",
            "evidence": "Unrecognized media stream header",
            "severity": "LOW",
            "mitre": None
        })

    is_malicious = any(f["severity"] in ["HIGH", "CRITICAL"] for f in findings)

    return {
        "format": format_name,
        "is_valid_media": is_mp4 or is_mp3,
        "findings": findings,
        "indicators": indicators,
        "is_malicious": is_malicious
    }

"""
engines/image_analyzer.py
Static analysis for JPEG and PNG images.
Inspects chunk structure, EXIF comments, and detects appended steganographic payloads.
"""
from typing import Dict, Any, List


def analyze_image(file_bytes: bytes, filename: str = "image.png") -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    indicators: List[str] = []
    is_png = file_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    is_jpg = file_bytes.startswith(b"\xff\xd8\xff")
    format_name = "Unknown Image"

    if is_png:
        format_name = "PNG (Portable Network Graphics)"
        # 1. Search for IEND chunk marker
        iend_pos = file_bytes.find(b"IEND")
        if iend_pos != -1:
            # IEND chunk consists of 4 bytes length (00 00 00 00) + 'IEND' (4 bytes) + 4 bytes CRC = total 12 bytes
            expected_end = iend_pos + 8
            trailing_len = len(file_bytes) - expected_end

            if trailing_len > 64:
                trailing_data = file_bytes[expected_end:]
                findings.append({
                    "category": "STEGANOGRAPHY",
                    "description": f"Detected {trailing_len} bytes of data appended after PNG IEND chunk.",
                    "evidence": f"Trailer size: {trailing_len} bytes at offset 0x{expected_end:X}",
                    "severity": "HIGH",
                    "mitre": "T1027 - Obfuscated Files or Information"
                })

                # Check if appended payload contains executable or script code
                if trailing_data.startswith(b"MZ") or b"powershell" in trailing_data.lower() or b"cmd.exe" in trailing_data.lower():
                    findings.append({
                        "category": "EMBEDDED_PAYLOAD",
                        "description": "Appended PNG trailer contains Windows executable or script payload.",
                        "evidence": "Executable magic 'MZ' or script keywords found in trailing bytes",
                        "severity": "CRITICAL",
                        "mitre": "T1059 - Command and Scripting Interpreter"
                    })
                    indicators.append("Appended_Executable_Payload_In_PNG")

        # 2. Check for script injection inside text metadata chunks (tEXt / zTXt)
        for text_chunk in (b"tEXt", b"zTXt", b"iTXt"):
            if text_chunk in file_bytes:
                chunk_slice = file_bytes[file_bytes.find(text_chunk):file_bytes.find(text_chunk) + 512]
                if b"powershell" in chunk_slice.lower() or b"eval(" in chunk_slice.lower() or b"base64" in chunk_slice.lower():
                    findings.append({
                        "category": "SUSPICIOUS_METADATA",
                        "description": f"Suspicious script execution string detected inside PNG {text_chunk.decode('latin-1')} chunk.",
                        "evidence": "Script keyword inside metadata chunk",
                        "severity": "HIGH",
                        "mitre": "T1027 - Obfuscated Files or Information"
                    })

    elif is_jpg:
        format_name = "JPEG (Joint Photographic Experts Group)"
        # Search for End of Image marker 0xFF 0xD9
        eoi_pos = file_bytes.rfind(b"\xff\xd9")
        if eoi_pos != -1:
            trailing_len = len(file_bytes) - (eoi_pos + 2)
            if trailing_len > 64:
                trailing_data = file_bytes[eoi_pos + 2:]
                findings.append({
                    "category": "STEGANOGRAPHY",
                    "description": f"Detected {trailing_len} bytes of data appended after JPEG EOI marker.",
                    "evidence": f"Trailing data after 0xFFD9: {trailing_len} bytes",
                    "severity": "HIGH",
                    "mitre": "T1027 - Obfuscated Files or Information"
                })

                if trailing_data.startswith(b"MZ") or b"powershell" in trailing_data.lower() or b"cmd.exe" in trailing_data.lower():
                    findings.append({
                        "category": "EMBEDDED_PAYLOAD",
                        "description": "Appended JPEG trailer contains executable or script payload.",
                        "evidence": "Executable magic 'MZ' or script keywords found after JPEG EOI",
                        "severity": "CRITICAL",
                        "mitre": "T1059 - Command and Scripting Interpreter"
                    })
                    indicators.append("Appended_Executable_Payload_In_JPEG")

        # Check for executable code embedded in JPEG COM (Comment) segment 0xFF 0xFE
        com_pos = file_bytes.find(b"\xff\xfe")
        if com_pos != -1 and com_pos + 256 <= len(file_bytes):
            com_slice = file_bytes[com_pos:com_pos + 256]
            if b"powershell" in com_slice.lower() or b"cmd.exe" in com_slice.lower() or b"http://" in com_slice.lower():
                findings.append({
                    "category": "SUSPICIOUS_METADATA",
                    "description": "Suspicious script or URL detected in JPEG COM (Comment) segment.",
                    "evidence": "Script command inside JPEG comment",
                    "severity": "MEDIUM",
                    "mitre": "T1027 - Obfuscated Files or Information"
                })

    else:
        findings.append({
            "category": "STRUCTURE",
            "description": "File does not match valid JPEG or PNG header specifications.",
            "evidence": "Corrupted or non-standard image magic bytes",
            "severity": "MEDIUM",
            "mitre": "T1036 - Masquerading"
        })

    is_malicious = any(f["severity"] in ["HIGH", "CRITICAL"] for f in findings)

    return {
        "format": format_name,
        "is_valid_image": is_png or is_jpg,
        "findings": findings,
        "indicators": indicators,
        "is_malicious": is_malicious
    }

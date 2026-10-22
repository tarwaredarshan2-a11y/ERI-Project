"""
engines/pe_analyzer.py
Static PE binary inspection using pefile and byte heuristics.
Extracts section entropy, imported Win32 APIs, and packer signatures.
"""
import math
from typing import Dict, Any, List

DANGEROUS_APIS = [
    ("VirtualAllocEx", "Memory Allocation / Injection", "T1055 - Process Injection"),
    ("WriteProcessMemory", "Process Memory Tampering", "T1055 - Process Injection"),
    ("CreateRemoteThread", "Remote Thread Injection", "T1055 - Process Injection"),
    ("QueueUserAPC", "Early Bird / APC Injection", "T1055 - Process Injection"),
    ("SetThreadContext", "Thread Hijacking", "T1055.003 - Thread Execution Hijacking"),
    ("RegSetValueExA", "Registry RunKey Persistence", "T1547.001 - Registry Run Keys"),
    ("RegSetValueExW", "Registry RunKey Persistence", "T1547.001 - Registry Run Keys"),
    ("WSAStartup", "Network Socket Initialization", "T1071 - C2 Communication"),
    ("InternetOpenA", "WinINet Web Connection", "T1071.001 - Web Protocols"),
    ("URLDownloadToFileA", "File Download Stager", "T1105 - Ingress Tool Transfer"),
    ("IsDebuggerPresent", "Anti-Analysis / Debugger Check", "T1497 - Virtualization/Sandbox Evasion"),
    ("CheckRemoteDebuggerPresent", "Anti-Analysis Check", "T1497 - Virtualization/Sandbox Evasion"),
    ("vssadmin", "Volume Shadow Copy Deletion", "T1490 - Inhibit System Recovery"),
]

PACKER_SECTIONS = {"UPX0", "UPX1", "UPX2", ".upx", ".aspack", ".fsg", ".themida", ".mpress"}


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for x in range(256):
        count = data.count(bytes([x]))
        if count > 0:
            p_x = float(count) / length
            entropy -= p_x * math.log(p_x, 2)
    return round(entropy, 2)


def analyze_pe(file_bytes: bytes, filename: str = "unknown") -> Dict[str, Any]:
    is_pe = file_bytes.startswith(b"MZ")
    overall_entropy = calculate_entropy(file_bytes)
    sections_info: List[Dict[str, Any]] = []
    found_apis: List[Dict[str, str]] = []
    packer_indicators: List[str] = []
    pe_parsed = False

    if is_pe:
        try:
            import pefile
            pe = pefile.PE(data=file_bytes, fast_load=True)
            pe_parsed = True

            # Inspect sections
            for section in getattr(pe, "sections", []):
                sec_name = section.Name.decode("utf-8", errors="ignore").strip("\x00")
                sec_entropy = calculate_entropy(section.get_data())
                sections_info.append({
                    "name": sec_name,
                    "entropy": sec_entropy,
                    "size": section.SizeOfRawData,
                    "is_high_entropy": sec_entropy > 7.0
                })
                if sec_name.upper() in PACKER_SECTIONS or sec_name.startswith("UPX"):
                    packer_indicators.append(f"Packer section detected: {sec_name}")

            # Inspect IAT imports if available
            try:
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                    for entry in pe.DIRECTORY_ENTRY_IMPORT:
                        for imp in entry.imports:
                            if imp.name:
                                imp_name = imp.name.decode("utf-8", errors="ignore")
                                for api_name, cat, mitre in DANGEROUS_APIS:
                                    if api_name.lower() == imp_name.lower():
                                        found_apis.append({
                                            "api": api_name,
                                            "category": cat,
                                            "mitre": mitre
                                        })
            except Exception:
                pass

        except Exception:
            # Fallback to byte-level search if pefile parse fails on partial/corrupted PE
            pe_parsed = False

    # Heuristic raw byte scan for APIs if pefile did not find or could not run
    if not found_apis:
        for api_name, cat, mitre in DANGEROUS_APIS:
            if api_name.encode("utf-8") in file_bytes:
                found_apis.append({
                    "api": api_name,
                    "category": cat,
                    "mitre": mitre
                })

    is_high_entropy = overall_entropy > 7.0 or any(s.get("is_high_entropy") for s in sections_info)

    return {
        "is_valid_pe": is_pe,
        "pe_parsed": pe_parsed,
        "format": "Windows PE Executable (PE32/PE32+)" if is_pe else "Non-PE Binary",
        "entropy": overall_entropy,
        "is_packed": is_high_entropy or bool(packer_indicators),
        "sections": sections_info,
        "packer_indicators": packer_indicators,
        "suspicious_apis": found_apis,
        "is_malicious": len(found_apis) >= 2 or (is_high_entropy and len(found_apis) >= 1)
    }

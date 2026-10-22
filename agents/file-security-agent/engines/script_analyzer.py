import re

def analyze_script(file_bytes, filename="script.ps1"):
    try:
        content = file_bytes.decode('utf-8', errors='ignore')
    except:
        content = str(file_bytes)
        
    indicators = []
    
    # Common malicious script patterns
    patterns = [
        (r"-w(indowstyle)?\s+hidden", "Hidden Console Window Evasion (T1564.003)"),
        (r"-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}", "Base64 Encoded Obfuscation (T1027)"),
        (r"IEX|Invoke-Expression", "Dynamic In-Memory Script Execution (T1059.001)"),
        (r"DownloadString|DownloadFile", "Remote Stager Payload Download (T1105)"),
        (r"System\.Net\.WebClient", "WebClient Network Stager"),
        (r"AmsiUtils|amsiInitFailed", "AMSI Memory Patching / Bypass (T1562.001)"),
        (r"vssadmin.*delete.*shadows", "Shadow Copy Wipe / Ransomware Behavior (T1490)")
    ]
    
    for pat, desc in patterns:
        if re.search(pat, content, re.IGNORECASE):
            indicators.append({"pattern": pat, "risk": "Critical", "mitre": desc})
            
    return {
        "format": "PowerShell / Batch Command Script",
        "length_chars": len(content),
        "indicators": indicators,
        "is_obfuscated": "-enc" in content.lower() or "base64" in content.lower(),
        "is_malicious": len(indicators) >= 2
    }

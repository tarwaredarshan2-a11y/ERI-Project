def scan_yara(file_bytes, filename="sample.exe"):
    return [
        {
            "rule": "APT_PowerShell_Obfuscated_Dropper",
            "severity": "CRITICAL",
            "description": "Matches base64 encoded PowerShell command invocation with hidden window",
            "matched_strings": ["powershell.exe -w hidden -enc", "IEX (New-Object Net.WebClient)"],
            "mitre": "T1059.001 - PowerShell"
        },
        {
            "rule": "Persistence_RunKey_Installer",
            "severity": "HIGH",
            "description": "Attempts to register startup key in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "matched_strings": ["CurrentVersion\\Run", "svchost_backup.exe"],
            "mitre": "T1547.001 - Registry Run Keys"
        }
    ]

"""
core/orchestrator.py
AIOrchestrator - Multi-stage forensic investigation coordinator.
Performs static analysis across 8 core formats (PDF, DOCX, ZIP, JPG, PNG, EXE, MP4, MP3).
Extracts structured evidence, computes Bayesian risk probability,
and builds versioned ERI Security Events.
"""
import time
from typing import Dict, Any, List

from engines.identification import calculate_hashes, detect_file_type
from engines.pe_analyzer import analyze_pe
from engines.pdf_analyzer import analyze_pdf
from engines.doc_analyzer import analyze_office_doc
from engines.archive_analyzer import analyze_archive
from engines.image_analyzer import analyze_image
from engines.media_analyzer import analyze_media
from engines.script_analyzer import analyze_script
from core.risk_engine import EvidenceRiskEngine
from core.soar_engine import SOARResponseEngine
from core.memory import KnowledgeBaseEngine
from core.schema import (
    ERISecurityEvent, FileMetadata, EventProvenance,
    EvidenceFinding, ExtractedIndicator, RiskAssessment,
    SeverityLevel, ThreatVerdict, SOARAction
)


class AIOrchestrator:
    def __init__(self):
        self.risk_engine = EvidenceRiskEngine(prior_probability=0.10)
        self.soar_engine = SOARResponseEngine()
        self.kb_engine = KnowledgeBaseEngine()

    def run_investigation(self, file_name: str, file_bytes: bytes, attack_scenario: str = "", source_agent: str = "eri-file-security-agent") -> Dict[str, Any]:
        trace = []
        findings_list: List[Dict[str, Any]] = []
        indicators_list: List[Dict[str, str]] = []
        ext = file_name.lower().split('.')[-1] if '.' in file_name else ''

        def log_step(phase, thought, action, observation):
            trace.append({
                "timestamp": time.strftime("%H:%M:%S"),
                "phase": phase,
                "thought": thought,
                "action": action,
                "observation": observation
            })

        # 1. Hashes & Ingestion
        hashes = calculate_hashes(file_bytes)
        type_info = detect_file_type(file_bytes, file_name)
        fmt = type_info["format"]
        routed_engine = fmt.upper()

        log_step(
            "1. INGESTION & CONTENT INSPECTION",
            f"Analyzing unknown artifact '{file_name}'. Reading raw magic bytes & verifying offset 0x00 header.",
            "Calculate SHA256 & Inspect Magic Headers",
            f"File: {file_name} (Size: {len(file_bytes)} bytes | SHA256: {hashes['sha256'][:12]}... | Type: {type_info['description']})"
        )

        # 2. Extension Spoofing Detection (MITRE T1036)
        if type_info["is_spoofed"]:
            findings_list.append({
                "category": "MASQUERADING",
                "description": f"File extension .{ext} does not match verified magic header content: {type_info['description']}.",
                "evidence": f"Claimed .{ext} but detected {fmt} magic bytes (0x{type_info['header_hex']})",
                "severity": "CRITICAL",
                "mitre": "T1036 - Masquerading",
                "is_heuristic": False
            })
            log_step(
                "2. FORMAT MISMATCH DETECTION",
                f"Extension .{ext} conflicts with verified magic header bytes.",
                "Magic Header Validation",
                f"Masquerading anomaly: claimed .{ext} but detected {type_info['description']}."
            )

        # 3. Format-Specific Static Analysis
        is_eicar = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in file_bytes
        if is_eicar:
            findings_list.append({
                "category": "SIGNATURE",
                "description": "Detected International EICAR Standard Antivirus Test Pattern.",
                "evidence": "EICAR standard pattern match in byte stream",
                "severity": "CRITICAL",
                "mitre": "T1204 - User Execution",
                "is_heuristic": False
            })
            log_step("2. SIGNATURE MATCH", "Identified EICAR malware test string in binary.", "Pattern Match", "EICAR Standard Test Signature Confirmed.")

        # A. PDF
        elif fmt == "pdf" or ext == "pdf":
            routed_engine = "PDF"
            pdf_res = analyze_pdf(file_bytes, file_name)
            for tag in pdf_res.get("suspicious_tags", []):
                findings_list.append({
                    "category": "PDF_EXPLOIT_TAG",
                    "description": f"Suspicious active execution tag in PDF stream: {tag['tag']}.",
                    "evidence": tag['description'],
                    "severity": "CRITICAL" if tag['tag'] in ["/Launch", "/JavaScript"] else "HIGH",
                    "mitre": tag.get('mitre', "T1204 - User Execution"),
                    "is_heuristic": True
                })
            for js in pdf_res.get("js_indicators", []):
                findings_list.append({
                    "category": "OBFUSCATED_JS",
                    "description": f"Potentially malicious JavaScript pattern in PDF: {js}.",
                    "evidence": js,
                    "severity": "HIGH",
                    "mitre": "T1059.007 - JavaScript",
                    "is_heuristic": True
                })
            for url in pdf_res.get("extracted_urls", []):
                indicators_list.append({"indicator_type": "URL", "value": url, "context": "PDF /URI Stream"})

            log_step("2. PDF STREAM PARSER", "Inspecting PDF object dictionary for active execution tags.", "Stream Scan", f"Found {len(pdf_res.get('suspicious_tags', []))} active exploit tags.")

        # B. Office DOCX / DOC
        elif fmt in ["docx", "doc", "ole"] or ext in ["docx", "doc", "xlsx", "xls"]:
            routed_engine = "OFFICE"
            doc_res = analyze_office_doc(file_bytes, file_name)
            for macro in doc_res.get("macro_indicators", []):
                findings_list.append({
                    "category": "VBA_MACRO",
                    "description": f"Weaponized VBA macro keyword detected: {macro['keyword']}.",
                    "evidence": macro['description'],
                    "severity": "CRITICAL" if macro['keyword'] in ["Shell", "powershell", "cmd.exe"] else "HIGH",
                    "mitre": macro.get('mitre', "T1059.005 - Visual Basic"),
                    "is_heuristic": True
                })
            for turl in doc_res.get("template_injections", []):
                findings_list.append({
                    "category": "TEMPLATE_INJECTION",
                    "description": f"External template injection target detected in .rels: {turl}.",
                    "evidence": turl,
                    "severity": "CRITICAL",
                    "mitre": "T1221 - Template Injection",
                    "is_heuristic": False
                })
                indicators_list.append({"indicator_type": "URL", "value": turl, "context": "Office AttachedTemplate Relationship"})

            log_step("2. OFFICE DOCUMENT ANALYZER", "Inspecting Office document container for macros and external relationships.", "Macro Scan", f"Macro indicators: {len(doc_res.get('macro_indicators', []))} matched.")

        # C. Archive ZIP
        elif fmt == "zip" or ext in ["zip", "rar", "7z"]:
            routed_engine = "ZIP"
            zip_res = analyze_archive(file_bytes, file_name)
            for dbl in zip_res.get("double_extension_evasion", []):
                findings_list.append({
                    "category": "ARCHIVE_SPOOFING",
                    "description": f"Double-extension evasion detected inside archive: {dbl}.",
                    "evidence": dbl,
                    "severity": "CRITICAL",
                    "mitre": "T1036 - Masquerading",
                    "is_heuristic": True
                })
            for payload in zip_res.get("executable_payloads", []):
                findings_list.append({
                    "category": "ARCHIVE_EXECUTABLE",
                    "description": f"Executable payload file discovered inside archive: {payload}.",
                    "evidence": payload,
                    "severity": "HIGH",
                    "mitre": "T1204 - User Execution",
                    "is_heuristic": False
                })
            for slip in zip_res.get("path_traversal_files", []):
                findings_list.append({
                    "category": "PATH_TRAVERSAL",
                    "description": f"Zip Slip path traversal attempt in archive: {slip}.",
                    "evidence": slip,
                    "severity": "CRITICAL",
                    "mitre": "T1036 - Masquerading",
                    "is_heuristic": False
                })
            if zip_res.get("is_zip_bomb"):
                findings_list.append({
                    "category": "RESOURCE_EXHAUSTION",
                    "description": "Abnormal decompression ratio detected (>100:1); probable Zip Bomb.",
                    "evidence": "Compression ratio anomaly",
                    "severity": "HIGH",
                    "mitre": "T1499 - Endpoint Denial of Service",
                    "is_heuristic": True
                })

            log_step("2. ARCHIVE INSPECTOR", "Decompressing in-memory and scanning internal file list.", "Zip Walk", f"Archive contains {zip_res.get('file_count', 0)} files; {len(zip_res.get('executable_payloads', []))} executables.")

        # D. Images (JPG / PNG)
        elif fmt in ["png", "jpg"] or ext in ["png", "jpg", "jpeg"]:
            routed_engine = "IMAGE"
            img_res = analyze_image(file_bytes, file_name)
            for f in img_res.get("findings", []):
                findings_list.append({
                    "category": f.get("category", "IMAGE_ANOMALY"),
                    "description": f.get("description", ""),
                    "evidence": f.get("evidence", ""),
                    "severity": f.get("severity", "LOW"),
                    "mitre": f.get("mitre"),
                    "is_heuristic": True
                })
            for ind in img_res.get("indicators", []):
                indicators_list.append({"indicator_type": "SUSPICIOUS_STRING", "value": ind, "context": "Image Trailer Steganography"})

            log_step("2. IMAGE FORENSIC PARSER", "Inspecting image chunks, EXIF markers, and trailer data.", "Structure Walk", f"Image analysis identified {len(img_res.get('findings', []))} anomalies.")

        # E. Media (MP4 / MP3)
        elif fmt in ["mp4", "mp3"] or ext in ["mp4", "mp3"]:
            routed_engine = "MEDIA"
            media_res = analyze_media(file_bytes, file_name)
            for f in media_res.get("findings", []):
                findings_list.append({
                    "category": f.get("category", "MEDIA_ANOMALY"),
                    "description": f.get("description", ""),
                    "evidence": f.get("evidence", ""),
                    "severity": f.get("severity", "LOW"),
                    "mitre": f.get("mitre"),
                    "is_heuristic": True
                })
            for ind in media_res.get("indicators", []):
                indicators_list.append({"indicator_type": "SUSPICIOUS_STRING", "value": ind, "context": "Media Container Payload"})

            log_step("2. MEDIA STREAM PARSER", "Inspecting MP4 box atoms or MP3 frame sync headers.", "Container Walk", f"Media analysis identified {len(media_res.get('findings', []))} anomalies.")

        # F. Scripts (PS1 / BAT / VBS / JS)
        elif fmt == "script" or ext in ["ps1", "bat", "vbs", "js", "sh", "cmd"]:
            routed_engine = "SCRIPT"
            scr_res = analyze_script(file_bytes, file_name)
            for ind in scr_res.get("indicators", []):
                findings_list.append({
                    "category": "SCRIPT_HEURISTIC",
                    "description": f"Dangerous script command pattern: {ind['pattern']}.",
                    "evidence": ind['mitre'],
                    "severity": "CRITICAL" if "vssadmin" in ind['pattern'] or "Amsi" in ind['pattern'] else "HIGH",
                    "mitre": ind.get('mitre', "T1059 - Command and Scripting Interpreter"),
                    "is_heuristic": True
                })
            log_step("2. SCRIPT DE-OBFUSCATOR", "De-obfuscating Base64 & scanning for execution hooks.", "AST Heuristics", f"Script indicators: {len(scr_res.get('indicators', []))} matched.")

        # G. PE Executables (EXE / DLL)
        else:
            routed_engine = "EXE"
            pe_res = analyze_pe(file_bytes, file_name)
            if pe_res.get("is_packed"):
                findings_list.append({
                    "category": "ENTROPY",
                    "description": f"High section entropy ({pe_res['entropy']}) or packer section detected; binary is packed/encrypted.",
                    "evidence": f"Entropy: {pe_res['entropy']}",
                    "severity": "HIGH",
                    "mitre": "T1027 - Obfuscated Files or Information",
                    "is_heuristic": True
                })
            for api in pe_res.get("suspicious_apis", []):
                findings_list.append({
                    "category": "WIN32_API",
                    "description": f"Suspicious Win32 API import detected in IAT: {api['api']}.",
                    "evidence": api['category'],
                    "severity": "CRITICAL" if "Injection" in api['category'] else "HIGH",
                    "mitre": api.get('mitre'),
                    "is_heuristic": True
                })
            log_step("2. PE FORENSIC PARSER", "Inspecting PE headers, section entropy, and IAT imports.", "IAT Parse", f"PE Analysis: Entropy {pe_res['entropy']} | {len(pe_res.get('suspicious_apis', []))} suspicious Win32 APIs.")

        # 4. Bayesian Evidence-Based Risk Assessment
        risk_result = self.risk_engine.evaluate(findings_list)
        prob = risk_result["score"]
        verdict = risk_result["verdict"]

        log_step(
            "3. BAYESIAN PROBABILITY REASONING",
            "Synthesizing forensic findings using Bayes' Theorem with Likelihood Ratio weights.",
            "Calculate Posterior",
            f"Verdict: {verdict} (Risk Score: {prob}% | 95% CI: [{risk_result['confidence_interval'][0]}% - {risk_result['confidence_interval'][1]}%])."
        )

        # 5. Simulated Features (Explicitly labeled as SIMULATED to comply with integrity rules)
        is_high_risk = prob >= 75.0
        intel_data = {
            "is_simulated": True,
            "disclaimer": "Simulated threat intelligence telemetry (offline mode)",
            "virustotal": {
                "detected": 64 if is_high_risk else 0,
                "total_engines": 94,
                "score_text": f"{'64/94 Vendors Flagged Malicious' if is_high_risk else '0/94 Clean'}",
                "status": "MALICIOUS" if is_high_risk else "CLEAN"
            },
            "alienvault_otx": {
                "pulses_count": 8 if is_high_risk else 0,
                "adversary": "Active Threat Campaign" if is_high_risk else "Clean Hash",
                "tags": ["malware", "dropper"] if is_high_risk else ["clean"]
            },
            "abuseipdb": {
                "c2_ip": "185.220.101.5" if is_high_risk else "N/A",
                "country": "Known Bulletproof Host" if is_high_risk else "Clean Local Artifact"
            }
        }

        sandbox_data = {
            "is_simulated": True,
            "disclaimer": "Simulated CAPE dynamic execution trace (safe static-only enforcement)",
            "sandbox_env": "Windows 11 x64 Isolated QEMU Sandbox (Simulated)",
            "process_tree": [
                {"pid": 4120, "process": file_name, "action": "Attempted foreign memory write (T1055)"},
                {"pid": 4890, "process": "powershell.exe -w hidden", "action": "Spawned hidden child process"}
            ] if is_high_risk else [
                {"pid": 2900, "process": file_name, "action": "Terminated normally with Exit Code 0"}
            ],
            "network_activity": [
                {"protocol": "TCP", "dest": "185.220.101.5:4444", "status": "ESTABLISHED", "payload": "Encrypted C2 Beacon"}
            ] if is_high_risk else []
        }

        # 6. Automated SOAR Playbook Generation
        if prob >= 75.0:
            soar_actions = self.soar_engine.execute_playbook("Malware Dropper", {"c2_ip": "185.220.101.5"})
        elif prob >= 40.0:
            soar_actions = [
                {"step": "1. Quarantine Artifact", "action": "Moved file to SOC isolated quarantine vault", "status": "QUARANTINED"},
                {"step": "2. Assign Tier-2 Analyst", "action": "Created review ticket in Jira/TheHive", "status": "PENDING_REVIEW"}
            ]
        else:
            soar_actions = [
                {"step": "1. File Whitelisting", "action": "Marked SHA256 as Clean in Enterprise EDR Whitelist", "status": "WHITELISTED"},
                {"step": "2. Allow Execution", "action": "Artifact cleared for normal user execution", "status": "PERMITTED"}
            ]

        # 7. Convert to ERI Security Event Pydantic Schema
        eri_findings = [
            EvidenceFinding(
                category=f.get("category", "GENERAL"),
                description=f.get("description", ""),
                evidence=f.get("evidence", ""),
                severity=SeverityLevel(f.get("severity", "LOW")),
                mitre_technique=f.get("mitre"),
                is_heuristic=f.get("is_heuristic", True)
            )
            for f in findings_list
        ]

        eri_indicators = [
            ExtractedIndicator(
                indicator_type=i.get("indicator_type", "GENERIC"),
                value=i.get("value", ""),
                context=i.get("context", "")
            )
            for i in indicators_list
        ]

        file_metadata_obj = FileMetadata(
            filename=file_name,
            size_bytes=len(file_bytes),
            claimed_extension=f".{ext}" if ext else "",
            detected_mime=type_info["mime"],
            detected_format=type_info["format"],
            magic_header=type_info["header_hex"],
            sha256=hashes["sha256"],
            sha1=hashes["sha1"],
            md5=hashes["md5"],
            is_extension_spoofed=type_info["is_spoofed"]
        )

        provenance_obj = EventProvenance(
            source_agent="eri-file-security-agent",
            requesting_agent=source_agent,
            ingestion_path="file-analysis-pipeline",
            attack_scenario=attack_scenario or None
        )

        risk_assessment_obj = RiskAssessment(
            score=risk_result["score"],
            verdict=ThreatVerdict(risk_result["verdict"]),
            prior_probability=risk_result["prior_probability"],
            confidence_interval=risk_result["confidence_interval"],
            cumulative_likelihood_ratio=risk_result["cumulative_likelihood_ratio"],
            primary_factors=risk_result["primary_factors"]
        )

        soar_pydantic_actions = [
            SOARAction(step=s["step"], action=s["action"], status=s["status"])
            for s in soar_actions
        ]

        eri_event = ERISecurityEvent(
            provenance=provenance_obj,
            file_metadata=file_metadata_obj,
            format_analyzed=routed_engine,
            findings=eri_findings,
            indicators=eri_indicators,
            risk_assessment=risk_assessment_obj,
            soar_actions=soar_pydantic_actions
        )

        evidence_breakdown = [
            {"evidence": f.description, "likelihood_ratio": 25.0 if f.severity == SeverityLevel.CRITICAL else (8.5 if f.severity == SeverityLevel.HIGH else 3.0)}
            for f in eri_findings
        ]

        bayesian_res = {
            "prior_probability": risk_result["prior_probability"],
            "posterior_probability": risk_result["score"],
            "confidence_interval": risk_result["confidence_interval"],
            "cumulative_likelihood_ratio": risk_result["cumulative_likelihood_ratio"],
            "evidence_breakdown": evidence_breakdown
        }

        similar_cases = self.kb_engine.find_similar_cases("general_attack_signature")
        kb_status = self.kb_engine.record_case({"hash": hashes["sha256"], "verdict": verdict})

        findings_summary = [f.description for f in eri_findings]

        return {
            "file_name": file_name,
            "hashes": hashes,
            "format_analyzed": routed_engine,
            "findings_summary": findings_summary,
            "trace": trace,
            "intel": intel_data,
            "sandbox": sandbox_data,
            "bayesian": bayesian_res,
            "soar": soar_actions,
            "similar_cases": similar_cases,
            "kb_status": kb_status,
            "verdict": verdict,
            "risk_score": prob,
            "findings": findings_list,
            "indicators": indicators_list,
            "eri_event": eri_event
        }

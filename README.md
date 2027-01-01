# ERI — Evidence-based Risk Intelligence

ERI is a student cybersecurity project that combines local artifact analysis with a Streamlit investigation console. It routes supported email, file, network, and log artifacts to specialist analyzers and presents their findings with evidence and correlations. Its detection logic is a prototype and should not be treated as a production security product.

The console can take a one-time snapshot of host network sockets and analyze it when requested. It does not provide continuous background monitoring or an external live threat-intelligence service. Artifact analysis is local; files are inspected statically and are not executed.

---

## Architecture

- `eri_core/`
  - `orchestrator.py`: Bounded orchestrator, agent selection, execution bounds, and report synthesis.
  - `investigation_state.py`: In-memory state tracking, duplicate suppression, and structured execution trace (`trigger`, `reason`, `target_agent`, `action`, `outcome`, `duration_ms`, `supporting_evidence`).
  - `correlation.py`: Explicit typed entity matching, temporal proximity correlation, and Graphviz DOT visualization generation.
  - `live_monitor.py`: Host socket snapshot and a polling helper for telemetry files; the helper is not wired into the console as a background service.
  - `pcap_parser.py`: Pure-Python zero-dependency PCAP/PCAPNG packet parser, flow aggregation, mathematical beaconing detection (mean interval, jitter %), DNS query entropy extraction, and offline IP threat intelligence.
  - `log_analyzer.py`: Deterministic local authentication log analyzer, brute-force attack detector, and entity extractor.
  - `demo_cases.py`: Built-in realistic demonstration presets for rapid presentation defense.
  - `report_export.py`: SOC incident briefing generator (Markdown) and structured JSON exporter.
  - `cli.py`: Reporting CLI.
- `integrations/`: Thin adapters for specialist agents (`email_adapter.py`, `file_adapter.py`, `network_adapter.py`, `log_adapter.py`).
- `agents/`: Preserved specialist-agent projects (`email-security-agent`, `file-security-agent`, `network-security-agent`, `log-security-agent`).
- `eri_app.py`: Streamlit interface with a Carbon-inspired dark theme.

```text
ERI_Project/
├── agents/
│   ├── email-security-agent/
│   ├── file-security-agent/
│   ├── log-security-agent/
│   └── network-security-agent/
├── docs/
├── eri_core/
│   ├── cli.py
│   ├── correlation.py
│   ├── demo_cases.py
│   ├── evidence_schema.py
│   ├── investigation_state.py
│   ├── live_monitor.py
│   ├── log_analyzer.py
│   ├── orchestrator.py
│   ├── pcap_parser.py
│   └── report_export.py
├── integrations/
│   ├── email_adapter.py
│   ├── file_adapter.py
│   ├── log_adapter.py
│   └── network_adapter.py
├── tests/
├── eri_app.py
├── requirements.txt
└── README.md
```

---

## Supported Workflows & Features

| Modality / Mode | Specialist Agent & Capabilities | Real-Time / Follow-Up Behavior |
| :--- | :--- | :--- |
| **Host Socket Snapshot** | Reads the host's current network sockets and associates available process names using `psutil`. | A user can request analysis of the current snapshot. Local indicators are heuristic; this is not continuous monitoring or an external reputation lookup. |
| **Email (`.eml`)** | **Email Security Agent**: MIME header inspection, SPF/DKIM heuristic checks, body URL extraction, and attachment metadata risk scoring. | Flagged attachments are extracted in memory (no disk execution) and automatically routed to the **File Security Agent**. |
| **File (`.exe`, `.pdf`, `.docx`, `.zip`, scripts)** | **File Security Agent**: Static forensic analysis (PE headers, PDF active tags, Office macros, entropy, byte signatures). Excludes synthetic sandbox/intel data from evidence. | Extracted IOCs (hashes, C2 IPs, domains) are preserved for cross-agent correlation. |
| **Network (`.pcap`, `.pcapng`, `.json`)** | **Network Security Agent**: Genuine binary PCAP parsing, TCP/UDP flow reconstruction, beaconing detection with mean interval and jitter standard deviation, DNS query extraction, and IP reputation. Synthetic JSON mode supports local Ollama models. | Identifies external C2 destinations and internal infected talkers. |
| **Log (`.log`, `.txt`)** | **Log Security Agent**: Deterministic local parsing of authentication and audit logs; detects brute-force sequences and account compromise. Optional opt-in to Google Gemini API. | Extracts IP and username entities for cross-agent correlation. |

---

## Host Socket Snapshot

The dashboard reads a one-time snapshot of sockets visible to the current process when the page renders. The **Analyze current snapshot** action sends that captured data through the local investigation pipeline. Access to process and socket details depends on operating-system permissions.

The **Simulate suspicious connection (demo)** action inserts a synthetic record for demonstration; it does not create network traffic or indicate a real host compromise. Port and address checks are local heuristics, not online threat-intelligence queries. The telemetry directory polling helper is not started by the dashboard.

---

## Rapid Demonstration Presets (Engineering Defense)

The unified interface includes four 1-click demonstration presets:
1. **Case #101: Phishing Email + Malicious Macro Attachment (`.eml`)**  
   Financial invoice lure with spoofed sender and embedded macro containing an EICAR test signature and embedded C2 IP. Demonstrates connected **Email → File** workflow and shared entity correlation.
2. **Case #102: Authentic PCAP with C2 Beaconing & DNS Anomaly (`.pcap`)**  
   Binary packet capture with 8 periodic TCP/443 beacons to `185.220.101.7` (60s interval, <1% jitter) and high-entropy DNS query. Demonstrates genuine binary packet parsing and mathematical beaconing detection.
3. **Case #103: Credential Brute-Force Authentication Log (`.log`)**  
   Syslog audit entries showing rapid failed logins followed by successful login from external IP `192.168.1.20`. Demonstrates local deterministic log analysis and account compromise detection.
4. **Case #104: Masqueraded Exploit Document (`.pdf`)**  
   PDF document with active `/JavaScript` and `/Launch` stream tags. Demonstrates static exploit tag detection without file execution.

---

## Streamlit Interface

The web interface in `eri_app.py` uses a Carbon-inspired dark theme:
- **Carbon Dark Gray 100 Theme**: Strict high-contrast styling (`#161616`, `#262626`, `#393939`), 0px border radius, and Carbon color tokens (`#0f62fe` Blue, `#24a148` Green, `#f1c21b` Yellow, `#da1e28` Red).
- **Workspace Navigation**:
  - `⚡ 1. Investigation Hub`: Current host socket snapshot, demonstration presets, custom artifact staging, and pipeline summary.
  - `📋 2. Execution Trace`: Deterministic audit trail (`Trigger` → `Target Agent` → `Reason` → `Action` → `Outcome` → `Duration` → `Supporting Evidence`).
  - `🔍 3. Evidence Explorer`: Filterable table with full provenance deep inspector drawer.
  - `🌐 4. Correlation Graph`: Interactive Graphviz relationship diagram visualizing evidence nodes, entity nodes, and shared links.
  - `🛡️ 5. Incident Assessment`: Strictly separated dimensions: **Observations**, **Correlations**, **Interpretations**, **Uncertainty & Boundaries**, and **Proposed Countermeasures (NOT EXECUTED)**.
  - `⚙️ 6. Agent Diagnostics`: Invocation history, latency, and operational boundaries for each agent.
  - `📥 7. Export Briefing`: One-click export for machine-readable JSON and formatted Markdown SOC briefings.

---

## Setup & Running

### Requirements
- Python 3.10+ (tested on Python 3.10 through 3.14)
- Install dependencies:
  ```powershell
  python -m pip install -r requirements.txt
  ```

### Launch the Web Console
```powershell
streamlit run eri_app.py
```

### Run via Command-Line Interface
```powershell
# Help and options
python -m eri_core.cli --help

# Investigate an email (triggers automatic File Agent attachment inspection)
python -m eri_core.cli sample.eml --kind email

# Investigate a binary PCAP capture
python -m eri_core.cli traffic.pcap --kind network

# Investigate an authentication log with local deterministic parser
python -m eri_core.cli auth.log --kind log --allow-local-analysis
```

---

## Test Suite

Run the test suite:
```powershell
python -m pytest tests -q
```

---

## Safety & Boundaries

- **Zero File Execution:** Staged files, attachments, and scripts are parsed statically in memory. They are never detonated or executed.
- **Strict Evidence Integrity:** Simulated threat intelligence feeds, generated sandbox traces, or fake SOAR action strings from underlying agent templates are excluded from ERI evidence.
- **Separated Reasoning:** Correlation is explicit entity overlap or temporal proximity; it does not prove compromise causation. Countermeasures are marked `PROPOSED (NOT EXECUTED)`.

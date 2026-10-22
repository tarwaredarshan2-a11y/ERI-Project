# ERI — Evidence-based Risk Intelligence

ERI is an enterprise cybersecurity investigation and multi-agent correlation platform designed as a third-year engineering demonstration. It coordinates four specialist agents: **Email Security**, **File Security**, **Network Security**, and **Log Security**. A central orchestrator routes artifacts based on modality and content, preserves granular findings with cryptographic provenance, prevents duplicate or unbounded execution, correlates explicit cross-agent indicators, and generates an explainable assessment with strictly separated dimensions.

ERI features both **Offline Forensic Artifact Ingestion** and a **Live Autonomous System Surveillance Watchdog (Online)** that audits real-time host socket connections, detects active process threats, and correlates live network traffic without detonating malware or disrupting services.

---

## Architecture

- `eri_core/`
  - `orchestrator.py`: Bounded orchestrator, agent selection, execution bounds, and report synthesis.
  - `investigation_state.py`: In-memory state tracking, duplicate suppression, and structured execution trace (`trigger`, `reason`, `target_agent`, `action`, `outcome`, `duration_ms`, `supporting_evidence`).
  - `correlation.py`: Explicit typed entity matching, temporal proximity correlation, and Graphviz DOT visualization generation.
  - `live_monitor.py`: Real-time system socket inspector (`psutil`), process-to-network threat correlator, and autonomous telemetry drop watcher.
  - `pcap_parser.py`: Pure-Python zero-dependency PCAP/PCAPNG packet parser, flow aggregation, mathematical beaconing detection (mean interval, jitter %), DNS query entropy extraction, and offline IP threat intelligence.
  - `log_analyzer.py`: Deterministic local authentication log analyzer, brute-force attack detector, and entity extractor.
  - `demo_cases.py`: Built-in realistic demonstration presets for rapid presentation defense.
  - `report_export.py`: SOC incident briefing generator (Markdown) and structured JSON exporter.
  - `cli.py`: Reporting CLI.
- `integrations/`: Thin adapters for specialist agents (`email_adapter.py`, `file_adapter.py`, `network_adapter.py`, `log_adapter.py`).
- `agents/`: Preserved specialist-agent projects (`email-security-agent`, `file-security-agent`, `network-security-agent`, `log-security-agent`).
- `eri_app.py`: Unified Streamlit interface redesigned following the **IBM Carbon Design System** (Dark Gray 100 Theme).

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
| **Live Host Sockets (Online)** | **Live Autonomous Watchdog (`eri_core/live_monitor.py`)**: Continuously monitors active system network sockets (`psutil`), maps active processes (browser, IDE, background daemons) to external endpoints, and evaluates threat posture. | Identifies unverified external connections, compares against threat intelligence, and triggers an autonomous ERI multi-agent audit on demand. |
| **Email (`.eml`)** | **Email Security Agent**: MIME header inspection, SPF/DKIM heuristic checks, body URL extraction, and attachment metadata risk scoring. | Flagged attachments are extracted in memory (no disk execution) and automatically routed to the **File Security Agent**. |
| **File (`.exe`, `.pdf`, `.docx`, `.zip`, scripts)** | **File Security Agent**: Static forensic analysis (PE headers, PDF active tags, Office macros, entropy, byte signatures). Excludes synthetic sandbox/intel data from evidence. | Extracted IOCs (hashes, C2 IPs, domains) are preserved for cross-agent correlation. |
| **Network (`.pcap`, `.pcapng`, `.json`)** | **Network Security Agent**: Genuine binary PCAP parsing, TCP/UDP flow reconstruction, beaconing detection with mean interval and jitter standard deviation, DNS query extraction, and IP reputation. Synthetic JSON mode supports local Ollama models. | Identifies external C2 destinations and internal infected talkers. |
| **Log (`.log`, `.txt`)** | **Log Security Agent**: Deterministic local parsing of authentication and audit logs; detects brute-force sequences and account compromise. Optional opt-in to Google Gemini API. | Extracts IP and username entities for cross-agent correlation. |

---

## Real-Time Online Detection (Autonomous Watchdog)

The console features a dedicated **Live System Surveillance & Autonomous Watchdog** panel:
- **Active Connection Auditing:** Inspects active TCP/UDP sockets on the machine, identifying remote destinations, port numbers, connection states, and initiating process names (e.g. `Code.exe`, `msedge.exe`, background services).
- **Online Threat Matching:** Automatically cross-checks remote endpoints against threat intelligence indicators (Cobalt Strike C2, botnet staging IPs, non-standard outbound ports).
- **One-Click Live Audit:** Click **`🌐 RUN LIVE ONLINE NETWORK AUDIT`** to convert the machine's live connection state into an investigation artifact, dispatch the orchestrator, and populate the multi-agent console in real time.
- **Simulate Adversary Beacon Event:** Click **`🚨 SIMULATE LIVE ADVERSARY C2 BEACON EVENT`** to inject a live active callback beacon and showcase real-time multi-agent detection during your defense.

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

## IBM Carbon Design System Console

The web interface in `eri_app.py` follows IBM Carbon principles:
- **Carbon Dark Gray 100 Theme**: Strict high-contrast styling (`#161616`, `#262626`, `#393939`), 0px border radius, and Carbon color tokens (`#0f62fe` Blue, `#24a148` Green, `#f1c21b` Yellow, `#da1e28` Red).
- **Workspace Navigation**:
  - `⚡ 1. Investigation Hub`: Live online socket metrics, 1-click defense presets, custom artifact staging, and pipeline summary.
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

Run the full pytest suite (32 comprehensive backend tests):
```powershell
python -m pytest tests -q
```
All 32 tests pass in ~1.2 seconds.

---

## Safety & Boundaries

- **Zero File Execution:** Staged files, attachments, and scripts are parsed statically in memory. They are never detonated or executed.
- **Strict Evidence Integrity:** Simulated threat intelligence feeds, generated sandbox traces, or fake SOAR action strings from underlying agent templates are excluded from ERI evidence.
- **Separated Reasoning:** Correlation is explicit entity overlap or temporal proximity; it does not prove compromise causation. Countermeasures are marked `PROPOSED (NOT EXECUTED)`.

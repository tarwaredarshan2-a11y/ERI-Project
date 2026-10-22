# ERI Backend Architecture & Technical Specification

## 1. System Overview & Core Boundary

**ERI (Evidence-based Risk Intelligence)** is an enterprise multi-agent cybersecurity investigation platform designed for Security Operations Centers (SOC). It automates the investigation, correlation, and assessment of complex cyber events by coordinating four independent specialist agents:
- **Email Security Agent**
- **File Security Agent**
- **Network Security Agent**
- **Log Security Agent**

### Operational Boundary
ERI operates as an **investigation, correlation, and reporting system** (Tier 2/3 SOC automation). It is explicitly designed with safety guardrails:
1. **Zero Untrusted Execution:** Untrusted binaries, macro attachments, and script payloads are never detonated or executed. Static forensic inspection is executed in memory.
2. **Deterministic Provenance:** All findings maintain cryptographic linkage (SHA-256) back to their source artifact and reporting agent.
3. **Non-Causal Correlation:** Overlap in entities (IPs, hashes, domains) and temporal proximity represent observed associations, not proof of compromise.
4. **Advisory Countermeasures:** Recommendations are proposed actions; ERI does not perform destructive or containment actions (no automated firewall blocking, process termination, or endpoint isolation).

---

## 2. Repository Layout

```text
ERI_Project/
├── agents/                           # Preserved specialist agent codebases
│   ├── email-security-agent/         # MIME, URL, content, and sender analysis
│   ├── file-security-agent/          # Multi-format static forensic analysis engines
│   ├── log-security-agent/           # Log inspection (Gemini AI + local heuristic)
│   └── network-security-agent/       # Network analysis & synthetic Ollama agent
├── docs/
│   └── architecture.md               # Technical architecture specification
├── eri_core/                         # ERI orchestration and correlation core
│   ├── cli.py                        # Headless command-line interface
│   ├── correlation.py                # Entity correlation & Graphviz visualizer
│   ├── demo_cases.py                 # Reproducible demonstration presets
│   ├── evidence_schema.py            # Normalized evidence dataclasses
│   ├── investigation_state.py        # State management & structured audit trace
│   ├── live_monitor.py               # Live host socket surveillance & watchdog
│   ├── log_analyzer.py               # Deterministic local authentication log analyzer
│   ├── orchestrator.py               # Bounded coordinator & follow-up router
│   ├── pcap_parser.py                # Pure-Python binary PCAP & beaconing engine
│   └── report_export.py              # SOC Markdown briefing & JSON report exporter
├── integrations/                     # Normalized adapter wrappers
│   ├── email_adapter.py              # Email Agent adapter & attachment extractor
│   ├── file_adapter.py               # In-process File Agent static analysis adapter
│   ├── log_adapter.py                # Log Agent adapter (Local + Gemini AI paths)
│   └── network_adapter.py            # Network Agent adapter (PCAP + Live + Synthetic)
├── tests/                            # Comprehensive Pytest verification suite
├── eri_app.py                        # Unified IBM Carbon Design System console
├── requirements.txt                  # Python dependencies
└── README.md                         # Project documentation
```

---

## 3. Investigation Pipeline & Follow-Up Lifecycle

The investigation lifecycle executes through structured, bounded stages:

```
[ Artifact Ingestion / Live Watchdog ]
                 │
                 ▼
     [ Input Validation & Stat ] (Max 50 MiB limit, SHA-256 fingerprinting)
                 │
                 ▼
       [ Orchestrator Routing ] (Initial Agent Selection)
                 │
                 ├────────────────────────┬─────────────────────────┬────────────────────────┐
                 ▼                        ▼                         ▼                        ▼
       [ Email Agent ]             [ File Agent ]            [ Network Agent ]         [ Log Agent ]
      (MIME Headers, SPF/DKIM,    (PE, PDF, Office,         (Binary PCAP, Flow       (Auth Audit,
       Phishing URLs, Macros)      Macros, Entropy)          Reconstruction, C2)      Brute Force)
                 │                        ▲
                 │ (Suspicious Attachment)│
                 └────[In-Memory MIME]────┘
                             │
                             ▼
                 [ Evidence Extraction ] (Raw Payloads & Explicit Typed Entities)
                             │
                             ▼
              [ Cross-Agent Correlation Engine ] (Exact Entity Match & Temporal Windows)
                             │
                             ▼
             [ Multi-Dimensional Incident Assessment ]
             (1. Observations | 2. Correlations | 3. Hypotheses | 4. Uncertainty | 5. Proposed Actions)
                             │
                             ▼
          [ Structured Execution Trace & Export Generation ] (JSON & Markdown)
```

### Connected Multi-Hop Routing (Email ➔ File)
When the Email Security Agent detects suspicious attachment metadata (e.g., `.xlsm`, `.vbs`, or high-risk keywords):
1. The adapter extracts the raw attachment bytes safely from the MIME structure in memory without writing to disk.
2. The orchestrator reserves an in-process call to the File Agent's static engine.
3. The File Agent analyzes the binary format (calculating hashes, checking signatures like EICAR, and identifying embedded URLs/C2 IPs).
4. Both findings are attributed to their respective agents, preserving provenance and linking via the shared filename entity.

---

## 4. Forensic Engines & Core Capabilities

### A. Zero-Dependency PCAP & Flow Engine (`eri_core/pcap_parser.py`)
- Standards-compliant binary parser for classic PCAP (`0xa1b2c3d4`, `0xd4c3b2a1`, nanosecond variants) and PCAPNG section blocks.
- Decodes Ethernet frames, IPv4 headers, TCP (flags SYN/ACK/FIN/RST/PSH), UDP, and DNS query packets.
- **Mathematical Beaconing Detection:**
  Computes packet inter-arrival times $\Delta t_i = t_{i+1} - t_i$.
  Calculates mean interval $\mu = \frac{1}{N} \sum \Delta t_i$ and standard deviation $\sigma = \sqrt{\frac{1}{N} \sum (\Delta t_i - \mu)^2}$.
  Computes jitter percentage: $\text{Jitter} = \frac{\sigma}{\mu} \times 100\%$.
  If connection count $\ge 4$ and jitter $\le 20\%$, classifies flow as **Periodic C2 Beaconing**.
- **DNS Query & Domain Entropy:**
  Decodes DNS QNAMEs and computes Shannon entropy $H(S) = -\sum p(x) \log_2 p(x)$ to identify algorithmic DGA domains ($H > 3.8$) and dynamic DNS services.
- **Curated Offline Threat Intelligence:**
  Evaluates destination IPs against known C2 infrastructures (Cobalt Strike, botnet staging drops) and classifies RFC 1918 private vs. public routable IPs.

### B. Deterministic Local Security Log Analyzer (`eri_core/log_analyzer.py`)
- Ingests syslog, auth.log, and service records without external network dependencies.
- Identifies brute-force attack sequences: groups failures by `(user, ip)` and detects rapid failure bursts followed by successful authentication (account takeover pattern).
- Extracts typed entities: `{"type": "ip", "value": ip}` and `{"type": "user", "value": user}`.

### C. Live Autonomous Host Surveillance (`eri_core/live_monitor.py`)
- Uses `psutil` to inspect real-time active system sockets (`psutil.net_connections`).
- Maps active host processes (browsers, IDEs, background daemons) to remote destination IPs and ports.
- Continuously cross-checks external endpoints against curated threat intelligence and alerts on anomalous communication.

### D. Correlation Engine & Graphviz Visualizer (`eri_core/correlation.py`)
- Correlates explicit typed entities: `domain`, `email`, `ip`, `sha256`, `sha1`, `md5`, `filename`, `user`.
- Performs temporal proximity correlation within a configured second window ($\Delta t \le 300\text{s}$).
- Generates Graphviz DOT syntax matching the IBM Carbon dark palette, rendered natively in Streamlit via WebAssembly (`st.graphviz_chart`).

---

## 5. Structured Decision & Execution Trace

Every execution step in ERI records a structured entry:
- `trigger`: what initiated the invocation (e.g. *"Artifact Ingestion: sample.eml"*, *"Suspicious attachment follow-up"*).
- `reason`: selection rationale.
- `target_agent`: specialist agent called.
- `action`: specific forensic routine executed.
- `outcome`: `completed`, `partial`, `skipped`, `blocked`, or `failed`.
- `duration_ms`: execution time in milliseconds.
- `supporting_evidence`: count and brief description of recorded observations.
- `input_ref`: artifact provenance identifier.
- `input_sha256`: cryptographic fingerprint preventing redundant execution.

---

## 6. Multi-Dimensional Incident Assessment

To eliminate black-box summaries and AI hallucination, ERI strictly isolates five assessment dimensions:
1. **Source Observations:** Verified, factual finding records from specialist agents.
2. **Correlated Links:** Explicit entity overlaps and temporal proximity.
3. **Interpretations & Hypotheses:** Analyst hypotheses derived from correlations (explicitly noting causation is not established).
4. **Uncertainty & Boundaries:** System errors, missing fields, and operational limitations.
5. **Proposed Countermeasures:** Advisory remediation actions explicitly tagged `PROPOSED (NOT EXECUTED)`.

"""ERI — Evidence-based Risk Intelligence.

Student investigation console with a Carbon-inspired dark theme.
"""

from __future__ import annotations

import html
import json
import os
import tempfile
from pathlib import Path
from typing import Any

import streamlit as st

from eri_core.correlation import generate_correlation_graph_dot
from eri_core.demo_cases import DEMO_SCENARIOS, get_demo_artifact_bytes
from eri_core.live_monitor import (
    LiveConnectionRecord,
    build_live_network_artifact,
    get_live_system_connections,
)
from eri_core.orchestrator import MAX_INPUT_BYTES, ERIOrchestrator
from eri_core.report_export import generate_soc_markdown_report

# Modality and Agent Metadata
INPUT_MODALITIES = {
    "Auto-Detect from Artifact Extension": ("auto", None),
    "Email Security (.eml)": ("email", [".eml"]),
    "File Static Security (.exe, .pdf, .docx, .zip, etc.)": ("file", None),
    "Network Traffic (.pcap, .pcapng, .json)": ("network", [".pcap", ".pcapng", ".json"]),
    "Security Audit Logs (.log, .txt)": ("log", [".log", ".txt"]),
}

AGENTS_METADATA = {
    "email-security-agent": {
        "label": "Email Security Agent",
        "role": "MIME Parsing, SPF/DKIM Heuristics, Phishing & URL Analysis",
        "tag_color": "#0f62fe",
    },
    "file-security-agent": {
        "label": "File Security Agent",
        "role": "Multi-Format Static Forensic Inspection (PE, PDF, Office, Macros)",
        "tag_color": "#8a3ffc",
    },
    "network-security-agent": {
        "label": "Network Security Agent",
        "role": "PCAP Flow Reconstruction, C2 Beaconing Math, DNS & IP Threat Intel",
        "tag_color": "#0072c3",
    },
    "log-security-agent": {
        "label": "Log Security Agent",
        "role": "Deterministic Auth Audit, Brute-Force Pattern Detection, Optional Gemini AI",
        "tag_color": "#007d79",
    },
}

st.set_page_config(
    page_title="ERI // Security Operations Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Carbon-inspired dark theme
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap');

    :root {
        --cds-bg: #161616;
        --cds-layer-01: #262626;
        --cds-layer-02: #393939;
        --cds-layer-03: #525252;
        --cds-border: #393939;
        --cds-border-subtle: #262626;
        --cds-text-01: #f4f4f4;
        --cds-text-02: #c6c6c6;
        --cds-text-03: #8d8d8d;
        --cds-blue: #0f62fe;
        --cds-blue-hover: #0353e9;
        --cds-teal: #009d9a;
        --cds-green: #24a148;
        --cds-yellow: #f1c21b;
        --cds-orange: #ff832b;
        --cds-red: #da1e28;
        --cds-purple: #8a3ffc;
    }

    /* Global Typography & Background */
    html, body, [class*="css"], .stApp {
        background-color: var(--cds-bg) !important;
        color: var(--cds-text-01) !important;
        font-family: 'IBM Plex Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
    }

    code, pre, .mono {
        font-family: 'IBM Plex Mono', monospace !important;
    }

    /* Carbon Header Shell */
    .cds--header {
        background: #161616;
        border-bottom: 1px solid var(--cds-border);
        padding: 0.65rem 1.2rem;
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 1rem;
    }
    .cds--header-title {
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.85rem;
        font-weight: 600;
        letter-spacing: 0.08em;
        color: var(--cds-text-01);
    }
    .cds--header-tag {
        background: var(--cds-blue);
        color: #ffffff;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.65rem;
        font-weight: 600;
        padding: 0.15rem 0.45rem;
        margin-left: 0.5rem;
        border-radius: 0px;
    }

    /* Carbon Tile Containers */
    .cds--tile {
        background-color: var(--cds-layer-01);
        border: 1px solid var(--cds-border);
        padding: 1rem 1.25rem;
        margin-bottom: 0.75rem;
        border-radius: 0px;
    }
    .cds--tile-raised {
        background-color: var(--cds-layer-02);
        border: 1px solid #525252;
        padding: 1rem;
        margin-bottom: 0.75rem;
    }

    /* Carbon Badges & Tags */
    .cds--tag {
        display: inline-block;
        padding: 0.2rem 0.55rem;
        font-family: 'IBM Plex Mono', monospace;
        font-size: 0.7rem;
        font-weight: 600;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        border-radius: 0px;
        margin-right: 0.35rem;
    }
    .cds--tag--green { background: #19803833; color: #42be65; border: 1px solid #24a148; }
    .cds--tag--yellow { background: #f1c21b22; color: #f1c21b; border: 1px solid #f1c21b; }
    .cds--tag--red { background: #da1e2833; color: #fa4d56; border: 1px solid #da1e28; }
    .cds--tag--blue { background: #0f62fe26; color: #4589ff; border: 1px solid #0f62fe; }
    .cds--tag--purple { background: #8a3ffc26; color: #a56eff; border: 1px solid #8a3ffc; }
    .cds--tag--gray { background: #393939; color: #c6c6c6; border: 1px solid #525252; }

    /* Carbon Metric Tiles */
    [data-testid="stMetric"] {
        background: var(--cds-layer-01) !important;
        border: 1px solid var(--cds-border) !important;
        border-radius: 0px !important;
        padding: 0.75rem 1rem !important;
    }
    [data-testid="stMetricLabel"] {
        font-family: 'IBM Plex Mono', monospace !important;
        font-size: 0.7rem !important;
        letter-spacing: 0.08em !important;
        text-transform: uppercase !important;
        color: var(--cds-text-03) !important;
    }
    [data-testid="stMetricValue"] {
        font-family: 'IBM Plex Sans', sans-serif !important;
        font-size: 1.6rem !important;
        font-weight: 600 !important;
        color: var(--cds-text-01) !important;
    }

    /* Carbon Buttons */
    .stButton > button {
        border-radius: 0px !important;
        font-family: 'IBM Plex Sans', sans-serif !important;
        font-size: 0.82rem !important;
        font-weight: 600 !important;
        letter-spacing: 0.02em !important;
        padding: 0.55rem 1.1rem !important;
        border: 1px solid transparent !important;
    }
    .stButton > button[kind="primary"] {
        background-color: var(--cds-blue) !important;
        color: #ffffff !important;
    }
    .stButton > button[kind="primary"]:hover {
        background-color: var(--cds-blue-hover) !important;
    }

    /* Sidebar Layout */
    section[data-testid="stSidebar"] {
        background-color: #121212 !important;
        border-right: 1px solid var(--cds-border) !important;
        width: 19rem !important;
    }
    section[data-testid="stSidebar"] > div {
        background-color: #121212 !important;
    }

    /* Tabs Styling */
    [data-testid="stTabs"] button {
        font-family: 'IBM Plex Mono', monospace !important;
        font-size: 0.74rem !important;
        font-weight: 600 !important;
        letter-spacing: 0.06em !important;
        text-transform: uppercase !important;
        border-radius: 0px !important;
        color: var(--cds-text-02) !important;
    }
    [data-testid="stTabs"] button[aria-selected="true"] {
        color: var(--cds-blue) !important;
        border-bottom: 2px solid var(--cds-blue) !important;
    }

    /* File Uploader */
    [data-testid="stFileUploader"] section {
        background: #1c1c1c !important;
        border: 1px dashed var(--cds-border) !important;
        border-radius: 0px !important;
    }

    /* Expander Container */
    [data-testid="stExpander"] {
        background: var(--cds-layer-01) !important;
        border: 1px solid var(--cds-border) !important;
        border-radius: 0px !important;
    }

    /* Tables */
    [data-testid="stDataFrame"] {
        border: 1px solid var(--cds-border) !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _safe_upload_name(name: str) -> str:
    cleaned = Path(name.replace("\\", "/")).name.strip()
    return cleaned or "target_evidence.bin"


def _get_status_tag(status: str) -> str:
    st_norm = status.lower()
    if st_norm in {"completed", "normal", "approved", "success"}:
        return f'<span class="cds--tag cds--tag--green">{status.upper()}</span>'
    elif st_norm in {"partial", "warning", "suspicious", "running"}:
        return f'<span class="cds--tag cds--tag--yellow">{status.upper()}</span>'
    elif st_norm in {"failed", "malicious", "critical", "blocked"}:
        return f'<span class="cds--tag cds--tag--red">{status.upper()}</span>'
    elif st_norm in {"info", "investigating"}:
        return f'<span class="cds--tag cds--tag--blue">{status.upper()}</span>'
    else:
        return f'<span class="cds--tag cds--tag--gray">{status.upper()}</span>'


def _last_report() -> dict[str, Any] | None:
    report = st.session_state.get("eri_active_report")
    return report if isinstance(report, dict) else None


# Carbon Header Shell
st.markdown(
    """
    <div class="cds--header">
        <div class="cds--header-title">
            SECURITY OPERATIONS CENTER // INCIDENT RESPONSE AUTOMATION
            <span class="cds--header-tag">ERI v3.2 SOC EDITION</span>
        </div>
        <div style="font-family: 'IBM Plex Mono', monospace; font-size: 0.72rem; color: #8d8d8d;">
            EVIDENCE-LED MULTI-AGENT CORRELATION
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# Sidebar Navigation & Diagnostics
with st.sidebar:
    st.markdown(
        """
        <div style="padding: 0.5rem 0;">
            <div style="font-family: 'IBM Plex Sans', sans-serif; font-size: 1.15rem; font-weight: 700; color: #f4f4f4;">
                ERI CONSOLE
            </div>
            <div style="font-family: 'IBM Plex Mono', monospace; font-size: 0.68rem; color: #0f62fe;">
                EVIDENCE-BASED RISK INTELLIGENCE
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.divider()

    st.markdown('<div class="mono" style="font-size: 0.68rem; color: #8d8d8d; margin-bottom: 0.5rem;">WORK ENVIRONMENT</div>', unsafe_allow_html=True)
    active_rep = _last_report()
    if active_rep:
        case_id = active_rep.get("investigation_id", "INV-UNKNOWN")
        st.markdown(f"**ACTIVE CASE:** `{case_id}`")
        status_raw = active_rep.get("assessment", {}).get("status", "UNKNOWN")
        st.markdown(f"**CASE STATUS:** {_get_status_tag(status_raw)}", unsafe_allow_html=True)
        st.caption(f"Artifact: `{active_rep.get('input_ref')}`")
    else:
        st.caption("Awaiting artifact staging, live audit, or demo execution.")

    st.divider()
    st.markdown('<div class="mono" style="font-size: 0.68rem; color: #8d8d8d; margin-bottom: 0.5rem;">AGENT COORDINATION</div>', unsafe_allow_html=True)
    trace = (active_rep or {}).get("execution_trace", [])
    for agent_id, meta in AGENTS_METADATA.items():
        calls = [c for c in trace if c.get("agent") == agent_id]
        if calls:
            c_status = calls[-1].get("status", "unknown")
            st.markdown(
                f"<div style='font-size: 0.8rem; font-weight: 600; margin-top: 0.35rem;'>{meta['label']}</div>"
                f"<div style='margin-bottom: 0.25rem;'>{_get_status_tag(c_status)}</div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f"<div style='font-size: 0.78rem; color: #8d8d8d;'>{meta['label']} · Standby</div>",
                unsafe_allow_html=True,
            )

    st.divider()
    st.caption("🔒 Zero File Execution · Deterministic Provenance · Real-Time Sockets Active")


# Case Context Bar
report = _last_report()
if report:
    ass = report.get("assessment", {})
    case_status = ass.get("status", "UNKNOWN")
    case_col1, case_col2, case_col3 = st.columns([2.5, 1, 1], vertical_alignment="center")
    with case_col1:
        st.markdown(
            f"<div class='mono' style='font-size: 0.78rem; color: #c6c6c6;'>"
            f"CASE <span style='color: #0f62fe; font-weight: 600;'>{report.get('investigation_id')}</span> // "
            f"ARTIFACT: <span style='color: #ffffff;'>{report.get('input_ref')}</span> // "
            f"ORIGIN: <span style='color: #f1c21b;'>{report.get('data_origin')}</span>"
            f"</div>",
            unsafe_allow_html=True,
        )
    with case_col2:
        st.markdown(f"STATUS: {_get_status_tag(case_status)}", unsafe_allow_html=True)
    with case_col3:
        json_bytes = json.dumps(report, indent=2).encode("utf-8")
        st.download_button(
            "Export Case JSON",
            data=json_bytes,
            file_name=f"{report.get('investigation_id', 'eri_case')}.json",
            mime="application/json",
            use_container_width=True,
            key="dl-json-top",
        )
else:
    st.markdown(
        "<div class='cds--tile' style='padding: 0.65rem 1rem; border-left: 3px solid #0f62fe;'>"
        "<span class='mono' style='font-size: 0.75rem; color: #c6c6c6;'>AWAITING ARTIFACT INGESTION // RUN LIVE AUDIT BELOW OR STAGE ARTIFACT</span>"
        "</div>",
        unsafe_allow_html=True,
    )

# Primary Workspace Tabs
tab_dispatch, tab_trace, tab_evidence, tab_graph, tab_assessment, tab_agents, tab_export = st.tabs(
    [
        "⚡ 1. INVESTIGATION HUB",
        "📋 2. EXECUTION TRACE",
        "🔍 3. EVIDENCE EXPLORER",
        "🌐 4. CORRELATION GRAPH",
        "🛡️ 5. INCIDENT ASSESSMENT",
        "⚙️ 6. AGENT DIAGNOSTICS",
        "📥 7. EXPORT BRIEFING",
    ]
)

# TAB 1: INVESTIGATION HUB & STAGING
with tab_dispatch:
    # KPI Metrics Row
    kpi_col1, kpi_col2, kpi_col3, kpi_col4 = st.columns(4)
    if report:
        evidence_list = report.get("evidence", [])
        correlations_list = report.get("correlations", [])
        trace_list = report.get("execution_trace", [])
        kpi_col1.metric("INVESTIGATION STATE", report.get("assessment", {}).get("status", "N/A").upper())
        kpi_col2.metric("SPECIALIST AGENTS RUN", len({c.get("agent") for c in trace_list if c.get("agent")}))
        kpi_col3.metric("SOURCE EVIDENCE ITEMS", len(evidence_list))
        kpi_col4.metric("CORRELATED RELATIONSHIPS", len(correlations_list))
    else:
        kpi_col1.metric("INVESTIGATION STATE", "STANDBY")
        kpi_col2.metric("SPECIALIST AGENTS RUN", "0")
        kpi_col3.metric("SOURCE EVIDENCE ITEMS", "0")
        kpi_col4.metric("CORRELATED RELATIONSHIPS", "0")

    st.markdown("<br>", unsafe_allow_html=True)

    # Host socket snapshot
    with st.container(border=True):
        st.markdown(
            """
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div class="mono" style="font-size: 0.72rem; color: #24a148; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase;">
                    HOST SOCKET SNAPSHOT
                </div>
                <span class="cds--tag cds--tag--green">CURRENT PAGE SNAPSHOT</span>
            </div>
            <div style="font-size: 0.82rem; color: #c6c6c6; margin-top: 0.25rem; margin-bottom: 0.75rem;">
                Displays sockets visible to this process. Analysis is user-triggered and uses local heuristic indicators.
            </div>
            """,
            unsafe_allow_html=True,
        )
        snapshot_error = None
        try:
            live_conns = get_live_system_connections(limit=25)
        except RuntimeError as error:
            live_conns = []
            snapshot_error = error
            st.warning(str(error))

        active_ext_count = len({c.remote_ip for c in live_conns if not c.is_private})
        active_proc_names = sorted(list({c.process_name for c in live_conns}))

        live_metric_col1, live_metric_col2, live_metric_col3 = st.columns(3)
        live_metric_col1.metric("ACTIVE HOST CONNECTIONS", len(live_conns) if snapshot_error is None else "Unavailable")
        live_metric_col2.metric("EXTERNAL REMOTE HOSTS", active_ext_count if snapshot_error is None else "Unavailable")
        live_metric_col3.metric("PROCESS NAMES", len(active_proc_names) if snapshot_error is None else "Unavailable")

        live_btn_col1, live_btn_col2 = st.columns(2)
        with live_btn_col1:
            if st.button(
                "Analyze current snapshot",
                type="primary",
                use_container_width=True,
                disabled=snapshot_error is not None,
            ):
                payload = build_live_network_artifact(live_conns)
                with tempfile.TemporaryDirectory(prefix="eri-live-") as tdir:
                    tpath = Path(tdir) / "live_host_sockets.json"
                    tpath.write_text(json.dumps(payload), encoding="utf-8")
                    rep = ERIOrchestrator().investigate(
                        tpath,
                        input_type="network",
                        synthetic=True,
                        allow_local_analysis=True,
                    )
                st.session_state["eri_active_report"] = rep
                st.rerun()

        with live_btn_col2:
            if st.button("Simulate suspicious connection (demo)", use_container_width=True):
                injected_conns = list(live_conns)
                injected_conns.insert(
                    0,
                    LiveConnectionRecord(
                        pid=os.getpid(),
                        process_name="powershell_c2_beacon.exe",
                        local_ip="192.168.1.100",
                        local_port=49152,
                        remote_ip="185.220.101.7",
                        remote_port=443,
                        status="ESTABLISHED",
                        is_private=False,
                        is_suspicious=True,
                        threat_description="Matched Cobalt Strike C2 Infrastructure (Score: 92)",
                    ),
                )
                payload = build_live_network_artifact(injected_conns)
                with tempfile.TemporaryDirectory(prefix="eri-live-") as tdir:
                    tpath = Path(tdir) / "live_c2_threat_event.json"
                    tpath.write_text(json.dumps(payload), encoding="utf-8")
                    rep = ERIOrchestrator().investigate(
                        tpath,
                        input_type="network",
                        synthetic=True,
                        allow_local_analysis=True,
                    )
                st.session_state["eri_active_report"] = rep
                st.rerun()

        with st.expander("Inspect Current Live System Sockets Table"):
            conn_table = [
                {
                    "PID": c.pid,
                    "Process": c.process_name,
                    "Local Endpoint": f"{c.local_ip}:{c.local_port}",
                    "Remote Endpoint": f"{c.remote_ip}:{c.remote_port}",
                    "State": c.status,
                    "Threat Posture": "FLAGGED C2" if c.is_suspicious else ("Private LAN" if c.is_private else "Public WAN"),
                }
                for c in live_conns[:15]
            ]
            if conn_table:
                st.dataframe(conn_table, hide_index=True, use_container_width=True)
            else:
                st.caption(
                    "Snapshot unavailable; see the warning above."
                    if snapshot_error is not None
                    else "No non-loopback sockets currently established."
                )

    st.markdown("<br>", unsafe_allow_html=True)

    # 1-Click Engineering Demonstration Presets
    with st.container(border=True):
        st.markdown(
            """
            <div class="mono" style="font-size: 0.72rem; color: #0f62fe; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase;">
                RAPID DEMONSTRATION PRESETS (THIRD-YEAR ENGINEERING DEFENSE)
            </div>
            <div style="font-size: 0.85rem; color: #c6c6c6; margin-bottom: 0.75rem;">
                Execute one-click live investigation scenarios designed to evaluate multi-agent correlation and parsing:
            </div>
            """,
            unsafe_allow_html=True,
        )
        d_col1, d_col2 = st.columns(2)
        with d_col1:
            if st.button("⚡ Case 101: Phishing Email + Macro Attachment (.eml)", use_container_width=True):
                fname, raw = get_demo_artifact_bytes("demo_email_phishing")
                with tempfile.TemporaryDirectory(prefix="eri-demo-") as tdir:
                    tpath = Path(tdir) / fname
                    tpath.write_bytes(raw)
                    rep = ERIOrchestrator().investigate(
                        tpath,
                        input_type="email",
                        synthetic=True,
                        allow_local_analysis=True,
                    )
                st.session_state["eri_active_report"] = rep
                st.rerun()

            if st.button("⚡ Case 103: Brute-Force Authentication Log (.log)", use_container_width=True):
                fname, raw = get_demo_artifact_bytes("demo_auth_bruteforce")
                with tempfile.TemporaryDirectory(prefix="eri-demo-") as tdir:
                    tpath = Path(tdir) / fname
                    tpath.write_bytes(raw)
                    rep = ERIOrchestrator().investigate(
                        tpath,
                        input_type="log",
                        synthetic=True,
                        allow_local_analysis=True,
                    )
                st.session_state["eri_active_report"] = rep
                st.rerun()

        with d_col2:
            if st.button("⚡ Case 102: Real PCAP Traffic with C2 Beaconing (.pcap)", use_container_width=True):
                fname, raw = get_demo_artifact_bytes("demo_pcap_beaconing")
                with tempfile.TemporaryDirectory(prefix="eri-demo-") as tdir:
                    tpath = Path(tdir) / fname
                    tpath.write_bytes(raw)
                    rep = ERIOrchestrator().investigate(
                        tpath,
                        input_type="network",
                        synthetic=True,
                        allow_local_analysis=True,
                    )
                st.session_state["eri_active_report"] = rep
                st.rerun()

            if st.button("⚡ Case 104: Masqueraded Exploit Document (.pdf)", use_container_width=True):
                fname, raw = get_demo_artifact_bytes("demo_file_masquerade")
                with tempfile.TemporaryDirectory(prefix="eri-demo-") as tdir:
                    tpath = Path(tdir) / fname
                    tpath.write_bytes(raw)
                    rep = ERIOrchestrator().investigate(
                        tpath,
                        input_type="file",
                        synthetic=True,
                        allow_local_analysis=True,
                    )
                st.session_state["eri_active_report"] = rep
                st.rerun()

    # Custom Target Staging & Execution Box
    with st.container(border=True):
        st.markdown(
            """
            <div class="mono" style="font-size: 0.72rem; color: #f4f4f4; font-weight: 600; letter-spacing: 0.08em; text-transform: uppercase;">
                CUSTOM ARTIFACT INGESTION & DISPATCH
            </div>
            """,
            unsafe_allow_html=True,
        )
        dispatch_col1, dispatch_col2 = st.columns([1.1, 1.4])
        with dispatch_col1:
            selected_modality_label = st.selectbox(
                "Ingestion Modality",
                list(INPUT_MODALITIES),
                key="eri-modality-select",
            )
            input_type_key, allowed_exts = INPUT_MODALITIES[selected_modality_label]
            max_agent_calls = st.slider(
                "Investigation Bound (Max Agent Calls)",
                min_value=1,
                max_value=16,
                value=6,
                help="Strict ceiling on primary and follow-up agent invocations to guarantee termination.",
            )

            # Execution Guards & Toggles
            st.markdown("<div class='mono' style='font-size: 0.72rem; color: #8d8d8d; margin-top: 0.5rem;'>OPERATIONAL CONSTRAINTS</div>", unsafe_allow_html=True)
            allow_local_analysis = st.checkbox(
                "Deterministic Local Log Parser (Recommended)",
                value=True,
                help="Enables zero-dependency local parsing of syslog/auth events without external network calls.",
            )
            allow_external_ai = st.checkbox(
                "Google Gemini Log Analysis (Requires API Key)",
                value=False,
                help="Sends log content to Google GenAI for supplementary AI narrative assessment.",
            )
            allow_local_llm = st.checkbox(
                "Local Ollama Network Agent (Optional)",
                value=False,
                help="Enables local Ollama loopback LLM for synthetic network fixture reasoning.",
            )

        with dispatch_col2:
            uploaded_file = st.file_uploader(
                "Drop Suspicious Target Artifact",
                type=allowed_exts,
                help="Uploads are staged in an ephemeral directory, parsed statically in memory, and immediately removed.",
            )
            st.caption("Maximum Payload: 50 MiB · Zero File Execution · In-Memory Attachment Extraction")

            run_clicked = st.button(
                "▶ DISPATCH INVESTIGATION",
                type="primary",
                use_container_width=True,
            )

        if run_clicked:
            if not uploaded_file:
                st.error("Please stage an artifact or select a demonstration preset above.")
            elif len(uploaded_file.getvalue()) > MAX_INPUT_BYTES:
                st.error(f"Payload size ({len(uploaded_file.getvalue())} bytes) exceeds the 50 MiB safety limit.")
            else:
                target_filename = _safe_upload_name(uploaded_file.name)
                payload_bytes = uploaded_file.getvalue()
                with tempfile.TemporaryDirectory(prefix="eri-investigation-") as temp_dir:
                    staged_path = Path(temp_dir) / target_filename
                    staged_path.write_bytes(payload_bytes)
                    with st.spinner(f"Coordinating specialist agents for {target_filename}..."):
                        rep = ERIOrchestrator().investigate(
                            staged_path,
                            input_type=input_type_key,
                            max_agent_calls=max_agent_calls,
                            synthetic=False,
                            allow_external_ai=allow_external_ai,
                            allow_local_llm=allow_local_llm,
                            allow_local_analysis=allow_local_analysis,
                        )
                st.session_state["eri_active_report"] = rep
                st.rerun()

    # Active Pipeline View
    if report:
        st.markdown(
            """
            <div class="mono" style="font-size: 0.72rem; color: #8d8d8d; margin-top: 1rem; margin-bottom: 0.5rem;">
                COORDINATED AGENT PIPELINE RUNS
            </div>
            """,
            unsafe_allow_html=True,
        )
        p_trace = report.get("execution_trace", [])
        p_cols = st.columns(min(4, max(1, len(p_trace))))
        for idx, call in enumerate(p_trace):
            col_target = p_cols[idx % len(p_cols)]
            with col_target:
                with st.container(border=True):
                    agent_name = call.get("target_agent", call.get("agent", "unknown"))
                    status = call.get("status", "unknown")
                    st.markdown(f"**{agent_name}**")
                    st.markdown(_get_status_tag(status), unsafe_allow_html=True)
                    st.caption(f"Input: `{call.get('input_ref', 'N/A')}`")
                    if call.get("duration_ms"):
                        st.caption(f"Execution time: `{call.get('duration_ms')} ms`")
                    if call.get("skip_reason"):
                        st.warning(call["skip_reason"])
                    if call.get("error"):
                        st.error(call["error"])


# TAB 2: CHRONOLOGICAL EXECUTION TRACE
with tab_trace:
    st.markdown(
        """
        <div class="cds--header" style="margin-bottom: 0.5rem; padding: 0.4rem 0.8rem;">
            <div class="cds--header-title">DETERMINISTIC AGENT EXECUTION TRACE & AUDIT TRAIL</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if not report:
        st.info("No active investigation. Ingest an artifact to inspect the step-by-step decision trace.")
    else:
        full_trace = report.get("execution_trace", [])
        st.caption(f"Showing {len(full_trace)} deterministic execution step(s) with full triggers, reasons, actions, and outcomes.")
        for idx, step in enumerate(full_trace, start=1):
            agent = step.get("target_agent", step.get("agent", "unknown"))
            status = step.get("outcome", step.get("status", "unknown"))
            trigger = step.get("trigger", "Artifact Ingestion")
            reason = step.get("reason", "Heuristic agent selection")
            action = step.get("action", "Forensic inspection")
            dur = step.get("duration_ms", 0.0)

            with st.container(border=True):
                header_left, header_right = st.columns([3, 1], vertical_alignment="center")
                with header_left:
                    st.markdown(f"#### STEP {idx:02d} // `{agent}`")
                with header_right:
                    st.markdown(
                        f"<div style='text-align: right;'>{_get_status_tag(status)} &nbsp; "
                        f"<span class='mono' style='font-size: 0.72rem; color: #8d8d8d;'>{dur} ms</span></div>",
                        unsafe_allow_html=True,
                    )

                step_col1, step_col2 = st.columns(2)
                with step_col1:
                    st.markdown(f"**Trigger:** {trigger}")
                    st.markdown(f"**Selection Reason:** {reason}")
                with step_col2:
                    st.markdown(f"**Executed Action:** {action}")
                    st.markdown(f"**Target Fingerprint:** `{step.get('input_sha256', 'N/A')[:16]}...`")

                if step.get("supporting_evidence"):
                    st.caption("Supporting observations recorded in this step:")
                    for obs in step["supporting_evidence"]:
                        st.markdown(f"- `{obs}`")

                if step.get("skip_reason"):
                    st.warning(f"Skipped: {step['skip_reason']}")
                if step.get("error"):
                    st.error(f"Error: {step['error']}")


# TAB 3: EVIDENCE EXPLORER & PROVENANCE
with tab_evidence:
    st.markdown(
        """
        <div class="cds--header" style="margin-bottom: 0.5rem; padding: 0.4rem 0.8rem;">
            <div class="cds--header-title">PRIMARY EVIDENCE REGISTRY & PROVENANCE INSPECTOR</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if not report:
        st.info("No active investigation evidence to display.")
    else:
        evidence = report.get("evidence", [])
        st.caption(f"Retaining {len(evidence)} granular finding(s). Filter by keyword, severity, or source agent.")

        # Search Bar & Agent Filter
        f_col1, f_col2 = st.columns([2, 1])
        with f_col1:
            search_query = st.text_input("Filter Evidence by Text", key="ev-filter-text", placeholder="Search finding, entity, or category...")
        with f_col2:
            filter_agent = st.selectbox(
                "Filter by Specialist Agent",
                ["All Agents"] + list(AGENTS_METADATA.keys()),
                key="ev-filter-agent",
            )

        # Tabular Summary
        table_rows = []
        for ev in evidence:
            raw = ev.get("raw_finding", {}) if isinstance(ev.get("raw_finding"), dict) else {}
            row_data = {
                "Evidence ID": ev.get("evidence_id", ""),
                "Source Agent": ev.get("source_agent", "unknown"),
                "Finding Type": ev.get("finding_type", "finding"),
                "Severity": raw.get("severity", "NOT SPECIFIED"),
                "Observed At": ev.get("observed_at") or "Source Unspecified",
                "Provenance Ref": ev.get("input_ref", ""),
                "Entities Count": len(ev.get("entities", [])),
                "Status": ev.get("analysis_status", "").upper(),
            }
            # Apply search filter
            if filter_agent != "All Agents" and ev.get("source_agent") != filter_agent:
                continue
            if search_query:
                combined_text = " ".join(str(v) for v in row_data.values()) + " " + json.dumps(raw)
                if search_query.casefold() not in combined_text.casefold():
                    continue
            table_rows.append(row_data)

        if table_rows:
            st.dataframe(table_rows, use_container_width=True, hide_index=True)
        else:
            st.info("No evidence records match the current filter.")

        # Deep Provenance Inspector Card
        st.markdown("<br>", unsafe_allow_html=True)
        st.markdown("#### Evidence Provenance Deep Inspector")
        inspectable_options = {
            f"{e.get('evidence_id')} // {e.get('source_agent')} // {e.get('finding_type')}": e
            for e in evidence
        }
        if inspectable_options:
            selected_key = st.selectbox("Select Evidence Record to Inspect", list(inspectable_options.keys()))
            selected_ev = inspectable_options[selected_key]
            with st.container(border=True):
                i_top1, i_top2 = st.columns([3, 1])
                with i_top1:
                    st.markdown(f"**Evidence ID:** `{selected_ev.get('evidence_id')}`")
                    st.markdown(f"**Source Agent:** `{selected_ev.get('source_agent')}`")
                    st.markdown(f"**Input Reference:** `{selected_ev.get('input_ref')}`")
                with i_top2:
                    st.markdown(f"Status: {_get_status_tag(selected_ev.get('analysis_status', 'UNKNOWN'))}", unsafe_allow_html=True)
                    if selected_ev.get("observed_at"):
                        st.caption(f"Timestamp: `{selected_ev.get('observed_at')}`")

                st.markdown("**Raw Finding Payload (Unmodified from Specialist Agent):**")
                st.json(selected_ev.get("raw_finding", {}))

                if selected_ev.get("entities"):
                    st.markdown("**Explicit Typed Entities:**")
                    st.json(selected_ev["entities"])

                if selected_ev.get("limitations"):
                    st.markdown("**Reported Agent Limitations:**")
                    for lim in selected_ev["limitations"]:
                        st.caption(f"⚠️ {lim}")


# TAB 4: CORRELATION & RELATIONSHIP GRAPH
with tab_graph:
    st.markdown(
        """
        <div class="cds--header" style="margin-bottom: 0.5rem; padding: 0.4rem 0.8rem;">
            <div class="cds--header-title">CROSS-AGENT CORRELATION CHAIN & GRAPH VIEW</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if not report:
        st.info("No active investigation. Ingest an artifact to inspect cross-agent correlation.")
    else:
        correlations = report.get("correlations", [])
        evidence_list = report.get("evidence", [])

        st.caption(
            "Correlations identify explicit entity overlaps or temporal proximity between distinct agent findings. "
            "Correlations do not establish compromise causation."
        )

        graph_col, list_col = st.columns([1.6, 1])
        with graph_col:
            st.markdown("#### Interactive Correlation Relationship Graph")
            dot_source = generate_correlation_graph_dot(evidence_list, correlations)
            try:
                st.graphviz_chart(dot_source, use_container_width=True)
            except Exception as graph_err:
                st.warning(f"Visual graph rendering failed: {graph_err}. Tabular correlations remain available.")

        with list_col:
            st.markdown("#### Correlated Links")
            if not correlations:
                st.info("No cross-agent entity overlap was observed in the recorded evidence.")
            else:
                for idx, rel in enumerate(correlations, start=1):
                    rel_type = rel.get("relationship", "relationship").replace("_", " ").upper()
                    with st.container(border=True):
                        st.markdown(f"**LINK {idx:02d} // {rel_type}**")
                        st.write(rel.get("explanation", ""))
                        if rel.get("entity_type"):
                            st.code(f"{rel['entity_type']}: {rel.get('entity_value')}", language=None)
                        if rel.get("observed_delta_seconds") is not None:
                            st.caption(f"Observed Time Delta: `{rel.get('observed_delta_seconds')}s`")
                        st.caption(f"Evidence: `{', '.join(rel.get('evidence_ids', []))}`")
                        st.markdown('<span class="cds--tag cds--tag--yellow">CAUSATION: NOT ESTABLISHED</span>', unsafe_allow_html=True)


# TAB 5: INCIDENT ASSESSMENT
with tab_assessment:
    st.markdown(
        """
        <div class="cds--header" style="margin-bottom: 0.5rem; padding: 0.4rem 0.8rem;">
            <div class="cds--header-title">EXPLAINABLE INCIDENT ASSESSMENT (SEPARATED DIMENSIONS)</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if not report:
        st.info("Run an investigation to view the structured multi-dimensional assessment.")
    else:
        assessment = report.get("assessment", {})
        st.markdown(f"### {assessment.get('summary', 'Investigation Assessment')}")
        st.caption("Observations, correlations, hypotheses, uncertainties, and countermeasures are strictly separated.")

        d_col1, d_col2, d_col3 = st.columns(3)
        with d_col1:
            with st.container(border=True):
                st.markdown("#### 1. Source Observations")
                st.caption(f"{len(report.get('evidence', []))} primary findings recorded across agents.")
                for ev in report.get("evidence", [])[:4]:
                    raw = ev.get("raw_finding", {})
                    d_text = raw.get("description") or raw.get("verdict") or ev.get("finding_type")
                    st.markdown(f"- `{ev.get('source_agent')}`: {d_text}")

        with d_col2:
            with st.container(border=True):
                st.markdown("#### 2. Correlated Links")
                st.caption(f"{len(report.get('correlations', []))} explicit relationship(s) established.")
                for rel in report.get("correlations", [])[:4]:
                    st.markdown(f"- **{rel.get('entity_type', 'Entity')}:** `{rel.get('entity_value', '')}`")
                if not report.get("correlations"):
                    st.caption("No cross-agent correlation detected.")

        with d_col3:
            with st.container(border=True):
                st.markdown("#### 3. Interpretations / Hypotheses")
                st.caption("Analyst hypotheses based on correlated findings (non-causal).")
                for inter in assessment.get("interpretations", [])[:4]:
                    st.markdown(f"- {inter.get('hypothesis')}")
                if not assessment.get("interpretations"):
                    st.caption("No multi-source interpretations formed.")

        st.markdown("<br>", unsafe_allow_html=True)
        u_col1, u_col2 = st.columns(2)
        with u_col1:
            with st.container(border=True):
                st.markdown("#### 4. Uncertainty & Operational Boundaries")
                errors = report.get("errors", [])
                limits = report.get("limitations", [])
                st.caption(f"{len(errors)} error(s) · {len(limits)} limitation notice(s).")
                for err in errors:
                    st.error(f"Error: {err}")
                for lim in limits:
                    st.markdown(f"- ⚠️ {lim}")

        with u_col2:
            with st.container(border=True):
                st.markdown("#### 5. Proposed Countermeasures")
                st.markdown('<span class="cds--tag cds--tag--yellow">PROPOSED // NOT EXECUTED</span>', unsafe_allow_html=True)
                recs = report.get("recommendations", [])
                st.caption("Suggested remediation actions. ERI does not perform response actions.")
                for rec in recs:
                    rec_label = rec.get("action", rec) if isinstance(rec, dict) else str(rec)
                    st.markdown(f"- [ ] {rec_label}")
                if not recs:
                    st.caption("No remediation actions suggested.")


# TAB 6: AGENT DIAGNOSTICS & HEALTH
with tab_agents:
    st.markdown(
        """
        <div class="cds--header" style="margin-bottom: 0.5rem; padding: 0.4rem 0.8rem;">
            <div class="cds--header-title">SPECIALIST AGENT STATUS & ARCHITECTURE MATRIX</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    for agent_id, meta in AGENTS_METADATA.items():
        with st.container(border=True):
            a_left, a_right = st.columns([2.5, 1])
            with a_left:
                st.markdown(f"### {meta['label']}")
                st.markdown(f"**Capabilities:** {meta['role']}")
            with a_right:
                if report:
                    agent_calls = [c for c in report.get("execution_trace", []) if c.get("agent") == agent_id]
                    if agent_calls:
                        last_c = agent_calls[-1]
                        st.markdown(f"Status: {_get_status_tag(last_c.get('status', 'unknown'))}", unsafe_allow_html=True)
                        st.caption(f"Invocations: {len(agent_calls)} · Last Duration: {last_c.get('duration_ms', 0)} ms")
                    else:
                        st.markdown('<span class="cds--tag cds--tag--gray">NOT INVOKED IN THIS CASE</span>', unsafe_allow_html=True)
                else:
                    st.markdown('<span class="cds--tag cds--tag--gray">STANDBY</span>', unsafe_allow_html=True)


# TAB 7: EXPORT BRIEFING
with tab_export:
    st.markdown(
        """
        <div class="cds--header" style="margin-bottom: 0.5rem; padding: 0.4rem 0.8rem;">
            <div class="cds--header-title">INCIDENT INVESTIGATION REPORT EXPORT</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    if not report:
        st.info("Execute an investigation to generate and download reports.")
    else:
        st.caption("Download machine-readable JSON data or formatted Markdown incident briefings for SOC ticket attachments.")
        exp_col1, exp_col2 = st.columns(2)
        with exp_col1:
            json_data = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
            st.download_button(
                "📥 Download Machine-Readable JSON Report",
                data=json_data,
                file_name=f"{report.get('investigation_id', 'eri_case')}.json",
                mime="application/json",
                use_container_width=True,
            )
        with exp_col2:
            md_briefing = generate_soc_markdown_report(report)
            st.download_button(
                "📥 Download Markdown SOC Incident Briefing",
                data=md_briefing.encode("utf-8"),
                file_name=f"{report.get('investigation_id', 'eri_case')}_briefing.md",
                mime="text/markdown",
                use_container_width=True,
            )

        st.markdown("#### SOC Analyst Briefing Preview:")
        st.markdown(md_briefing)

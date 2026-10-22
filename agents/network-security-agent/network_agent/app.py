import json
import time

import streamlit as st

from agent import run
from llm_client import MODEL


# =========================================================
# PAGE CONFIG
# =========================================================

st.set_page_config(
    page_title="ERI Network Security Agent",
    page_icon="🛡️",
    layout="wide",
)


# =========================================================
# CSS
# =========================================================

st.markdown(
    """
<style>

.main-title {
    font-size: 36px;
    font-weight: 800;
    margin-bottom: 0px;
}

.subtitle {
    font-size: 17px;
    opacity: 0.75;
    margin-bottom: 25px;
}

.section {
    font-size: 22px;
    font-weight: 700;
    margin-top: 25px;
}

.trace-card {
    padding: 16px;
    border-radius: 12px;
    border: 1px solid rgba(128,128,128,0.25);
    margin-bottom: 10px;
}

.decision-card {
    padding: 16px;
    border-radius: 12px;
    background: rgba(50,100,255,0.08);
    border-left: 5px solid #4f7cff;
    margin-bottom: 10px;
}

.action-card {
    padding: 16px;
    border-radius: 12px;
    background: rgba(150,80,255,0.08);
    border-left: 5px solid #925cff;
    margin-bottom: 10px;
}

.observation-card {
    padding: 16px;
    border-radius: 12px;
    background: rgba(50,180,100,0.08);
    border-left: 5px solid #35b86b;
    margin-bottom: 10px;
}

.reassessment-card {
    padding: 16px;
    border-radius: 12px;
    background: rgba(255,170,40,0.08);
    border-left: 5px solid #f0a52c;
    margin-bottom: 10px;
}

.report-box {
    padding: 20px;
    border-radius: 15px;
    border: 1px solid rgba(128,128,128,0.25);
}

.small {
    opacity: 0.65;
    font-size: 13px;
}

</style>
""",
    unsafe_allow_html=True,
)


# =========================================================
# HEADER
# =========================================================

st.markdown(
    '<div class="main-title">🛡️ ERI — Network Security Analysis Agent</div>',
    unsafe_allow_html=True,
)

st.markdown(
    '<div class="subtitle">'
    'Autonomous AI-driven network investigation • Ollama + Llama 3.2-powered'
    '</div>',
    unsafe_allow_html=True,
)


# =========================================================
# SIDEBAR
# =========================================================

with st.sidebar:

    st.header("🎛️ Investigation Setup")

    scenario = st.selectbox(
        "Demo Scenario",
        [
            "C2 Beaconing",
            "Port Scanning",
            "Normal Traffic",
        ],
    )

    presets = {

        "C2 Beaconing": {
            "host": "192.168.1.24",
            "destination": "185.220.101.7",
            "connections": 12,
            "interval": 5.0,
            "port": 443,
            "protocol": "TLS",
        },

        "Port Scanning": {
            "host": "192.168.1.24",
            "destination": "10.0.0.10",
            "connections": 9,
            "interval": 0.2,
            "port": 445,
            "protocol": "TCP",
        },

        "Normal Traffic": {
            "host": "192.168.1.50",
            "destination": "8.8.8.8",
            "connections": 3,
            "interval": 60.0,
            "port": 443,
            "protocol": "TLS",
        },
    }

    preset = presets[scenario]

    host = st.text_input(
        "Affected Host",
        preset["host"],
    )

    destination = st.text_input(
        "Destination",
        preset["destination"],
    )

    connections = st.number_input(
        "Connections",
        min_value=1,
        max_value=1000,
        value=preset["connections"],
    )

    interval = st.number_input(
        "Interval (minutes)",
        min_value=0.1,
        max_value=1440.0,
        value=preset["interval"],
    )

    port = st.number_input(
        "Destination Port",
        min_value=1,
        max_value=65535,
        value=preset["port"],
    )

    protocol = st.selectbox(
        "Protocol",
        [
            "TLS",
            "TCP",
            "HTTP",
            "DNS",
        ],
        index=[
            "TLS",
            "TCP",
            "HTTP",
            "DNS",
        ].index(
            preset["protocol"]
        ),
    )

    st.divider()

    playback = st.slider(
        "Investigation Speed",
        0.0,
        1.5,
        0.35,
        0.05,
    )

    start = st.button(
        "🚀 START INVESTIGATION",
        type="primary",
        use_container_width=True,
    )

    st.divider()

    st.success(
        "LIVE OLLAMA MODE"
    )

    st.caption(
        f"Model: {MODEL}"
    )

    st.caption(
        "Synthetic evidence only. "
        "No real IP is contacted."
    )


# =========================================================
# INPUT OVERVIEW
# =========================================================

st.markdown(
    '<div class="section">1. Network Evidence</div>',
    unsafe_allow_html=True,
)

c1, c2, c3, c4 = st.columns(4)

c1.metric(
    "Affected Host",
    host,
)

c2.metric(
    "Destination",
    destination,
)

c3.metric(
    "Connections",
    connections,
)

c4.metric(
    "Port",
    port,
)

st.info(
    f"**Synthetic Network Evidence:** "
    f"{protocol} • approximately {interval} min intervals • "
    f"`{host}` → `{destination}`"
)


# =========================================================
# START INVESTIGATION
# =========================================================

if start:

    evidence = {
        "host": host,
        "destination": destination,
        "connections": int(connections),
        "interval_minutes": float(interval),
        "port": int(port),
        "protocol": protocol,
    }

    st.markdown(
        '<div class="section">2. Live AI Investigation</div>',
        unsafe_allow_html=True,
    )

    st.caption(
        "Llama 3.2 receives the current evidence and selects "
        "the next investigation action."
    )

    progress = st.progress(0)

    events_container = st.container()

    final_report = None
    step_counter = 0

    for event in run(evidence):

        event_type = event["type"]

        if event_type == "perception":

            with events_container:

                st.markdown(
                    '<div class="trace-card">'
                    '<b>🟢 PERCEPTION</b><br>'
                    f'{event["text"]}'
                    '</div>',
                    unsafe_allow_html=True,
                )

        elif event_type == "decision":

            step_counter += 1

            progress.progress(
                min(
                    step_counter / 7,
                    1.0,
                )
            )

            with events_container:

                st.markdown(
                    '<div class="decision-card">'
                    f'<b>🔵 DECISION — Step {event["step"]}</b>'
                    f'<br>{event["text"]}'
                    '</div>',
                    unsafe_allow_html=True,
                )

                st.code(
                    f"Llama 3.2 → {event['action']}",
                    language="text",
                )

        elif event_type == "action":

            with events_container:

                st.markdown(
                    '<div class="action-card">'
                    f'<b>🟣 ACTION — Step {event["step"]}</b>'
                    '</div>',
                    unsafe_allow_html=True,
                )

                st.code(
                    f"{event['tool']}("
                    f"{json.dumps(event['args'])}"
                    f")",
                    language="python",
                )

        elif event_type == "observation":

            with events_container:

                st.markdown(
                    '<div class="observation-card">'
                    f'<b>🟢 OBSERVATION — Step {event["step"]}</b>'
                    f'<br>{event["text"]}'
                    '</div>',
                    unsafe_allow_html=True,
                )

                with st.expander(
                    "View structured tool result"
                ):

                    st.json(
                        event["result"]
                    )

        elif event_type == "reassessment":

            with events_container:

                st.markdown(
                    '<div class="reassessment-card">'
                    f'<b>🟠 REASSESSMENT — Step {event["step"]}</b>'
                    f'<br>{event["text"]}'
                    '</div>',
                    unsafe_allow_html=True,
                )

        elif event_type == "fatal":

            st.error(
                "🔴 Investigation error"
            )

            st.code(
                event["message"]
            )

            st.stop()

        elif event_type == "final":

            final_report = event["report"]

        if playback:
            time.sleep(
                playback
            )


    # =====================================================
    # FINAL REPORT
    # =====================================================

    if final_report:

        progress.progress(
            1.0
        )

        st.markdown(
            '<div class="section">3. Final Security Assessment</div>',
            unsafe_allow_html=True,
        )

        severity = final_report.get(
            "severity",
            "UNKNOWN",
        )

        confidence = final_report.get(
            "confidence",
            0,
        )

        try:

            confidence_value = float(
                confidence
            )

            if confidence_value <= 1:
                confidence_text = (
                    f"{confidence_value * 100:.0f}%"
                )

            else:
                confidence_text = (
                    f"{confidence_value:.0f}%"
                )

        except Exception:

            confidence_text = "N/A"


        r1, r2, r3 = st.columns(3)

        r1.metric(
            "Threat Type",
            final_report.get(
                "threat_type",
                "Unknown",
            ),
        )

        r2.metric(
            "Severity",
            severity,
        )

        r3.metric(
            "Confidence",
            confidence_text,
        )


        st.markdown(
            '<div class="report-box">',
            unsafe_allow_html=True,
        )

        st.subheader(
            "📋 Executive Summary"
        )

        st.write(
            final_report.get(
                "summary",
                "No summary generated.",
            )
        )

        st.markdown(
            "</div>",
            unsafe_allow_html=True,
        )


        # ================================================
        # FINDINGS
        # ================================================

        st.subheader(
            "🔍 Correlated Evidence"
        )

        facts = final_report.get(
            "observed_facts",
            [],
        )

        evidence_items = final_report.get(
            "correlated_evidence",
            [],
        )

        for item in facts:

            st.write(
                "✓",
                item,
            )

        for item in evidence_items:

            if item not in facts:

                st.write(
                    "✓",
                    item,
                )


        # ================================================
        # ASSESSMENT
        # ================================================

        st.subheader(
            "🧠 Analyst Assessment"
        )

        st.info(
            final_report.get(
                "inference",
                "",
            )
        )


        # ================================================
        # UNCERTAINTY
        # ================================================

        st.subheader(
            "⚠️ Remaining Uncertainty"
        )

        uncertainties = final_report.get(
            "remaining_uncertainty",
            [],
        )

        for item in uncertainties:

            st.write(
                "•",
                item,
            )


        # ================================================
        # MITRE
        # ================================================

        st.subheader(
            "🎯 MITRE ATT&CK Context"
        )

        st.write(
            final_report.get(
                "mitre_context",
                "N/A",
            )
        )


        # ================================================
        # RECOMMENDATION
        # ================================================

        st.subheader(
            "🚨 Recommended Next Step"
        )

        st.warning(
            final_report.get(
                "recommended_next_step",
                "Investigate the affected endpoint.",
            )
        )


        # ================================================
        # DOWNLOAD REPORT
        # ================================================

        report_json = json.dumps(
            final_report,
            indent=4,
        )

        st.download_button(
            "⬇️ Download SOC Report",
            report_json,
            file_name="ERI_Network_Security_Report.json",
            mime="application/json",
        )

        st.caption(
            "LIVE Llama 3.2 assessment • "
            "Synthetic evidence only • "
            "No automatic disruptive action."
        )
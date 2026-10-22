import streamlit as st
import os
from dotenv import load_dotenv

# Import AI functions from our existing agent
from agent import analyze_logs

# Load API key
load_dotenv()

# -------------------------------------------------
# PAGE CONFIGURATION
# -------------------------------------------------

st.set_page_config(
    page_title="AI Log Analysis Agent",
    page_icon="🛡️",
    layout="wide"
)

# -------------------------------------------------
# TITLE
# -------------------------------------------------

st.title("🛡️ AI Log Analysis Agent")
st.subheader("Cybersecurity Monitoring Dashboard")

st.write(
    "Upload a system log file and let the AI agent analyze "
    "the activity for potential cybersecurity threats."
)

st.divider()

# -------------------------------------------------
# API KEY
# -------------------------------------------------

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    st.error("❌ GEMINI_API_KEY is missing from your .env file.")
    st.stop()

# -------------------------------------------------
# LOG FILE UPLOAD
# -------------------------------------------------

st.header("📤 Upload Log Data")

uploaded_file = st.file_uploader(
    "Upload a system log file",
    type=["txt", "log"],
    help="Upload a .txt or .log file containing system activity."
)

# -------------------------------------------------
# READ UPLOADED LOG
# -------------------------------------------------

if uploaded_file is not None:

    try:
        log_content = uploaded_file.read().decode("utf-8").strip()

        if not log_content:
            st.error("❌ The uploaded log file is empty.")
            st.stop()

        st.success(
            f"✅ File uploaded successfully: {uploaded_file.name}"
        )

        # Show uploaded logs
        st.subheader("📋 Log Activity")

        st.code(
            log_content,
            language="text"
        )

    except Exception as e:
        st.error(f"❌ Could not read the uploaded file: {e}")
        st.stop()

else:

    st.info(
        "👆 Please upload a `.txt` or `.log` file to begin analysis."
    )

    st.stop()

# -------------------------------------------------
# ANALYZE BUTTON
# -------------------------------------------------

if st.button("🤖 Analyze Logs", type="primary"):

    with st.spinner("🧠 AI is analyzing the logs..."):

        try:

            # DECISION-MAKING
            analysis = analyze_logs(
                log_content,
                api_key
            )

        except SystemExit:

            st.error(
                "❌ AI analysis failed. "
                "Check your API key, model configuration, or connection."
            )

            st.stop()

    # -------------------------------------------------
    # SECURITY ANALYSIS
    # -------------------------------------------------

    st.divider()

    st.header("🔍 Security Analysis")

    status = analysis.get(
        "status",
        "UNKNOWN"
    ).upper()

    threat_type = analysis.get(
        "threat_type",
        "Unknown"
    )

    risk_level = analysis.get(
        "risk_level",
        "UNKNOWN"
    ).upper()

    reason = analysis.get(
        "reason",
        "No reason provided."
    )

    recommended_action = analysis.get(
        "recommended_action",
        "No recommendation available."
    )

    # -------------------------------------------------
    # STATUS
    # -------------------------------------------------

    if status == "SUSPICIOUS":

        st.error(
            f"🚨 Status: {status}"
        )

    else:

        st.success(
            f"✅ Status: {status}"
        )

    # -------------------------------------------------
    # INFORMATION CARDS
    # -------------------------------------------------

    col1, col2 = st.columns(2)

    with col1:

        st.metric(
            label="⚠️ Risk Level",
            value=risk_level
        )

    with col2:

        st.metric(
            label="🔎 Threat Type",
            value=threat_type
        )

    # -------------------------------------------------
    # AI REASONING
    # -------------------------------------------------

    st.subheader("🧠 AI Reasoning")

    st.info(reason)

    # -------------------------------------------------
    # RECOMMENDED ACTION
    # -------------------------------------------------

    st.subheader("⚡ Recommended Action")

    st.warning(recommended_action)

    # -------------------------------------------------
    # AGENT ARCHITECTURE
    # -------------------------------------------------

    st.divider()

    st.header("🤖 AI Agent Architecture")

    st.write("### 1️⃣ Perception")

    st.write(
        "The agent receives the uploaded system log "
        "and reads the activity data."
    )

    st.write("### 2️⃣ Decision-Making")

    st.write(
        "The AI model analyzes the logs and determines "
        "whether the activity is normal or suspicious."
    )

    st.write("### 3️⃣ Action")

    st.write(
        "The system displays the security status, "
        "risk level, threat information and recommended action."
    )

    st.success(
        "Perception → Decision-Making → Action completed."
    )
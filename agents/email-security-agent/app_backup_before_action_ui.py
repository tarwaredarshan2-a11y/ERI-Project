import os
import tempfile
import streamlit as st

from agents.gmail_agent import GmailAgent
from agents.parser_agent import EmailParserAgent
from agents.sender_agent import SenderAnalysisAgent
from agents.url_agent import URLAnalysisAgent
from agents.content_agent import ContentAnalysisAgent
from agents.attachment_agent import AttachmentAnalysisAgent
from agents.decision_agent import DecisionAgent
from agents.action_agent import ActionAgent


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="AI Phishing Email Analyzer",
    page_icon="🛡️",
    layout="wide"
)


# ============================================================
# TITLE
# ============================================================

st.title("🛡️ AI Phishing Email Analyzer")

st.write(
    "Agentic AI Cybersecurity System"
)

st.divider()


# ============================================================
# GMAIL INBOX
# ============================================================

st.header("📧 Gmail Inbox")

st.write(
    "Select an email from your Gmail inbox to analyze."
)


# ============================================================
# CONNECT TO GMAIL
# ============================================================

try:

    gmail_agent = GmailAgent()

    st.success(
        "✅ Gmail connected successfully."
    )

except Exception as e:

    st.error(
        f"❌ Gmail connection failed: {e}"
    )

    st.stop()


# ============================================================
# REFRESH BUTTON
# ============================================================

col1, col2 = st.columns([1, 5])

with col1:

    refresh = st.button(
        "🔄 Refresh Inbox"
    )


# ============================================================
# GET RECENT EMAILS
# ============================================================

try:

    emails = gmail_agent.get_recent_emails(
        max_results=10
    )

except Exception as e:

    st.error(
        f"❌ Could not retrieve Gmail emails: {e}"
    )

    st.stop()


# ============================================================
# NO EMAILS
# ============================================================

if not emails:

    st.warning(
        "No emails found in your Gmail inbox."
    )

    st.stop()


# ============================================================
# CREATE EMAIL OPTIONS
# ============================================================

email_options = []

for index, email in enumerate(emails):

    sender = email.get(
        "sender",
        "Unknown sender"
    )

    subject = email.get(
        "subject",
        "(No subject)"
    )

    email_options.append(
        f"{index + 1}. {sender} — {subject}"
    )


# ============================================================
# EMAIL SELECTOR
# ============================================================

selected_index = st.selectbox(
    "📨 Select an email:",
    range(len(email_options)),
    format_func=lambda i: email_options[i]
)


selected_email = emails[
    selected_index
]


# ============================================================
# SELECTED EMAIL PREVIEW
# ============================================================

st.divider()

st.subheader(
    "📨 Selected Email"
)


col1, col2 = st.columns(2)


with col1:

    st.write(
        "**Sender**"
    )

    st.code(
        selected_email.get(
            "sender",
            ""
        )
    )

    st.write(
        "**Receiver**"
    )

    st.code(
        selected_email.get(
            "receiver",
            ""
        )
    )


with col2:

    st.write(
        "**Subject**"
    )

    st.code(
        selected_email.get(
            "subject",
            ""
        )
    )

    st.write(
        "**Gmail Message ID**"
    )

    st.code(
        selected_email.get(
            "message_id",
            ""
        )
    )


# ============================================================
# EMAIL BODY PREVIEW
# ============================================================

st.write(
    "**Email Preview**"
)

st.text_area(
    "Body",
    selected_email.get(
        "body",
        ""
    ),
    height=220,
    disabled=True
)


# ============================================================
# ANALYZE SELECTED EMAIL
# ============================================================

analyze_button = st.button(
    "🔍 Analyze Selected Email",
    type="primary"
)


if analyze_button:

    # ========================================================
    # PILLAR 1 — PERCEPTION
    # ========================================================

    st.divider()

    st.header(
        "👁️ Pillar 1 — Perception"
    )

    st.write(
        "The system observes the selected Gmail email "
        "and extracts security-related signals."
    )


    # ========================================================
    # SAVE GMAIL EMAIL AS TEMPORARY EML
    # ========================================================

    try:

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".eml"
        ) as temp_file:

            temp_file_path = temp_file.name


        gmail_agent.save_email_as_eml(
            selected_email["message_id"],
            temp_file_path
        )


        st.success(
            "📧 Gmail email received by the system."
        )


    except Exception as e:

        st.error(
            f"❌ Failed to download selected Gmail email: {e}"
        )

        st.stop()


    # ========================================================
    # AGENT 1 — EMAIL PARSER
    # ========================================================

    try:

        parser = EmailParserAgent()

        result = parser.parse_email(
            temp_file_path
        )

        parser_success = True

    except Exception as e:

        parser_success = False

        st.error(
            f"❌ Email Parser Agent failed: {e}"
        )

        st.stop()


    # ========================================================
    # AGENT 2 — SENDER ANALYSIS
    # ========================================================

    try:

        sender_agent = SenderAnalysisAgent()

        sender_result = sender_agent.analyze(
            result["sender"]
        )

        sender_success = True

    except Exception as e:

        sender_success = False

        st.error(
            f"❌ Sender Analysis Agent failed: {e}"
        )

        st.stop()


    # ========================================================
    # AGENT 3 — URL ANALYSIS
    # ========================================================

    try:

        url_agent = URLAnalysisAgent()

        url_results = url_agent.analyze(
            result.get(
                "urls",
                []
            )
        )

        url_success = True

    except Exception as e:

        url_success = False

        st.error(
            f"❌ URL Analysis Agent failed: {e}"
        )

        st.stop()


    # ========================================================
    # AGENT 4 — CONTENT ANALYSIS
    # ========================================================

    try:

        content_agent = ContentAnalysisAgent()

        content_result = content_agent.analyze(
            result.get(
                "body",
                ""
            ),
            result.get(
                "subject",
                ""
            )
        )

        content_success = True

    except Exception as e:

        content_success = False

        st.error(
            f"❌ Content Analysis Agent failed: {e}"
        )

        st.stop()


    # ========================================================
    # AGENT 5 — ATTACHMENT ANALYSIS
    # ========================================================

    try:

        attachment_agent = AttachmentAnalysisAgent()

        attachment_result = attachment_agent.analyze(
            result.get(
                "attachments",
                []
            )
        )

        attachment_success = True

    except Exception as e:

        attachment_success = False

        st.error(
            f"❌ Attachment Analysis Agent failed: {e}"
        )

        st.stop()


    # ========================================================
    # EMAIL INFORMATION
    # ========================================================

    st.divider()

    st.subheader(
        "📧 Email Information"
    )


    col1, col2 = st.columns(2)


    with col1:

        st.write(
            "**Sender**"
        )

        st.code(
            result.get(
                "sender",
                ""
            )
        )

        st.write(
            "**Receiver**"
        )

        st.code(
            result.get(
                "receiver",
                ""
            )
        )


    with col2:

        st.write(
            "**Subject**"
        )

        st.code(
            result.get(
                "subject",
                ""
            )
        )


    # ========================================================
    # SENDER ANALYSIS DISPLAY
    # ========================================================

    st.divider()

    st.subheader(
        "🕵️ Sender Analysis Agent"
    )


    col1, col2 = st.columns(2)


    with col1:

        st.write(
            "**Display Name**"
        )

        st.write(
            sender_result.get(
                "display_name",
                ""
            )
        )

        st.write(
            "**Domain**"
        )

        st.code(
            sender_result.get(
                "domain",
                ""
            )
        )


    with col2:

        st.write(
            "**Sender Risk Score**"
        )

        st.metric(
            "Risk",
            f'{sender_result.get("risk_score", 0)}/100'
        )


    st.write(
        "**Suspicious Indicators**"
    )


    indicators = sender_result.get(
        "suspicious_indicators",
        []
    )


    if indicators:

        for indicator in indicators:

            st.warning(
                f"⚠️ {indicator}"
            )

    else:

        st.success(
            "No suspicious sender indicators detected."
        )


    # ========================================================
    # URL ANALYSIS DISPLAY
    # ========================================================

    st.divider()

    st.subheader(
        "🔗 URL Analysis Agent"
    )


    if url_results:

        for url_result in url_results:

            st.write(
                "**URL:**"
            )

            st.code(
                url_result.get(
                    "url",
                    ""
                )
            )


            col1, col2, col3 = st.columns(3)


            with col1:

                st.write(
                    "**Protocol**"
                )

                st.write(
                    url_result.get(
                        "protocol",
                        ""
                    ).upper()
                )


            with col2:

                st.write(
                    "**Domain**"
                )

                st.code(
                    url_result.get(
                        "domain",
                        ""
                    )
                )


            with col3:

                st.write(
                    "**URL Risk Score**"
                )

                st.metric(
                    "Risk",
                    f'{url_result.get("risk_score", 0)}/100'
                )


            st.write(
                "**Suspicious Indicators**"
            )


            url_indicators = url_result.get(
                "suspicious_indicators",
                []
            )


            if url_indicators:

                for indicator in url_indicators:

                    st.warning(
                        f"⚠️ {indicator}"
                    )

            else:

                st.success(
                    "No suspicious URL indicators detected."
                )


            st.divider()


    else:

        st.success(
            "No URLs detected in this email."
        )


    # ========================================================
    # CONTENT ANALYSIS DISPLAY
    # ========================================================

    st.divider()

    st.subheader(
        "📝 Content Analysis Agent"
    )


    col1, col2, col3 = st.columns(3)


    with col1:

        st.write(
            "**Urgency**"
        )

        if content_result.get(
            "urgency_detected",
            False
        ):

            st.error(
                "🚨 Detected"
            )

        else:

            st.success(
                "✅ Not detected"
            )


    with col2:

        st.write(
            "**Credential Request**"
        )

        if content_result.get(
            "credential_request_detected",
            False
        ):

            st.error(
                "🚨 Detected"
            )

        else:

            st.success(
                "✅ Not detected"
            )


    with col3:

        st.write(
            "**Threat Language**"
        )

        if content_result.get(
            "threat_detected",
            False
        ):

            st.error(
                "🚨 Detected"
            )

        else:

            st.success(
                "✅ Not detected"
            )


    if content_result.get(
        "verification_request_detected",
        False
    ):

        st.warning(
            "⚠️ Account or identity verification request detected."
        )


    if content_result.get(
        "financial_request_detected",
        False
    ):

        st.warning(
            "💰 Financial request detected."
        )


    if "risk_score" in content_result:

        st.metric(
            "Content Risk Score",
            f'{content_result["risk_score"]}/100'
        )


    suspicious_phrases = content_result.get(
        "suspicious_indicators",
        []
    )


    if suspicious_phrases:

        st.write(
            "**Suspicious Phrases / Indicators**"
        )

        for phrase in suspicious_phrases:

            st.warning(
                f"⚠️ {phrase}"
            )


    # ========================================================
    # ATTACHMENT ANALYSIS DISPLAY
    # ========================================================

    st.divider()

    st.subheader(
        "📎 Attachment Analysis Agent"
    )


    if attachment_result:

        st.json(
            attachment_result
        )

    else:

        st.success(
            "No attachments detected."
        )


    # ========================================================
    # PILLAR 2 — DECISION
    # ========================================================

    st.divider()

    st.header(
        "🧠 Pillar 2 — Decision"
    )


    try:

        decision_agent = DecisionAgent()

        decision_result = decision_agent.decide(
            sender_result,
            url_results,
            content_result,
            attachment_result
        )

    except Exception as e:

        st.error(
            f"❌ Decision Agent failed: {e}"
        )

        st.stop()


    st.subheader(
        "🧠 Decision Agent"
    )


    st.write(
        "The Decision Agent combines evidence from all "
        "analysis agents and determines the overall phishing risk."
    )


    # ========================================================
    # DECISION OBJECT
    # ========================================================

    if isinstance(
        decision_result,
        dict
    ):

        # ----------------------------------------------------
        # Risk score
        # ----------------------------------------------------

        risk_score = decision_result.get(
            "overall_risk_score",
            decision_result.get(
                "risk_score",
                0
            )
        )


        risk_level = decision_result.get(
            "risk_level",
            "UNKNOWN"
        )


        confidence = decision_result.get(
            "confidence",
            "UNKNOWN"
        )


        classification = decision_result.get(
            "classification",
            decision_result.get(
                "final_classification",
                "UNKNOWN"
            )
        )


        recommended_action = decision_result.get(
            "recommended_action",
            decision_result.get(
                "action",
                "REVIEW"
            )
        )


        # ----------------------------------------------------
        # Component scores
        # ----------------------------------------------------

        st.write(
            "**Decision Result**"
        )

        st.json(
            decision_result
        )


        # ----------------------------------------------------
        # Main decision metrics
        # ----------------------------------------------------

        col1, col2, col3, col4 = st.columns(4)


        with col1:

            st.metric(
                "Overall Risk",
                f"{risk_score}/100"
            )


        with col2:

            st.metric(
                "Risk Level",
                risk_level
            )


        with col3:

            st.metric(
                "Confidence",
                confidence
            )


        with col4:

            st.metric(
                "Classification",
                classification
            )


        # ----------------------------------------------------
        # Recommended action
        # ----------------------------------------------------

        st.subheader(
            "🚨 Recommended Action"
        )

        st.warning(
            recommended_action
        )


    # ========================================================
    # PILLAR 3 — ACTION
    # ========================================================

    st.divider()

    st.header(
        "⚡ Pillar 3 — Action"
    )


    st.write(
        "The Action Agent executes the response recommended "
        "by the Decision Agent."
    )


    try:

        action_agent = ActionAgent()

        action_result = action_agent.act(
            temp_file_path,
            result,
            decision_result
        )

    except Exception as e:

        st.error(
            f"❌ Action Agent failed: {e}"
        )

        st.stop()


    st.subheader(
        "⚡ Action Agent"
    )


    if isinstance(
        action_result,
        dict
    ):

        st.json(
            action_result
        )

    else:

        st.write(
            action_result
        )


    # ========================================================
    # ORIGINAL EMAIL BODY
    # ========================================================

    st.divider()

    st.subheader(
        "📝 Original Email Body"
    )

    st.text(
        result.get(
            "body",
            ""
        )
    )


    # ========================================================
    # EMAIL HEADERS
    # ========================================================

    st.divider()

    st.subheader(
        "📨 Email Authentication Headers"
    )

    st.json(
        result.get(
            "headers",
            {}
        )
    )


    # ========================================================
    # STRUCTURED SIGNAL OBJECT
    # ========================================================

    st.divider()

    st.subheader(
        "🔍 Structured Signal Object"
    )

    st.json(
        result
    )


    # ========================================================
    # AGENT STATUS
    # ========================================================

    st.divider()

    st.subheader(
        "🤖 Agent Status"
    )

    st.success(
        "✅ Gmail Agent completed"
    )

    st.success(
        "✅ Email Parser Agent completed"
    )

    st.success(
        "✅ Sender Analysis Agent completed"
    )

    st.success(
        "✅ URL Analysis Agent completed"
    )

    st.success(
        "✅ Content Analysis Agent completed"
    )

    st.success(
        "✅ Attachment Analysis Agent completed"
    )

    st.success(
        "✅ Decision Agent completed"
    )

    st.success(
        "✅ Action Agent completed"
    )


    # ========================================================
    # CLEAN TEMPORARY FILE
    # ========================================================

    try:

        if os.path.exists(
            temp_file_path
        ):

            os.remove(
                temp_file_path
            )

    except Exception:

        pass
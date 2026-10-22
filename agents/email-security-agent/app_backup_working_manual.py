import os
import tempfile
from datetime import datetime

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

st.caption(
    "Perception → Reasoning → Action"
)

st.divider()


# ============================================================
# CONNECT TO GMAIL
# ============================================================

try:

    gmail_agent = GmailAgent()

    profile = (
        gmail_agent.service.users()
        .getProfile(userId="me")
        .execute()
    )

    connected_email = profile.get(
        "emailAddress",
        "Unknown"
    )

    st.success(
        f"✅ Gmail connected: {connected_email}"
    )

except Exception as e:

    st.error(
        f"❌ Gmail connection failed: {e}"
    )

    st.stop()


# ============================================================
# GMAIL INBOX
# ============================================================

st.header("📧 Gmail Inbox")

st.write(
    "Select an email from your Gmail Inbox to analyze."
)


# ============================================================
# REFRESH BUTTON
# ============================================================

if st.button(
    "🔄 Refresh Gmail Inbox"
):

    st.rerun()


# ============================================================
# GET EMAILS
# ============================================================

try:

    emails = gmail_agent.get_recent_emails(
        20
    )

except Exception as e:

    st.error(
        f"Could not retrieve Gmail emails: {e}"
    )

    emails = []


# ============================================================
# EMAIL SELECTION
# ============================================================

if not emails:

    st.warning(
        "No emails found in Gmail Inbox."
    )

    st.stop()


email_options = []

email_map = {}


for email in emails:

    message_id = email.get(
        "message_id",
        ""
    )

    sender = email.get(
        "sender",
        "Unknown sender"
    )

    subject = email.get(
        "subject",
        "(No subject)"
    )


    display_text = (
        f"{subject}  |  {sender}"
    )


    email_options.append(
        display_text
    )


    email_map[
        display_text
    ] = email


selected_email_text = st.selectbox(
    "Select email to analyze",
    email_options
)


selected_email = email_map[
    selected_email_text
]


# ============================================================
# SELECTED EMAIL INFORMATION
# ============================================================

st.subheader(
    "📨 Selected Email"
)


email_col1, email_col2 = st.columns(
    2
)


with email_col1:

    st.write(
        "**From:**",
        selected_email.get(
            "sender",
            ""
        )
    )

    st.write(
        "**To:**",
        selected_email.get(
            "receiver",
            ""
        )
    )


with email_col2:

    st.write(
        "**Subject:**",
        selected_email.get(
            "subject",
            ""
        )
    )

    st.write(
        "**Message ID:**",
        selected_email.get(
            "message_id",
            ""
        )
    )


st.divider()


# ============================================================
# ANALYZE BUTTON
# ============================================================

analyze_button = st.button(
    "🔍 Analyze Selected Email",
    type="primary",
    use_container_width=True
)


# ============================================================
# ANALYSIS
# ============================================================

if analyze_button:

    temp_file_path = None

    execution_start = datetime.now()


    # ========================================================
    # CREATE TEMPORARY EMAIL FILE
    # ========================================================

    try:

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".eml"
        ) as temp_file:

            temp_file_path = (
                temp_file.name
            )


        gmail_agent.save_email_as_eml(
            selected_email[
                "message_id"
            ],
            temp_file_path
        )


    except Exception as e:

        st.error(
            f"Could not download Gmail email: {e}"
        )

        st.stop()


    # ========================================================
    # INITIALIZE AGENTS
    # ========================================================

    try:

        parser_agent = EmailParserAgent()

        sender_agent = SenderAnalysisAgent()

        url_agent = URLAnalysisAgent()

        content_agent = ContentAnalysisAgent()

        attachment_agent = (
            AttachmentAnalysisAgent()
        )

        decision_agent = DecisionAgent()

        action_agent = ActionAgent()


    except Exception as e:

        st.error(
            f"Could not initialize agents: {e}"
        )

        st.stop()


    # ========================================================
    # PILLAR 1
    # PERCEPTION
    # ========================================================

    st.header(
        "🔍 PILLAR 1 — PERCEPTION"
    )

    st.info(
        "The Perception Agents collect security signals "
        "from the email."
    )


    # ========================================================
    # EMAIL PARSER
    # ========================================================

    with st.spinner(
        "📄 Email Parser Agent analyzing..."
    ):

        try:

            parsed_result = (
                parser_agent.parse_email(
                    temp_file_path
                )
            )

        except Exception as e:

            st.error(
                f"Email Parser failed: {e}"
            )

            st.stop()


    st.success(
        "✅ Email Parser completed"
    )


    # ========================================================
    # COMBINE EMAIL INFORMATION
    # ========================================================

    result = dict(
        parsed_result
    )


    result[
        "message_id"
    ] = selected_email.get(
        "message_id"
    )


    result[
        "thread_id"
    ] = selected_email.get(
        "thread_id"
    )


    result[
        "sender"
    ] = selected_email.get(
        "sender",
        result.get(
            "sender",
            ""
        )
    )


    result[
        "receiver"
    ] = selected_email.get(
        "receiver",
        result.get(
            "receiver",
            ""
        )
    )


    result[
        "subject"
    ] = selected_email.get(
        "subject",
        result.get(
            "subject",
            ""
        )
    )


    result[
        "body"
    ] = selected_email.get(
        "body",
        result.get(
            "body",
            ""
        )
    )


    # ========================================================
    # SENDER ANALYSIS
    # ========================================================

    with st.spinner(
        "👤 Sender Analysis Agent analyzing..."
    ):

        try:

            sender_result = (
                sender_agent.analyze(
                    result.get(
                        "sender",
                        ""
                    )
                )
            )

        except Exception as e:

            st.error(
                f"Sender Analysis failed: {e}"
            )

            st.stop()


    st.success(
        "✅ Sender Analysis completed"
    )


    # ========================================================
    # URL ANALYSIS
    # ========================================================

    with st.spinner(
        "🔗 URL Analysis Agent analyzing..."
    ):

        try:

            url_results = (
                url_agent.analyze(
                    result.get(
                        "urls",
                        []
                    )
                )
            )

        except Exception as e:

            st.error(
                f"URL Analysis failed: {e}"
            )

            st.stop()


    st.success(
        "✅ URL Analysis completed"
    )


    # ========================================================
    # CONTENT ANALYSIS
    # ========================================================

    with st.spinner(
        "📝 Content Analysis Agent analyzing..."
    ):

        try:

            content_result = (
                content_agent.analyze(
                    result.get(
                        "body",
                        ""
                    ),
                    result.get(
                        "subject",
                        ""
                    )
                )
            )

        except Exception as e:

            st.error(
                f"Content Analysis failed: {e}"
            )

            st.stop()


    st.success(
        "✅ Content Analysis completed"
    )


    # ========================================================
    # ATTACHMENT ANALYSIS
    # ========================================================

    with st.spinner(
        "📎 Attachment Analysis Agent analyzing..."
    ):

        try:

            attachment_result = (
                attachment_agent.analyze(
                    result.get(
                        "attachments",
                        []
                    )
                )
            )

        except Exception as e:

            st.error(
                f"Attachment Analysis failed: {e}"
            )

            st.stop()


    st.success(
        "✅ Attachment Analysis completed"
    )


    # ========================================================
    # PERCEPTION RESULTS
    # ========================================================

    with st.expander(
        "🔎 View Perception Agent Results"
    ):

        st.subheader(
            "Sender Analysis"
        )

        st.json(
            sender_result
        )


        st.subheader(
            "URL Analysis"
        )

        st.json(
            url_results
        )


        st.subheader(
            "Content Analysis"
        )

        st.json(
            content_result
        )


        st.subheader(
            "Attachment Analysis"
        )

        st.json(
            attachment_result
        )


    # ========================================================
    # PILLAR 2
    # REASONING
    # ========================================================

    st.divider()

    st.header(
        "🧠 PILLAR 2 — REASONING"
    )

    st.info(
        "The Decision Agent combines the signals and "
        "calculates the final phishing risk."
    )


    with st.spinner(
        "🧠 Decision Agent making security decision..."
    ):

        try:

            decision_result = (
                decision_agent.decide(
                    sender_result,
                    url_results,
                    content_result,
                    attachment_result
                )
            )

        except Exception as e:

            st.error(
                f"Decision Agent failed: {e}"
            )

            st.stop()


    # ========================================================
    # DECISION VALUES
    # ========================================================

    risk_score = decision_result.get(
        "risk_score",
        0
    )


    risk_level = decision_result.get(
        "risk_level",
        "UNKNOWN"
    )


    decision = decision_result.get(
        "decision",
        "UNKNOWN"
    )


    confidence = decision_result.get(
        "confidence",
        "UNKNOWN"
    )


    recommended_action = (
        decision_result.get(
            "recommended_action",
            "ALLOW"
        )
    )


    critical_indicators = (
        decision_result.get(
            "critical_indicators",
            0
        )
    )


    # ========================================================
    # DECISION DISPLAY
    # ========================================================

    st.success(
        "✅ Decision Agent completed"
    )


    st.subheader(
        "🎯 Decision Result"
    )


    col1, col2, col3, col4 = st.columns(
        4
    )


    with col1:

        st.metric(
            "Risk Score",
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
            "Critical Indicators",
            critical_indicators
        )


    # ========================================================
    # CLASSIFICATION
    # ========================================================

    if decision in [
        "PHISHING",
        "LIKELY PHISHING"
    ]:

        st.error(
            f"🚨 CLASSIFICATION: {decision}"
        )

    elif decision == "SUSPICIOUS":

        st.warning(
            f"⚠️ CLASSIFICATION: {decision}"
        )

    else:

        st.success(
            f"✅ CLASSIFICATION: {decision}"
        )


    st.write(
        "**Recommended Action:**",
        recommended_action
    )


    # ========================================================
    # COMPONENT SCORES
    # ========================================================

    component_scores = (
        decision_result.get(
            "component_scores",
            {}
        )
    )


    if component_scores:

        st.subheader(
            "📊 Component Risk Scores"
        )


        score_col1, score_col2, score_col3, score_col4 = (
            st.columns(4)
        )


        with score_col1:

            st.metric(
                "Sender",
                component_scores.get(
                    "sender",
                    0
                )
            )


        with score_col2:

            st.metric(
                "URL",
                component_scores.get(
                    "url",
                    0
                )
            )


        with score_col3:

            st.metric(
                "Content",
                component_scores.get(
                    "content",
                    0
                )
            )


        with score_col4:

            st.metric(
                "Attachment",
                component_scores.get(
                    "attachment",
                    0
                )
            )


    # ========================================================
    # REASONS
    # ========================================================

    reasons = decision_result.get(
        "reasons",
        []
    )


    if reasons:

        st.subheader(
            "🔍 Why Was This Email Flagged?"
        )


        for reason in reasons:

            st.write(
                f"• {reason}"
            )


    # ========================================================
    # PILLAR 3
    # ACTION
    # ========================================================

    st.divider()

    st.header(
        "⚡ PILLAR 3 — ACTION"
    )


    st.info(
        "The Action Agent executes the response recommended "
        "by the Decision Agent."
    )


    # ========================================================
    # EXECUTE ACTION
    # ========================================================

    execution_time = datetime.now()


    with st.spinner(
        "⚡ Action Agent executing response..."
    ):

        try:

            action_result = (
                action_agent.act(
                    temp_file_path,
                    result,
                    decision_result
                )
            )

        except Exception as e:

            st.error(
                f"Action Agent failed: {e}"
            )

            action_result = {
                "status": "FAILED",
                "actions_taken": [],
                "notification_created": False,
                "quarantine_created": False,
                "incident_report_created": False,
                "error": str(e)
            }


    # ========================================================
    # ACTION STATUS
    # ========================================================

    action_status = action_result.get(
        "status",
        "UNKNOWN"
    )


    gmail_success = (
        action_result.get(
            "gmail_quarantine",
            False
        )
    )


    # ========================================================
    # SUCCESS / FAILURE
    # ========================================================

    if (
        recommended_action == "QUARANTINE"
        and gmail_success
    ):

        st.success(
            "🟢 ACTION EXECUTED SUCCESSFULLY"
        )

    elif action_status == "COMPLETED":

        st.success(
            "🟢 ACTION EXECUTED SUCCESSFULLY"
        )

    elif action_status == "FAILED":

        st.error(
            "🔴 ACTION EXECUTION FAILED"
        )

    else:

        st.warning(
            f"⚠️ ACTION STATUS: {action_status}"
        )


    # ========================================================
    # ACTION SUMMARY
    # ========================================================

    st.subheader(
        "⚡ Action Execution Summary"
    )


    action_col1, action_col2 = st.columns(
        2
    )


    with action_col1:

        st.write(
            "**Decision**"
        )

        if decision in [
            "PHISHING",
            "LIKELY PHISHING"
        ]:

            st.error(
                decision
            )

        elif decision == "SUSPICIOUS":

            st.warning(
                decision
            )

        else:

            st.success(
                decision
            )


    with action_col2:

        st.write(
            "**Recommended Action**"
        )


        if recommended_action == "QUARANTINE":

            st.warning(
                "🔒 QUARANTINE"
            )

        elif recommended_action == "WARN USER":

            st.warning(
                "⚠️ WARN USER"
            )

        else:

            st.success(
                "✅ ALLOW"
            )


    # ========================================================
    # GMAIL ACTION
    # ========================================================

    if gmail_success:

        st.divider()

        st.subheader(
            "📧 Gmail Action"
        )


        gmail_col1, gmail_col2, gmail_col3 = st.columns(
            3
        )


        with gmail_col1:

            st.success(
                "✅ Gmail Action Successful"
            )


        with gmail_col2:

            st.write(
                "**Label**"
            )

            st.code(
                action_result.get(
                    "gmail_quarantine_label",
                    "PHISHING QUARANTINE"
                )
            )


        with gmail_col3:

            st.write(
                "**Inbox**"
            )

            st.error(
                "REMOVED"
            )


        st.success(
            "🔒 Suspicious email moved to "
            "PHISHING QUARANTINE in Gmail."
        )


    # ========================================================
    # ACTIONS TAKEN
    # ========================================================

    st.subheader(
        "🚨 Actions Taken"
    )


    actions_taken = action_result.get(
        "actions_taken",
        []
    )


    if actions_taken:

        for action in actions_taken:

            action_text = str(
                action
            )


            if (
                "quarantine" in
                action_text.lower()
            ):

                st.success(
                    f"🔒 {action_text}"
                )

            elif (
                "notification" in
                action_text.lower()
            ):

                st.info(
                    f"🔔 {action_text}"
                )

            elif (
                "incident" in
                action_text.lower()
            ):

                st.info(
                    f"📋 {action_text}"
                )

            else:

                st.write(
                    f"• {action_text}"
                )

    else:

        st.write(
            "No additional actions recorded."
        )


    # ========================================================
    # ACTION FLAGS
    # ========================================================

    st.subheader(
        "📋 Action Status"
    )


    flag_col1, flag_col2, flag_col3 = st.columns(
        3
    )


    with flag_col1:

        if action_result.get(
            "quarantine_created",
            False
        ):

            st.success(
                "🔒 Quarantine created"
            )

        else:

            st.write(
                "Quarantine: Not created"
            )


    with flag_col2:

        if action_result.get(
            "notification_created",
            False
        ):

            st.success(
                "🔔 Security notification created"
            )

        else:

            st.write(
                "Notification: Not created"
            )


    with flag_col3:

        if action_result.get(
            "incident_report_created",
            False
        ):

            st.success(
                "📋 Incident report created"
            )

        else:

            st.write(
                "Incident report: Not created"
            )


    # ========================================================
    # EXECUTION TIME
    # ========================================================

    st.divider()

    st.subheader(
        "⏱️ Execution Information"
    )


    st.write(
        "**Execution Time:**",
        execution_time.strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    )


    st.write(
        "**Gmail Account:**",
        connected_email
    )


    st.write(
        "**Gmail Message ID:**",
        selected_email.get(
            "message_id",
            ""
        )
    )


    # ========================================================
    # VIEW ACTION EXECUTION LOG
    # ========================================================

    with st.expander(
        "🔍 View Action Execution Log"
    ):

        st.json(
            action_result
        )


    # ========================================================
    # VIEW COMPLETE DECISION
    # ========================================================

    with st.expander(
        "🧠 View Complete Decision Object"
    ):

        st.json(
            decision_result
        )


    # ========================================================
    # ORIGINAL EMAIL
    # ========================================================

    st.divider()

    st.header(
        "📨 Original Email"
    )


    st.write(
        "**From:**",
        result.get(
            "sender",
            ""
        )
    )


    st.write(
        "**To:**",
        result.get(
            "receiver",
            ""
        )
    )


    st.write(
        "**Subject:**",
        result.get(
            "subject",
            ""
        )
    )


    st.subheader(
        "Email Body"
    )


    st.text_area(
        "Original email content",
        result.get(
            "body",
            ""
        ),
        height=300
    )


    # ========================================================
    # CLEANUP
    # ========================================================

    if (
        temp_file_path
        and os.path.exists(
            temp_file_path
        )
    ):

        try:

            os.remove(
                temp_file_path
            )

        except Exception:

            pass
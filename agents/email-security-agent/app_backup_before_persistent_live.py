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

tab_manual, tab_live = st.tabs(["📧 Manual Analyzer", "📡 Live Monitoring"])

with tab_manual:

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

        # ========================================================
        # ACTION EXECUTION DASHBOARD
        # ========================================================

        if isinstance(
            action_result,
            dict
        ):

            # ----------------------------------------------------
            # OVERALL ACTION STATUS
            # ----------------------------------------------------

            if action_result.get(
                "status"
            ) == "COMPLETED":

                st.success(
                    "🟢 ACTION EXECUTED SUCCESSFULLY"
                )

            else:

                st.error(
                    "🔴 ACTION EXECUTION FAILED"
                )


            # ----------------------------------------------------
            # DECISION + RECOMMENDED ACTION
            # ----------------------------------------------------

            col1, col2 = st.columns(2)


            with col1:

                st.write(
                    "### Decision"
                )

                st.info(
                    action_result.get(
                        "decision",
                        "UNKNOWN"
                    )
                )


            with col2:

                st.write(
                    "### Recommended Action"
                )

                recommended_action = action_result.get(
                    "recommended_action",
                    "UNKNOWN"
                )


                if recommended_action == "QUARANTINE":

                    st.error(
                        f"🔒 {recommended_action}"
                    )

                elif recommended_action == "WARN USER":

                    st.warning(
                        f"⚠️ {recommended_action}"
                    )

                else:

                    st.success(
                        f"✅ {recommended_action}"
                    )


            st.divider()


            # ----------------------------------------------------
            # ACTIONS TAKEN
            # ----------------------------------------------------

            st.write(
                "## 🚨 Actions Taken"
            )


            # ----------------------------------------------------
            # QUARANTINE
            # ----------------------------------------------------

            quarantine_created = action_result.get(
                "quarantine_created",
                False
            )


            if quarantine_created:

                st.success(
                    "🔒 Email quarantined successfully"
                )

                st.write(
                    "The suspicious email was copied "
                    "to the quarantine area."
                )

            elif recommended_action == "QUARANTINE":

                st.error(
                    "❌ Email quarantine failed"
                )

            else:

                st.info(
                    "ℹ️ Quarantine was not required."
                )


            # ----------------------------------------------------
            # SECURITY NOTIFICATION
            # ----------------------------------------------------

            notification_created = action_result.get(
                "notification_created",
                False
            )


            if notification_created:

                st.success(
                    "🔔 Security notification created"
                )

                st.write(
                    "A security alert was generated "
                    "for the suspicious email."
                )

            else:

                st.info(
                    "ℹ️ No security notification was required."
                )


            # ----------------------------------------------------
            # INCIDENT REPORT
            # ----------------------------------------------------

            incident_created = action_result.get(
                "incident_report_created",
                False
            )


            if incident_created:

                st.success(
                    "📋 Incident report created"
                )

                st.write(
                    "Incident report generated successfully."
                )

            else:

                st.info(
                    "ℹ️ Incident report was not created."
                )


            st.divider()


            # ----------------------------------------------------
            # EXECUTION TIME
            # ----------------------------------------------------

            st.write(
                "### ⏱️ Execution Time"
            )

            st.code(
                action_result.get(
                    "timestamp",
                    "Unknown"
                )
            )


            # ----------------------------------------------------
            # ACTION EXECUTION LOG
            # ----------------------------------------------------

            with st.expander(
                "🔍 View Action Execution Log"
            ):

                actions = action_result.get(
                    "actions_taken",
                    []
                )


                if actions:

                    for action in actions:

                        st.write(
                            f"✅ {action}"
                        )

                else:

                    st.write(
                        "No actions were recorded."
                    )


            # ----------------------------------------------------
            # RAW ACTION OBJECT
            # ----------------------------------------------------

            with st.expander(
                "🔍 View Action Object"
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

with tab_live:

    # ========================================================
    # LIVE GMAIL MONITORING
    # ========================================================

    st.header("📡 Live Gmail Monitoring")

    st.write(
        "Automatically monitor Gmail for new emails and run the "
        "same phishing detection pipeline used by the Manual Analyzer."
    )

    st.divider()

    MONITOR_INTERVAL = "20s"

    # --------------------------------------------------------
    # Session state
    # --------------------------------------------------------

    if "live_monitoring" not in st.session_state:
        st.session_state.live_monitoring = False

    if "live_seen_messages" not in st.session_state:
        st.session_state.live_seen_messages = set()

    if "live_last_scan" not in st.session_state:
        st.session_state.live_last_scan = None

    if "live_emails_checked" not in st.session_state:
        st.session_state.live_emails_checked = 0

    if "live_threats" not in st.session_state:
        st.session_state.live_threats = 0

    if "live_quarantined" not in st.session_state:
        st.session_state.live_quarantined = 0

    if "live_history" not in st.session_state:
        st.session_state.live_history = []

    if "live_last_error" not in st.session_state:
        st.session_state.live_last_error = None


    @st.fragment(run_every=MONITOR_INTERVAL)
    def live_monitor_fragment():

        from datetime import datetime

        # ----------------------------------------------------
        # Connect Gmail
        # ----------------------------------------------------

        try:

            live_gmail = GmailAgent()

            profile = (
                live_gmail.service.users()
                .getProfile(userId="me")
                .execute()
            )

            gmail_address = profile.get(
                "emailAddress",
                "Unknown"
            )

        except Exception as e:

            st.error(
                f"❌ Gmail connection failed: {e}"
            )

            return


        # ----------------------------------------------------
        # Controls
        # ----------------------------------------------------

        start_col, stop_col = st.columns(2)

        with start_col:

            if st.button(
                "▶️ Start Monitoring",
                type="primary",
                use_container_width=True,
                key="live_start_button"
            ):

                try:

                    # Establish a baseline. Existing emails are
                    # not treated as new when monitoring starts.
                    current_emails = (
                        live_gmail.get_monitor_emails(50)
                    )

                    st.session_state.live_seen_messages = {
                        email.get("message_id")
                        for email in current_emails
                        if email.get("message_id")
                    }

                    st.session_state.live_last_error = None

                except Exception as e:

                    st.session_state.live_last_error = str(e)

                    st.error(
                        f"❌ Could not initialize monitoring: {e}"
                    )

                    return

                st.session_state.live_monitoring = True

                st.success(
                    "🟢 Monitoring started. "
                    "New Gmail emails will be checked automatically."
                )


        with stop_col:

            if st.button(
                "⏹️ Stop Monitoring",
                use_container_width=True,
                key="live_stop_button"
            ):

                st.session_state.live_monitoring = False

                st.info(
                    "⏹️ Monitoring stopped."
                )


        st.divider()


        # ----------------------------------------------------
        # Status
        # ----------------------------------------------------

        if st.session_state.live_monitoring:

            st.success(
                "🟢 MONITORING ACTIVE"
            )

        else:

            st.warning(
                "⏸️ MONITORING STOPPED"
            )


        # ----------------------------------------------------
        # Dashboard metrics
        # ----------------------------------------------------

        c1, c2, c3, c4 = st.columns(4)

        with c1:

            st.metric(
                "Gmail",
                gmail_address
            )

        with c2:

            st.metric(
                "Scan Interval",
                "20 sec"
            )

        with c3:

            st.metric(
                "Threats Detected",
                st.session_state.live_threats
            )

        with c4:

            st.metric(
                "Quarantined",
                st.session_state.live_quarantined
            )


        if st.session_state.live_last_scan:

            st.caption(
                "Last scan: "
                + st.session_state.live_last_scan
            )

        else:

            st.caption(
                "Last scan: Not started"
            )


        if st.session_state.live_last_error:

            st.warning(
                "Last monitor error: "
                + st.session_state.live_last_error
            )


        # ----------------------------------------------------
        # Do not scan until Start Monitoring is clicked.
        # ----------------------------------------------------

        if not st.session_state.live_monitoring:

            st.info(
                "Click **▶️ Start Monitoring** to begin "
                "automatic Gmail monitoring."
            )

            return


        # ====================================================
        # ONE GMAIL SCAN
        #
        # The fragment itself is automatically rerun by
        # Streamlit every 20 seconds. There is deliberately
        # NO time.sleep() and NO st.rerun() here.
        # ====================================================

        try:

            monitored_emails = (
                live_gmail.get_monitor_emails(50)
            )

            st.session_state.live_last_scan = (
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                )
            )

            st.session_state.live_last_error = None

            st.session_state.live_emails_checked += len(
                monitored_emails
            )


            new_emails = []

            for email in monitored_emails:

                message_id = email.get(
                    "message_id"
                )

                if not message_id:

                    continue

                if (
                    message_id
                    not in
                    st.session_state.live_seen_messages
                ):

                    new_emails.append(
                        email
                    )


            if not new_emails:

                st.info(
                    "🔎 No new emails detected."
                )


            else:

                st.success(
                    f"📨 {len(new_emails)} new email(s) detected."
                )


            # =================================================
            # PROCESS NEW EMAILS
            # =================================================

            for email in new_emails:

                message_id = email.get(
                    "message_id"
                )

                # Mark before processing to prevent the same
                # email being processed twice on the next
                # automatic fragment run.
                st.session_state.live_seen_messages.add(
                    message_id
                )


                st.divider()

                st.subheader(
                    "🚨 NEW EMAIL DETECTED"
                )


                st.write(
                    "**Message ID:** "
                    + str(message_id)
                )

                st.write(
                    "**From:** "
                    + str(
                        email.get(
                            "sender",
                            ""
                        )
                    )
                )

                st.write(
                    "**Receiver:** "
                    + str(
                        email.get(
                            "receiver",
                            ""
                        )
                    )
                )

                st.write(
                    "**Subject:** "
                    + str(
                        email.get(
                            "subject",
                            ""
                        )
                    )
                )

                st.write(
                    "**Gmail Location:** "
                    + str(
                        email.get(
                            "gmail_location",
                            "UNKNOWN"
                        )
                    )
                )


                temp_file_path = None


                try:

                    # =========================================
                    # 1. DOWNLOAD EMAIL
                    # =========================================

                    with tempfile.NamedTemporaryFile(
                        delete=False,
                        suffix=".eml"
                    ) as temp_file:

                        temp_file_path = temp_file.name


                    live_gmail.save_email_as_eml(
                        message_id,
                        temp_file_path
                    )


                    st.success(
                        "📧 Gmail email downloaded."
                    )


                    # =========================================
                    # 2. PARSER
                    # =========================================

                    parser = EmailParserAgent()

                    result = parser.parse_email(
                        temp_file_path
                    )


                    # Preserve Gmail metadata.
                    result["message_id"] = message_id

                    result["thread_id"] = (
                        email.get("thread_id")
                    )

                    result["sender"] = email.get(
                        "sender",
                        result.get(
                            "sender",
                            ""
                        )
                    )

                    result["receiver"] = email.get(
                        "receiver",
                        result.get(
                            "receiver",
                            ""
                        )
                    )

                    result["subject"] = email.get(
                        "subject",
                        result.get(
                            "subject",
                            ""
                        )
                    )

                    result["body"] = email.get(
                        "body",
                        result.get(
                            "body",
                            ""
                        )
                    )


                    # =========================================
                    # 3. SENDER ANALYSIS
                    # =========================================

                    sender_agent = (
                        SenderAnalysisAgent()
                    )

                    sender_result = (
                        sender_agent.analyze(
                            result.get(
                                "sender",
                                ""
                            )
                        )
                    )


                    # =========================================
                    # 4. URL ANALYSIS
                    # =========================================

                    url_agent = (
                        URLAnalysisAgent()
                    )

                    url_results = (
                        url_agent.analyze(
                            result.get(
                                "urls",
                                []
                            )
                        )
                    )


                    # =========================================
                    # 5. CONTENT ANALYSIS
                    # =========================================

                    content_agent = (
                        ContentAnalysisAgent()
                    )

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


                    # =========================================
                    # 6. ATTACHMENT ANALYSIS
                    # =========================================

                    attachment_agent = (
                        AttachmentAnalysisAgent()
                    )

                    attachment_result = (
                        attachment_agent.analyze(
                            result.get(
                                "attachments",
                                []
                            )
                        )
                    )


                    # =========================================
                    # 7. DECISION AGENT
                    # =========================================

                    decision_agent = (
                        DecisionAgent()
                    )

                    decision_result = (
                        decision_agent.decide(
                            sender_result,
                            url_results,
                            content_result,
                            attachment_result
                        )
                    )


                    risk_score = decision_result.get(
                        "risk_score",
                        decision_result.get(
                            "overall_risk_score",
                            0
                        )
                    )

                    risk_level = decision_result.get(
                        "risk_level",
                        "UNKNOWN"
                    )

                    decision = decision_result.get(
                        "decision",
                        decision_result.get(
                            "classification",
                            "UNKNOWN"
                        )
                    )

                    confidence = decision_result.get(
                        "confidence",
                        "UNKNOWN"
                    )

                    recommended_action = (
                        decision_result.get(
                            "recommended_action",
                            "REVIEW"
                        )
                    )


                    # =========================================
                    # DECISION DISPLAY
                    # =========================================

                    st.subheader(
                        "🧠 Decision Result"
                    )


                    m1, m2, m3, m4 = st.columns(4)


                    with m1:

                        st.metric(
                            "Risk Score",
                            f"{risk_score}/100"
                        )


                    with m2:

                        st.metric(
                            "Risk Level",
                            risk_level
                        )


                    with m3:

                        st.metric(
                            "Classification",
                            decision
                        )


                    with m4:

                        st.metric(
                            "Action",
                            recommended_action
                        )


                    if decision in [
                        "PHISHING",
                        "LIKELY PHISHING"
                    ]:

                        st.error(
                            f"🚨 {decision}"
                        )

                        st.session_state.live_threats += 1

                    elif decision == "SUSPICIOUS":

                        st.warning(
                            "⚠️ SUSPICIOUS"
                        )

                        st.session_state.live_threats += 1

                    else:

                        st.success(
                            f"✅ {decision}"
                        )


                    st.write(
                        f"**Confidence:** {confidence}"
                    )


                    reasons = decision_result.get(
                        "reasons",
                        []
                    )

                    if reasons:

                        with st.expander(
                            "🔎 Decision Reasoning"
                        ):

                            for reason in reasons:

                                st.write(
                                    f"- {reason}"
                                )


                    # =========================================
                    # 8. ACTION AGENT
                    # =========================================

                    st.subheader(
                        "⚡ Action Agent"
                    )

                    action_agent = ActionAgent()

                    action_result = (
                        action_agent.act(
                            temp_file_path,
                            result,
                            decision_result
                        )
                    )


                    # -----------------------------------------
                    # Display real Action Agent result.
                    # The ActionAgent is the component that
                    # performs the already-tested Gmail action.
                    # -----------------------------------------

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


                    # -----------------------------------------
                    # Detect successful quarantine from the
                    # ActionAgent result without duplicating
                    # the Gmail modification.
                    # -----------------------------------------

                    action_text = str(
                        action_result
                    ).upper()

                    quarantine_success = (
                        recommended_action == "QUARANTINE"
                        and (
                            "GMAIL ACTION: SUCCESS"
                            in action_text
                            or
                            "EMAIL QUARANTINED"
                            in action_text
                            or
                            (
                                isinstance(
                                    action_result,
                                    dict
                                )
                                and action_result.get(
                                    "status",
                                    ""
                                ).upper()
                                == "COMPLETED"
                            )
                        )
                    )


                    if quarantine_success:

                        st.success(
                            "🟢 ACTION EXECUTED SUCCESSFULLY"
                        )

                        st.success(
                            "🔒 PHISHING QUARANTINE"
                        )

                        st.success(
                            "📥 Gmail Inbox: REMOVED"
                        )

                        # Increment only once for this new email.
                        st.session_state.live_quarantined += 1


                    elif recommended_action == "QUARANTINE":

                        st.warning(
                            "⚠️ Quarantine was recommended, "
                            "but the Action Agent did not report "
                            "a confirmed Gmail success."
                        )


                    # =========================================
                    # SAVE HISTORY
                    # =========================================

                    st.session_state.live_history.insert(
                        0,
                        {
                            "time":
                                datetime.now().strftime(
                                    "%H:%M:%S"
                                ),

                            "message_id":
                                message_id,

                            "sender":
                                email.get(
                                    "sender",
                                    ""
                                ),

                            "subject":
                                email.get(
                                    "subject",
                                    ""
                                ),

                            "location":
                                email.get(
                                    "gmail_location",
                                    "UNKNOWN"
                                ),

                            "risk_score":
                                risk_score,

                            "risk_level":
                                risk_level,

                            "decision":
                                decision,

                            "action":
                                recommended_action
                        }
                    )


                except Exception as e:

                    st.error(
                        "❌ Live analysis failed: "
                        + str(e)
                    )

                    st.session_state.live_last_error = (
                        str(e)
                    )


                finally:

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


        except Exception as e:

            st.error(
                "❌ Gmail monitoring scan failed: "
                + str(e)
            )

            st.session_state.live_last_error = (
                str(e)
            )


        # ====================================================
        # LIVE HISTORY
        # ====================================================

        st.divider()

        st.subheader(
            "📋 Live Detection History"
        )


        if st.session_state.live_history:

            for item in st.session_state.live_history[:10]:

                st.write(
                    f"**{item['time']}** | "
                    f"{item['decision']} | "
                    f"Risk {item['risk_score']}/100 | "
                    f"{item['subject']}"
                )

        else:

            st.write(
                "No new emails have been processed yet."
            )


        st.caption(
            "🔄 This dashboard automatically checks Gmail "
            "every 20 seconds while monitoring is active."
        )


    # --------------------------------------------------------
    # Run the fragment.
    # --------------------------------------------------------

    live_monitor_fragment()
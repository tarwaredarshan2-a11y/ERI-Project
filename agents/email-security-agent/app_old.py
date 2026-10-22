import streamlit as st
import tempfile

from agents.parser_agent import EmailParserAgent
from agents.sender_agent import SenderAnalysisAgent
from agents.url_agent import URLAnalysisAgent
from agents.content_agent import ContentAnalysisAgent
from agents.attachment_agent import AttachmentAnalysisAgent


# ==================================================
# PAGE CONFIGURATION
# ==================================================

st.set_page_config(
    page_title="AI Phishing Email Analyzer",
    page_icon="🛡️",
    layout="wide"
)


# ==================================================
# TITLE
# ==================================================

st.title("🛡️ AI Phishing Email Analyzer")

st.write(
    "Agentic AI Cybersecurity System"
)

st.divider()


# ==================================================
# PILLAR 1 — PERCEPTION
# ==================================================

st.header("👁️ Pillar 1 — Perception")

st.write(
    "The system observes the email and extracts "
    "security-related signals."
)


# ==================================================
# EMAIL UPLOAD
# ==================================================

uploaded_file = st.file_uploader(
    "Upload an email (.eml)",
    type=["eml"]
)


# ==================================================
# PROCESS EMAIL
# ==================================================

if uploaded_file:

    # ==================================================
    # SAVE EMAIL TEMPORARILY
    # ==================================================

    with tempfile.NamedTemporaryFile(
        delete=False,
        suffix=".eml"
    ) as temp_file:

        temp_file.write(
            uploaded_file.getbuffer()
        )

        file_path = temp_file.name


    st.success(
        "Email received by the system."
    )


    # ==================================================
    # ANALYZE BUTTON
    # ==================================================

    if st.button("🔍 Analyze Email"):


        # ==================================================
        # AGENT 1 — EMAIL PARSER
        # ==================================================

        parser = EmailParserAgent()

        result = parser.parse_email(
            file_path
        )


        # ==================================================
        # AGENT 2 — SENDER ANALYSIS
        # ==================================================

        sender_agent = SenderAnalysisAgent()

        sender_result = sender_agent.analyze(
            result["sender"]
        )


        # ==================================================
        # AGENT 3 — URL ANALYSIS
        # ==================================================

        url_agent = URLAnalysisAgent()

        url_results = url_agent.analyze(
            result["urls"]
        )


        # ==================================================
        # AGENT 4 — CONTENT ANALYSIS
        # ==================================================

        content_agent = ContentAnalysisAgent()

        content_result = content_agent.analyze(
            result["body"],
            result["subject"]
        )


        # ==================================================
        # AGENT 5 — ATTACHMENT ANALYSIS
        # ==================================================

        attachment_agent = AttachmentAnalysisAgent()

        attachment_results = attachment_agent.analyze(
            result["attachments"]
        )


        # ==================================================
        # EMAIL INFORMATION
        # ==================================================

        st.subheader(
            "📧 Email Information"
        )

        col1, col2 = st.columns(2)


        with col1:

            st.write("**Sender**")

            st.code(
                result["sender"]
            )

            st.write("**Receiver**")

            st.code(
                result["receiver"]
            )


        with col2:

            st.write("**Subject**")

            st.code(
                result["subject"]
            )


        # ==================================================
        # SENDER ANALYSIS
        # ==================================================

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
                sender_result["display_name"]
            )

            st.write(
                "**Domain**"
            )

            st.code(
                sender_result["domain"]
            )


        with col2:

            st.write(
                "**Sender Risk Score**"
            )

            st.metric(
                "Risk",
                f'{sender_result["risk_score"]}/100'
            )


        st.write(
            "**Suspicious Indicators**"
        )


        if sender_result[
            "suspicious_indicators"
        ]:

            for indicator in sender_result[
                "suspicious_indicators"
            ]:

                st.warning(
                    f"⚠️ {indicator}"
                )

        else:

            st.success(
                "No suspicious sender indicators detected."
            )


        # ==================================================
        # URL ANALYSIS
        # ==================================================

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
                    url_result["url"]
                )


                col1, col2, col3 = st.columns(3)


                with col1:

                    st.write(
                        "**Protocol**"
                    )

                    st.write(
                        url_result["protocol"].upper()
                    )


                with col2:

                    st.write(
                        "**Domain**"
                    )

                    st.code(
                        url_result["domain"]
                    )


                with col3:

                    st.write(
                        "**URL Risk Score**"
                    )

                    st.metric(
                        "Risk",
                        f'{url_result["risk_score"]}/100'
                    )


                st.write(
                    "**Suspicious Indicators**"
                )


                if url_result[
                    "suspicious_indicators"
                ]:

                    for indicator in url_result[
                        "suspicious_indicators"
                    ]:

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


        # ==================================================
        # CONTENT ANALYSIS
        # ==================================================

        st.divider()

        st.subheader(
            "📝 Content Analysis Agent"
        )


        col1, col2, col3 = st.columns(3)


        # ==================================================
        # URGENCY
        # ==================================================

        with col1:

            st.write(
                "**Urgency**"
            )

            if content_result[
                "urgency_detected"
            ]:

                st.error(
                    "🚨 Detected"
                )

            else:

                st.success(
                    "✅ Not detected"
                )


        # ==================================================
        # CREDENTIAL REQUEST
        # ==================================================

        with col2:

            st.write(
                "**Credential Request**"
            )

            if content_result[
                "credential_request_detected"
            ]:

                st.error(
                    "🚨 Detected"
                )

            else:

                st.success(
                    "✅ Not detected"
                )


        # ==================================================
        # THREAT LANGUAGE
        # ==================================================

        with col3:

            st.write(
                "**Threat Language**"
            )

            if content_result[
                "threat_detected"
            ]:

                st.error(
                    "🚨 Detected"
                )

            else:

                st.success(
                    "✅ Not detected"
                )


        # ==================================================
        # VERIFICATION REQUEST
        # ==================================================

        st.write(
            "**Verification Request**"
        )


        if content_result[
            "verification_request_detected"
        ]:

            st.warning(
                "⚠️ Account or identity verification request detected."
            )

        else:

            st.success(
                "No verification request detected."
            )


        # ==================================================
        # FINANCIAL REQUEST
        # ==================================================

        st.write(
            "**Financial Request**"
        )


        if content_result[
            "financial_request_detected"
        ]:

            st.warning(
                "⚠️ Financial-related request detected."
            )

        else:

            st.success(
                "No financial request detected."
            )


        # ==================================================
        # CONTENT RISK
        # ==================================================

        st.write(
            "**Content Risk Score**"
        )

        st.metric(
            "Risk",
            f'{content_result["risk_score"]}/100'
        )


        # ==================================================
        # SUSPICIOUS PHRASES
        # ==================================================

        st.write(
            "**Suspicious Phrases / Indicators**"
        )


        if content_result[
            "suspicious_phrases"
        ]:

            for phrase in content_result[
                "suspicious_phrases"
            ]:

                st.warning(
                    f"⚠️ {phrase}"
                )

        else:

            st.success(
                "No suspicious content indicators detected."
            )


        # ==================================================
        # ATTACHMENT ANALYSIS
        # ==================================================

        st.divider()

        st.subheader(
            "📎 Attachment Analysis Agent"
        )


        if attachment_results:

            for attachment_result in attachment_results:

                st.write(
                    "**Filename**"
                )

                st.code(
                    attachment_result["filename"]
                )


                col1, col2, col3 = st.columns(3)


                with col1:

                    st.write(
                        "**Extension**"
                    )

                    st.code(
                        attachment_result["extension"]
                    )


                with col2:

                    st.write(
                        "**MIME Type**"
                    )

                    st.code(
                        attachment_result["content_type"]
                    )


                with col3:

                    st.write(
                        "**Attachment Risk Score**"
                    )

                    st.metric(
                        "Risk",
                        f'{attachment_result["risk_score"]}/100'
                    )


                st.write(
                    "**Suspicious Indicators**"
                )


                if attachment_result[
                    "suspicious_indicators"
                ]:

                    for indicator in attachment_result[
                        "suspicious_indicators"
                    ]:

                        st.warning(
                            f"⚠️ {indicator}"
                        )

                else:

                    st.success(
                        "No suspicious attachment indicators detected."
                    )


                st.divider()


        else:

            st.success(
                "No attachments detected."
            )


        # ==================================================
        # ORIGINAL EMAIL BODY
        # ==================================================

        st.divider()

        st.subheader(
            "📝 Original Email Body"
        )

        st.text(
            result["body"]
        )


        # ==================================================
        # AUTHENTICATION HEADERS
        # ==================================================

        st.divider()

        st.subheader(
            "📨 Email Authentication Headers"
        )

        st.json(
            result["headers"]
        )


        # ==================================================
        # STRUCTURED SIGNAL OBJECT
        # ==================================================

        st.divider()

        st.subheader(
            "🔍 Structured Signal Object"
        )

        st.json(
            result
        )


        # ==================================================
        # AGENT STATUS
        # ==================================================

        st.divider()

        st.subheader(
            "🤖 Agent Status"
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

        st.info(
            "⏳ Decision Agent — Coming next"
        )

        st.info(
            "⏳ Action Agent — Coming next"
        )
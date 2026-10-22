import os
import json
import time
import tempfile
from datetime import datetime

from agents.gmail_agent import GmailAgent
from agents.parser_agent import EmailParserAgent
from agents.sender_agent import SenderAnalysisAgent
from agents.url_agent import URLAnalysisAgent
from agents.content_agent import ContentAnalysisAgent
from agents.attachment_agent import AttachmentAnalysisAgent
from agents.decision_agent import DecisionAgent
from agents.action_agent import ActionAgent


# ============================================================
# CONFIGURATION
# ============================================================

CHECK_INTERVAL = 20

STATE_FILE = "gmail_monitor_state.json"

MAX_EMAILS_PER_CHECK = 20


# ============================================================
# GMAIL AUTOMATIC PHISHING MONITOR
# ============================================================

class GmailMonitor:

    def __init__(self):

        print()
        print("=" * 70)
        print("AI PHISHING EMAIL - AUTOMATIC GMAIL MONITOR")
        print("=" * 70)
        print()

        # ====================================================
        # GMAIL
        # ====================================================

        self.gmail = GmailAgent()

        # Show connected Gmail account
        try:

            profile = (
                self.gmail.service.users()
                .getProfile(userId="me")
                .execute()
            )

            self.connected_email = profile.get(
                "emailAddress",
                "Unknown"
            )

        except Exception:

            self.connected_email = "Unknown"


        print(
            "Connected Gmail:",
            self.connected_email
        )

        print()


        # ====================================================
        # PERCEPTION AGENTS
        # ====================================================

        self.parser_agent = EmailParserAgent()

        self.sender_agent = SenderAnalysisAgent()

        self.url_agent = URLAnalysisAgent()

        self.content_agent = ContentAnalysisAgent()

        self.attachment_agent = (
            AttachmentAnalysisAgent()
        )


        # ====================================================
        # DECISION AGENT
        # ====================================================

        self.decision_agent = DecisionAgent()


        # ====================================================
        # ACTION AGENT
        # ====================================================

        self.action_agent = ActionAgent()


        # ====================================================
        # LOAD PROCESSED EMAILS
        # ====================================================

        self.seen_messages = self.load_state()


    # ========================================================
    # LOAD STATE
    # ========================================================

    def load_state(self):

        if not os.path.exists(
            STATE_FILE
        ):

            return set()


        try:

            with open(
                STATE_FILE,
                "r",
                encoding="utf-8"
            ) as file:

                data = json.load(
                    file
                )


            return set(
                data
            )


        except Exception as e:

            print(
                f"[WARNING] Could not load monitor state: {e}"
            )

            return set()


    # ========================================================
    # SAVE STATE
    # ========================================================

    def save_state(self):

        try:

            with open(
                STATE_FILE,
                "w",
                encoding="utf-8"
            ) as file:

                json.dump(
                    list(
                        self.seen_messages
                    ),
                    file,
                    indent=4
                )


        except Exception as e:

            print(
                f"[WARNING] Could not save monitor state: {e}"
            )


    # ========================================================
    # GET NEW EMAILS
    # ========================================================

    def get_new_emails(self):

        try:

            # IMPORTANT:
            # Use get_monitor_emails()
            #
            # This checks Gmail messages from:
            # INBOX
            # SPAM
            # TRASH
            # OTHER
            #

            emails = (
                self.gmail.get_monitor_emails(
                    MAX_EMAILS_PER_CHECK
                )
            )


        except Exception as e:

            print(
                f"[ERROR] Gmail retrieval failed: {e}"
            )

            return []


        new_emails = []


        for email in emails:

            message_id = email.get(
                "message_id"
            )


            if not message_id:

                continue


            # ------------------------------------------------
            # Ignore already processed emails
            # ------------------------------------------------

            if message_id in self.seen_messages:

                continue


            new_emails.append(
                email
            )


        return new_emails


    # ========================================================
    # DISPLAY EMAIL
    # ========================================================

    def display_email(
        self,
        email
    ):

        print()
        print("-" * 70)

        print(
            "NEW EMAIL DETECTED"
        )

        print("-" * 70)


        print(
            "Message ID:",
            email.get(
                "message_id",
                ""
            )
        )


        print(
            "Sender:",
            email.get(
                "sender",
                ""
            )
        )


        print(
            "Receiver:",
            email.get(
                "receiver",
                ""
            )
        )


        print(
            "Subject:",
            email.get(
                "subject",
                ""
            )
        )


        print(
            "Gmail Location:",
            email.get(
                "gmail_location",
                "UNKNOWN"
            )
        )


        print("-" * 70)


    # ========================================================
    # PROCESS EMAIL
    # ========================================================

    def process_email(
        self,
        email
    ):

        self.display_email(
            email
        )


        message_id = email.get(
            "message_id"
        )


        if not message_id:

            print(
                "[ERROR] Gmail message ID is missing."
            )

            return


        temp_file_path = None


        try:

            # =================================================
            # 1 — DOWNLOAD EMAIL
            # =================================================

            print(
                "[1/8] Downloading Gmail email..."
            )


            with tempfile.NamedTemporaryFile(
                delete=False,
                suffix=".eml"
            ) as temp_file:

                temp_file_path = (
                    temp_file.name
                )


            self.gmail.save_email_as_eml(
                message_id,
                temp_file_path
            )


            print(
                "[OK] Gmail email downloaded."
            )


            # =================================================
            # 2 — EMAIL PARSER
            # =================================================

            print(
                "[2/8] Running Email Parser Agent..."
            )


            parsed_result = (
                self.parser_agent.parse_email(
                    temp_file_path
                )
            )


            print(
                "[OK] Email Parser completed."
            )


            # =================================================
            # COMBINE GMAIL + PARSER INFORMATION
            # =================================================

            result = dict(
                parsed_result
            )


            result[
                "message_id"
            ] = email.get(
                "message_id"
            )


            result[
                "thread_id"
            ] = email.get(
                "thread_id"
            )


            result[
                "gmail_location"
            ] = email.get(
                "gmail_location",
                "UNKNOWN"
            )


            result[
                "gmail_labels"
            ] = email.get(
                "gmail_labels",
                []
            )


            # =================================================
            # 3 — SENDER ANALYSIS
            # =================================================

            print(
                "[3/8] Running Sender Analysis Agent..."
            )


            sender_result = (
                self.sender_agent.analyze(
                    result.get(
                        "sender",
                        ""
                    )
                )
            )


            print(
                "[OK] Sender Analysis completed."
            )


            # =================================================
            # 4 — URL ANALYSIS
            # =================================================

            print(
                "[4/8] Running URL Analysis Agent..."
            )


            url_results = (
                self.url_agent.analyze(
                    result.get(
                        "urls",
                        []
                    )
                )
            )


            print(
                "[OK] URL Analysis completed."
            )


            # =================================================
            # 5 — CONTENT ANALYSIS
            # =================================================

            print(
                "[5/8] Running Content Analysis Agent..."
            )


            content_result = (
                self.content_agent.analyze(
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


            print(
                "[OK] Content Analysis completed."
            )


            # =================================================
            # 6 — ATTACHMENT ANALYSIS
            # =================================================

            print(
                "[6/8] Running Attachment Analysis Agent..."
            )


            attachment_result = (
                self.attachment_agent.analyze(
                    result.get(
                        "attachments",
                        []
                    )
                )
            )


            print(
                "[OK] Attachment Analysis completed."
            )


            # =================================================
            # 7 — DECISION AGENT
            # =================================================

            print(
                "[7/8] Running Decision Agent..."
            )


            decision_result = (
                self.decision_agent.decide(
                    sender_result,
                    url_results,
                    content_result,
                    attachment_result
                )
            )


            # =================================================
            # CORRECT DECISION FIELDS
            # =================================================

            risk_score = decision_result.get(
                "risk_score",
                0
            )


            risk_level = decision_result.get(
                "risk_level",
                "UNKNOWN"
            )


            # DecisionAgent uses "decision",
            # not "classification".

            classification = decision_result.get(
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
                    "REVIEW"
                )
            )


            critical_indicators = (
                decision_result.get(
                    "critical_indicators",
                    0
                )
            )


            # =================================================
            # DECISION RESULT
            # =================================================

            print()
            print("=" * 70)

            print(
                "DECISION RESULT"
            )

            print("=" * 70)


            print(
                "Risk Score:",
                f"{risk_score}/100"
            )


            print(
                "Risk Level:",
                risk_level
            )


            print(
                "Classification:",
                classification
            )


            print(
                "Confidence:",
                confidence
            )


            print(
                "Recommended Action:",
                recommended_action
            )


            print(
                "Critical Indicators:",
                critical_indicators
            )


            print("=" * 70)


            # =================================================
            # DECISION REASONS
            # =================================================

            reasons = decision_result.get(
                "reasons",
                []
            )


            if reasons:

                print()

                print(
                    "Decision Reasoning:"
                )


                for reason in reasons:

                    print(
                        " -",
                        reason
                    )


            print()


            # =================================================
            # 8 — ACTION AGENT
            # =================================================

            print(
                "[8/8] Running Action Agent..."
            )


            action_result = (
                self.action_agent.act(
                    temp_file_path,
                    result,
                    decision_result
                )
            )


            print(
                "[OK] Action Agent completed."
            )


            # =================================================
            # ACTION RESULT
            # =================================================

            print()
            print("=" * 70)

            print(
                "ACTION RESULT"
            )

            print("=" * 70)


            print(
                "Decision:",
                action_result.get(
                    "decision",
                    "UNKNOWN"
                )
            )


            print(
                "Recommended Action:",
                action_result.get(
                    "recommended_action",
                    "UNKNOWN"
                )
            )


            # =================================================
            # GMAIL ACTION
            # =================================================

            gmail_quarantine = (
                action_result.get(
                    "gmail_quarantine",
                    False
                )
            )


            if gmail_quarantine:

                print()

                print(
                    "GMAIL ACTION: SUCCESS"
                )


                print(
                    "Label:",
                    action_result.get(
                        "gmail_quarantine_label",
                        "PHISHING QUARANTINE"
                    )
                )


                print(
                    "Inbox:",
                    "REMOVED"
                )


                print(
                    "Status:",
                    "EMAIL QUARANTINED"
                )


            elif recommended_action == "QUARANTINE":

                print()

                print(
                    "GMAIL ACTION: FAILED"
                )


                print(
                    "Error:",
                    action_result.get(
                        "gmail_quarantine_error",
                        "Unknown error"
                    )
                )


            else:

                print()

                print(
                    "GMAIL ACTION: NOT REQUIRED"
                )


            # =================================================
            # ACTIONS TAKEN
            # =================================================

            print()

            print(
                "Actions Taken:"
            )


            for action in action_result.get(
                "actions_taken",
                []
            ):

                print(
                    " -",
                    action
                )


            print("=" * 70)

            print()


        except Exception as e:

            print()
            print("=" * 70)

            print(
                "PROCESSING ERROR"
            )

            print("=" * 70)


            print(
                str(e)
            )


            print("=" * 70)

            print()


        finally:

            # =================================================
            # DELETE TEMPORARY EML
            # =================================================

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


            # =================================================
            # MARK EMAIL AS PROCESSED
            # =================================================

            self.seen_messages.add(
                message_id
            )


            self.save_state()


    # ========================================================
    # START MONITOR
    # ========================================================

    def start(self):

        print(
            "Monitor started."
        )


        print(
            f"Checking Gmail every "
            f"{CHECK_INTERVAL} seconds..."
        )


        print(
            "Monitoring locations: "
            "INBOX + SPAM + OTHER"
        )


        print(
            "Automatic AI analysis is ENABLED."
        )


        print(
            "Automatic Gmail quarantine is ENABLED "
            "when Decision Agent recommends QUARANTINE."
        )


        print(
            "Press CTRL+C to stop."
        )


        print()


        while True:

            try:

                new_emails = (
                    self.get_new_emails()
                )


                if new_emails:

                    print(
                        f"[{datetime.now().strftime('%H:%M:%S')}] "
                        f"{len(new_emails)} new email(s) detected."
                    )


                    for email in new_emails:

                        self.process_email(
                            email
                        )


                else:

                    print(
                        f"[{datetime.now().strftime('%H:%M:%S')}] "
                        "No new emails."
                    )


                time.sleep(
                    CHECK_INTERVAL
                )


            except KeyboardInterrupt:

                print()

                print(
                    "Gmail monitor stopped."
                )

                break


            except Exception as e:

                print(
                    f"[ERROR] Monitor error: {e}"
                )

                time.sleep(
                    CHECK_INTERVAL
                )


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    monitor = GmailMonitor()

    monitor.start()
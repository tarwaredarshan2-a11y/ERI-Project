from pathlib import Path
from datetime import datetime
import json
import shutil

from agents.gmail_agent import GmailAgent


# ============================================================
# ACTION AGENT
# ============================================================

class ActionAgent:

    def __init__(self):

        # ----------------------------------------------------
        # Local folders
        # ----------------------------------------------------

        self.quarantine_dir = Path(
            "quarantine"
        )

        self.incident_dir = Path(
            "incidents"
        )

        self.notification_dir = Path(
            "notifications"
        )


        # ----------------------------------------------------
        # Create folders if they do not exist
        # ----------------------------------------------------

        self.quarantine_dir.mkdir(
            exist_ok=True
        )

        self.incident_dir.mkdir(
            exist_ok=True
        )

        self.notification_dir.mkdir(
            exist_ok=True
        )


        # ----------------------------------------------------
        # Gmail Agent
        # ----------------------------------------------------

        self.gmail_agent = GmailAgent()


    # ========================================================
    # EXECUTE ACTION
    # ========================================================

    def act(
        self,
        email_file_path,
        email_result,
        decision_result
    ):

        # ----------------------------------------------------
        # Decision information
        # ----------------------------------------------------

        decision = decision_result.get(
            "decision",
            "UNKNOWN"
        )

        recommended_action = decision_result.get(
            "recommended_action",
            "ALLOW"
        )


        timestamp = datetime.now().isoformat(
            timespec="seconds"
        )


        # ----------------------------------------------------
        # Action result object
        # ----------------------------------------------------

        action_result = {

            "timestamp": timestamp,

            "decision": decision,

            "recommended_action": recommended_action,

            "actions_taken": [],

            "notification_created": False,

            "quarantine_created": False,

            "incident_report_created": False,

            "gmail_quarantine": False,

            "gmail_quarantine_label": "",

            "gmail_inbox_removed": False,

            "gmail_quarantine_error": "",

            "status": "COMPLETED"
        }


        # ====================================================
        # ACTION 1 — LOCAL QUARANTINE
        # ====================================================

        if recommended_action == "QUARANTINE":

            source = Path(
                email_file_path
            )


            # ------------------------------------------------
            # Check source file
            # ------------------------------------------------

            if source.exists():

                destination = (
                    self.quarantine_dir
                    / source.name
                )


                # ------------------------------------------------
                # Avoid duplicate filename
                # ------------------------------------------------

                if destination.exists():

                    destination = (
                        self.quarantine_dir
                        / (
                            f"{source.stem}_"
                            f"{datetime.now().strftime('%H%M%S')}"
                            f"{source.suffix}"
                        )
                    )


                # ------------------------------------------------
                # Copy email to local quarantine
                # ------------------------------------------------

                shutil.copy2(
                    source,
                    destination
                )


                action_result[
                    "quarantine_created"
                ] = True


                action_result[
                    "actions_taken"
                ].append(
                    "Email copied to quarantine: "
                    f"{destination}"
                )


            else:

                action_result[
                    "actions_taken"
                ].append(
                    "Local quarantine failed: "
                    f"Email file not found: {source}"
                )


        # ====================================================
        # ACTION 2 — REAL GMAIL QUARANTINE
        # ====================================================

        if recommended_action == "QUARANTINE":

            message_id = email_result.get(
                "message_id"
            )


            # ------------------------------------------------
            # Make sure Gmail message ID exists
            # ------------------------------------------------

            if message_id:

                try:

                    gmail_result = (
                        self.gmail_agent
                        .quarantine_gmail_message(
                            message_id
                        )
                    )


                    # ----------------------------------------
                    # Gmail action successful
                    # ----------------------------------------

                    if gmail_result.get(
                        "success",
                        False
                    ):

                        action_result[
                            "gmail_quarantine"
                        ] = True


                        action_result[
                            "gmail_quarantine_label"
                        ] = (
                            "PHISHING QUARANTINE"
                        )


                        action_result[
                            "gmail_inbox_removed"
                        ] = True


                        action_result[
                            "actions_taken"
                        ].append(
                            "Gmail message moved to "
                            "PHISHING QUARANTINE"
                        )


                    else:

                        action_result[
                            "gmail_quarantine_error"
                        ] = (
                            "Gmail quarantine returned "
                            "an unsuccessful result."
                        )


                        action_result[
                            "actions_taken"
                        ].append(
                            "Gmail quarantine failed"
                        )


                except Exception as e:

                    action_result[
                        "gmail_quarantine"
                    ] = False


                    action_result[
                        "gmail_quarantine_error"
                    ] = str(e)


                    action_result[
                        "actions_taken"
                    ].append(
                        "Gmail quarantine failed: "
                        f"{e}"
                    )


            else:

                action_result[
                    "gmail_quarantine_error"
                ] = (
                    "Gmail message ID not available."
                )


                action_result[
                    "actions_taken"
                ].append(
                    "Gmail quarantine skipped: "
                    "message ID not available"
                )


        # ====================================================
        # ACTION 3 — SECURITY NOTIFICATION
        # ====================================================

        if recommended_action in [
            "QUARANTINE",
            "WARN USER"
        ]:

            notification = {

                "timestamp": timestamp,

                "message": (
                    "Security alert: The analyzed email "
                    "has been identified as suspicious."
                ),

                "decision": decision,

                "risk_score": decision_result.get(
                    "risk_score",
                    0
                ),

                "recommended_action": (
                    recommended_action
                ),

                "gmail_quarantine": (
                    action_result[
                        "gmail_quarantine"
                    ]
                )
            }


            notification_file = (
                self.notification_dir
                / (
                    "notification_"
                    f"{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                    ".json"
                )
            )


            with open(
                notification_file,
                "w",
                encoding="utf-8"
            ) as file:

                json.dump(
                    notification,
                    file,
                    indent=4
                )


            action_result[
                "notification_created"
            ] = True


            action_result[
                "actions_taken"
            ].append(
                "Security notification created"
            )


        # ====================================================
        # ACTION 4 — INCIDENT REPORT
        # ====================================================

        incident_report = {

            "timestamp": timestamp,

            "email": {

                "sender": email_result.get(
                    "sender",
                    ""
                ),

                "receiver": email_result.get(
                    "receiver",
                    ""
                ),

                "subject": email_result.get(
                    "subject",
                    ""
                ),

                "message_id": email_result.get(
                    "message_id",
                    ""
                )
            },

            "decision": decision_result,

            "actions": action_result[
                "actions_taken"
            ],

            "gmail_action": {

                "quarantine": action_result[
                    "gmail_quarantine"
                ],

                "label": action_result[
                    "gmail_quarantine_label"
                ],

                "inbox_removed": action_result[
                    "gmail_inbox_removed"
                ],

                "error": action_result[
                    "gmail_quarantine_error"
                ]
            }
        }


        incident_file = (
            self.incident_dir
            / (
                "incident_"
                f"{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                ".json"
            )
        )


        with open(
            incident_file,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                incident_report,
                file,
                indent=4
            )


        action_result[
            "incident_report_created"
        ] = True


        action_result[
            "actions_taken"
        ].append(
            "Incident report created"
        )


        # ====================================================
        # FINAL STATUS
        # ====================================================

        return action_result
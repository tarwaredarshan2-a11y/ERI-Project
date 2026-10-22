import os
import base64

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build


# ============================================================
# GMAIL PERMISSIONS
# ============================================================

SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify"
]


# ============================================================
# FILE PATHS
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

CREDENTIALS_FILE = os.path.join(
    BASE_DIR,
    "credentials.json"
)

TOKEN_FILE = os.path.join(
    BASE_DIR,
    "token.json"
)


# ============================================================
# GMAIL AGENT
# ============================================================

class GmailAgent:

    def __init__(self):

        self.service = self._authenticate()


    # ========================================================
    # AUTHENTICATION
    # ========================================================

    def _authenticate(self):

        credentials = None

        # ----------------------------------------------------
        # Load existing token
        # ----------------------------------------------------

        if os.path.exists(TOKEN_FILE):

            credentials = Credentials.from_authorized_user_file(
                TOKEN_FILE,
                SCOPES
            )


        # ----------------------------------------------------
        # Refresh expired token
        # ----------------------------------------------------

        if (
            credentials
            and credentials.expired
            and credentials.refresh_token
        ):

            credentials.refresh(
                Request()
            )


        # ----------------------------------------------------
        # First-time login
        # ----------------------------------------------------

        if not credentials or not credentials.valid:

            if not os.path.exists(CREDENTIALS_FILE):

                raise FileNotFoundError(
                    "credentials.json was not found "
                    "in the project root folder."
                )


            flow = InstalledAppFlow.from_client_secrets_file(
                CREDENTIALS_FILE,
                SCOPES
            )


            credentials = flow.run_local_server(
                port=0
            )


            # ------------------------------------------------
            # Save token
            # ------------------------------------------------

            with open(
                TOKEN_FILE,
                "w",
                encoding="utf-8"
            ) as token:

                token.write(
                    credentials.to_json()
                )


        # ----------------------------------------------------
        # Build Gmail API
        # ----------------------------------------------------

        service = build(
            "gmail",
            "v1",
            credentials=credentials
        )


        return service


    # ========================================================
    # GET LATEST INBOX EMAIL
    # ========================================================

    def get_latest_email(self):

        results = self.service.users().messages().list(
            userId="me",
            maxResults=1,
            labelIds=["INBOX"]
        ).execute()


        messages = results.get(
            "messages",
            []
        )


        if not messages:

            return None


        message_id = messages[0]["id"]


        message = self.service.users().messages().get(
            userId="me",
            id=message_id,
            format="full"
        ).execute()


        return message


    # ========================================================
    # GET RECENT INBOX EMAILS
    # ========================================================
    #
    # Used by the Streamlit website.
    #
    # IMPORTANT:
    # We keep this method restricted to INBOX so the website
    # continues to show normal Inbox emails.
    #
    # ========================================================

    def get_recent_emails(
        self,
        max_results=10
    ):

        results = self.service.users().messages().list(
            userId="me",
            maxResults=max_results,
            labelIds=["INBOX"]
        ).execute()


        messages = results.get(
            "messages",
            []
        )


        emails = []


        for message in messages:

            try:

                full_message = (
                    self.service.users().messages().get(
                        userId="me",
                        id=message["id"],
                        format="full"
                    ).execute()
                )


                email_data = self.extract_email_data(
                    full_message
                )


                email_data[
                    "gmail_labels"
                ] = full_message.get(
                    "labelIds",
                    []
                )


                email_data[
                    "gmail_location"
                ] = "INBOX"


                emails.append(
                    email_data
                )


            except Exception as e:

                print(
                    f"Could not read email "
                    f"{message['id']}: {e}"
                )


        return emails


    # ========================================================
    # GET EMAILS FOR AUTOMATIC MONITORING
    # ========================================================
    #
    # This is DIFFERENT from get_recent_emails().
    #
    # The Streamlit website continues to use get_recent_emails()
    # and therefore remains Inbox-focused.
    #
    # The automatic Monitoring Agent uses this method.
    #
    # Gmail locations such as:
    #
    # INBOX
    # SPAM
    # TRASH
    # OTHER
    #
    # can be detected.
    #
    # ========================================================

    def get_monitor_emails(
        self,
        max_results=20
    ):

        results = self.service.users().messages().list(
            userId="me",
            q="in:anywhere",
            maxResults=max_results,
            includeSpamTrash=True
        ).execute()


        messages = results.get(
            "messages",
            []
        )


        emails = []


        for message in messages:

            try:

                full_message = (
                    self.service.users().messages().get(
                        userId="me",
                        id=message["id"],
                        format="full"
                    ).execute()
                )


                email_data = self.extract_email_data(
                    full_message
                )


                # ------------------------------------------------
                # Gmail labels
                # ------------------------------------------------

                label_ids = full_message.get(
                    "labelIds",
                    []
                )


                email_data[
                    "gmail_labels"
                ] = label_ids


                # ------------------------------------------------
                # Detect Gmail location
                # ------------------------------------------------

                if "INBOX" in label_ids:

                    gmail_location = "INBOX"

                elif "SPAM" in label_ids:

                    gmail_location = "SPAM"

                elif "TRASH" in label_ids:

                    gmail_location = "TRASH"

                else:

                    gmail_location = "OTHER"


                email_data[
                    "gmail_location"
                ] = gmail_location


                emails.append(
                    email_data
                )


            except Exception as e:

                print(
                    f"Could not read monitored email "
                    f"{message['id']}: {e}"
                )


        return emails


    # ========================================================
    # GET EMAIL BY ID
    # ========================================================

    def get_email_by_id(
        self,
        message_id
    ):

        message = self.service.users().messages().get(
            userId="me",
            id=message_id,
            format="full"
        ).execute()


        email_data = self.extract_email_data(
            message
        )


        # ----------------------------------------------------
        # Include Gmail labels
        # ----------------------------------------------------

        label_ids = message.get(
            "labelIds",
            []
        )


        email_data[
            "gmail_labels"
        ] = label_ids


        # ----------------------------------------------------
        # Detect location
        # ----------------------------------------------------

        if "INBOX" in label_ids:

            email_data[
                "gmail_location"
            ] = "INBOX"

        elif "SPAM" in label_ids:

            email_data[
                "gmail_location"
            ] = "SPAM"

        elif "TRASH" in label_ids:

            email_data[
                "gmail_location"
            ] = "TRASH"

        else:

            email_data[
                "gmail_location"
            ] = "OTHER"


        return email_data


    # ========================================================
    # SAVE GMAIL EMAIL AS .EML
    # ========================================================

    def save_email_as_eml(
        self,
        message_id,
        file_path
    ):

        message = self.service.users().messages().get(
            userId="me",
            id=message_id,
            format="raw"
        ).execute()


        raw_data = message.get(
            "raw"
        )


        if not raw_data:

            raise ValueError(
                "Gmail did not return raw email data."
            )


        decoded_email = base64.urlsafe_b64decode(
            raw_data
        )


        with open(
            file_path,
            "wb"
        ) as email_file:

            email_file.write(
                decoded_email
            )


        return file_path


    # ========================================================
    # GET OR CREATE PHISHING QUARANTINE LABEL
    # ========================================================

    def get_or_create_quarantine_label(self):

        label_name = "PHISHING QUARANTINE"


        # ----------------------------------------------------
        # Check existing labels
        # ----------------------------------------------------

        response = (
            self.service.users().labels().list(
                userId="me"
            ).execute()
        )


        labels = response.get(
            "labels",
            []
        )


        for label in labels:

            if label.get(
                "name"
            ) == label_name:

                return label.get(
                    "id"
                )


        # ----------------------------------------------------
        # Create label
        # ----------------------------------------------------

        label_body = {

            "name": label_name,

            "labelListVisibility": "labelShow",

            "messageListVisibility": "show"
        }


        created_label = (
            self.service.users().labels().create(
                userId="me",
                body=label_body
            ).execute()
        )


        return created_label.get(
            "id"
        )


    # ========================================================
    # QUARANTINE GMAIL MESSAGE
    # ========================================================
    #
    # Real Gmail action:
    #
    # 1. Create/find PHISHING QUARANTINE label
    # 2. Add label to message
    # 3. Remove INBOX label
    #
    # ========================================================

    def quarantine_gmail_message(
        self,
        message_id
    ):

        label_id = (
            self.get_or_create_quarantine_label()
        )


        # ----------------------------------------------------
        # Modify Gmail message
        # ----------------------------------------------------

        modified_message = (
            self.service.users().messages().modify(
                userId="me",
                id=message_id,
                body={
                    "addLabelIds": [
                        label_id
                    ],
                    "removeLabelIds": [
                        "INBOX"
                    ]
                }
            ).execute()
        )


        return {

            "success": True,

            "message_id": message_id,

            "label_name":
                "PHISHING QUARANTINE",

            "label_id":
                label_id,

            "inbox_removed": True,

            "message": (
                "Gmail message moved to "
                "PHISHING QUARANTINE"
            )
        }


    # ========================================================
    # EXTRACT EMAIL INFORMATION
    # ========================================================

    def extract_email_data(
        self,
        message
    ):

        payload = message.get(
            "payload",
            {}
        )


        headers = payload.get(
            "headers",
            []
        )


        sender = ""

        receiver = ""

        subject = ""


        # ----------------------------------------------------
        # Read headers
        # ----------------------------------------------------

        for header in headers:

            name = header.get(
                "name",
                ""
            ).lower()


            value = header.get(
                "value",
                ""
            )


            if name == "from":

                sender = value


            elif name == "to":

                receiver = value


            elif name == "subject":

                subject = value


        # ----------------------------------------------------
        # Extract body
        # ----------------------------------------------------

        body = self._extract_body(
            payload
        )


        return {

            "sender":
                sender,

            "receiver":
                receiver,

            "subject":
                subject,

            "body":
                body,

            "message_id":
                message.get(
                    "id"
                ),

            "thread_id":
                message.get(
                    "threadId"
                )
        }


    # ========================================================
    # EXTRACT EMAIL BODY
    # ========================================================

    def _extract_body(
        self,
        payload
    ):

        body = ""


        # ----------------------------------------------------
        # Direct body
        # ----------------------------------------------------

        body_data = (
            payload
            .get(
                "body",
                {}
            )
            .get(
                "data"
            )
        )


        if body_data:

            try:

                body = (
                    base64.urlsafe_b64decode(
                        body_data
                    )
                    .decode(
                        "utf-8",
                        errors="ignore"
                    )
                )


            except Exception:

                body = ""


        # ----------------------------------------------------
        # Multipart email
        # ----------------------------------------------------

        parts = payload.get(
            "parts",
            []
        )


        for part in parts:

            mime_type = part.get(
                "mimeType",
                ""
            )


            part_body = self._extract_body(
                part
            )


            if not part_body:

                continue


            # ------------------------------------------------
            # Prefer plain text
            # ------------------------------------------------

            if mime_type == "text/plain":

                return part_body


            # ------------------------------------------------
            # Otherwise use available body
            # ------------------------------------------------

            if not body:

                body = part_body


        return body
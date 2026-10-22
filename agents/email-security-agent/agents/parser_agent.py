import re
from email import policy
from email.parser import BytesParser


class EmailParserAgent:

    def parse_email(self, file_path):

        # Read the .eml file
        with open(file_path, "rb") as email_file:
            message = BytesParser(
                policy=policy.default
            ).parse(email_file)

        # Basic information
        sender = message.get("From", "")
        receiver = message.get("To", "")
        subject = message.get("Subject", "")

        # Extract body
        body = self.extract_body(message)

        # Extract URLs
        urls = self.extract_urls(body)

        # Extract attachments
        attachments = self.extract_attachments(message)

        # Extract authentication-related headers
        headers = {
            "authentication_results": message.get(
                "Authentication-Results", ""
            ),
            "received_spf": message.get(
                "Received-SPF", ""
            ),
            "dkim_signature": message.get(
                "DKIM-Signature", ""
            )
        }

        # Structured Signal Object
        signal_object = {
            "sender": sender,
            "receiver": receiver,
            "subject": subject,
            "body": body,
            "urls": urls,
            "attachments": attachments,
            "headers": headers
        }

        return signal_object

    def extract_body(self, message):

        # Multipart email
        if message.is_multipart():

            for part in message.walk():

                if part.get_content_type() == "text/plain":

                    try:
                        return part.get_content()
                    except Exception:
                        return ""

        # Normal email
        else:

            try:
                return message.get_content()
            except Exception:
                return ""

        return ""

    def extract_urls(self, text):

        url_pattern = r"https?://[^\s<>\"]+"

        urls = re.findall(
            url_pattern,
            text
        )

        # Remove duplicates
        return list(set(urls))

    def extract_attachments(self, message):

        attachments = []

        for part in message.iter_attachments():

            filename = part.get_filename()

            if filename:

                file_data = part.get_payload(
                    decode=True
                ) or b""

                attachments.append({
                    "filename": filename,
                    "content_type": part.get_content_type(),
                    "size": len(file_data)
                })

        return attachments
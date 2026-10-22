import re
from urllib.parse import urlparse


class SenderAnalysisAgent:

    def analyze(self, sender):

        result = {
            "email": sender,
            "display_name": "",
            "domain": "",
            "domain_suspicious": False,
            "suspicious_indicators": [],
            "risk_score": 0
        }

        # -------------------------
        # Extract display name
        # -------------------------

        display_match = re.search(
            r"^(.*?)\s*<",
            sender
        )

        if display_match:
            result["display_name"] = (
                display_match.group(1).strip()
            )

        # -------------------------
        # Extract email address
        # -------------------------

        email_match = re.search(
            r"<([^>]+)>",
            sender
        )

        if email_match:
            email_address = email_match.group(1)
        else:
            email_address = sender.strip()

        # -------------------------
        # Extract domain
        # -------------------------

        if "@" in email_address:

            domain = email_address.split("@")[-1].lower()

            result["domain"] = domain

        else:

            result["suspicious_indicators"].append(
                "Invalid sender email format"
            )

            result["risk_score"] += 30

            return result

        # -------------------------
        # Suspicious domain patterns
        # -------------------------

        suspicious_words = [
            "login",
            "verify",
            "verification",
            "security",
            "account",
            "support",
            "secure",
            "update",
            "confirm"
        ]

        matched_words = []

        for word in suspicious_words:

            if word in domain:
                matched_words.append(word)

        if matched_words:

            result["domain_suspicious"] = True

            result["suspicious_indicators"].append(
                "Suspicious domain keywords: "
                + ", ".join(matched_words)
            )

            result["risk_score"] += 25

        # -------------------------
        # Excessive hyphens
        # -------------------------

        if domain.count("-") >= 2:

            result["suspicious_indicators"].append(
                "Domain contains multiple hyphens"
            )

            result["risk_score"] += 15

        # -------------------------
        # Long domain
        # -------------------------

        if len(domain) > 30:

            result["suspicious_indicators"].append(
                "Unusually long domain"
            )

            result["risk_score"] += 10

        # -------------------------
        # Limit score to 100
        # -------------------------

        result["risk_score"] = min(
            result["risk_score"],
            100
        )

        return result
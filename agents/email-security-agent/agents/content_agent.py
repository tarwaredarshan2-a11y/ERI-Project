class ContentAnalysisAgent:

    def analyze(self, body, subject):

        result = {
            "subject": subject,
            "urgency_detected": False,
            "credential_request_detected": False,
            "threat_detected": False,
            "financial_request_detected": False,
            "verification_request_detected": False,
            "suspicious_phrases": [],
            "risk_score": 0
        }

        text = f"{subject} {body}".lower()

        # ==========================================
        # URGENCY
        # ==========================================

        urgency_patterns = [
            "urgent",
            "immediately",
            "within 24 hours",
            "act now",
            "last warning",
            "final warning",
            "expires"
        ]

        for phrase in urgency_patterns:

            if phrase in text:

                result["urgency_detected"] = True

                if phrase not in result["suspicious_phrases"]:

                    result["suspicious_phrases"].append(
                        phrase
                    )

        if result["urgency_detected"]:

            result["risk_score"] += 20


        # ==========================================
        # CREDENTIAL REQUEST
        # ==========================================

        credential_patterns = [
            "username",
            "password",
            "passcode",
            "login credentials",
            "credential",
            "otp",
            "one time password",
            "pin",
            "cvv"
        ]

        for phrase in credential_patterns:

            if phrase in text:

                result[
                    "credential_request_detected"
                ] = True

                if phrase not in result["suspicious_phrases"]:

                    result["suspicious_phrases"].append(
                        phrase
                    )

        if result["credential_request_detected"]:

            result["risk_score"] += 30


        # ==========================================
        # THREAT LANGUAGE
        # ==========================================

        threat_patterns = [
            "account will be suspended",
            "account suspended",
            "account will be closed",
            "account will be blocked",
            "account terminated",
            "legal action",
            "security threat",
            "unauthorized access",
            "you will lose access",
            "account is at risk"
        ]

        for phrase in threat_patterns:

            if phrase in text:

                result["threat_detected"] = True

                if phrase not in result["suspicious_phrases"]:

                    result["suspicious_phrases"].append(
                        phrase
                    )

        if result["threat_detected"]:

            result["risk_score"] += 20


        # ==========================================
        # VERIFICATION REQUEST
        # ==========================================

        verification_patterns = [
            "verify your account",
            "verify account",
            "confirm your account",
            "confirm account",
            "verify your identity",
            "confirm your identity",
            "update your account"
        ]

        for phrase in verification_patterns:

            if phrase in text:

                result[
                    "verification_request_detected"
                ] = True

                if phrase not in result["suspicious_phrases"]:

                    result["suspicious_phrases"].append(
                        phrase
                    )

        if result["verification_request_detected"]:

            result["risk_score"] += 15


        # ==========================================
        # FINANCIAL REQUEST
        # ==========================================

        financial_patterns = [
            "payment",
            "pay now",
            "bank account",
            "credit card",
            "debit card",
            "transaction",
            "refund",
            "money transfer",
            "upi",
            "wallet"
        ]

        for phrase in financial_patterns:

            if phrase in text:

                result[
                    "financial_request_detected"
                ] = True

                if phrase not in result["suspicious_phrases"]:

                    result["suspicious_phrases"].append(
                        phrase
                    )

        if result["financial_request_detected"]:

            result["risk_score"] += 20


        # ==========================================
        # LIMIT SCORE
        # ==========================================

        result["risk_score"] = min(
            result["risk_score"],
            100
        )

        return result
class DecisionAgent:

    def decide(
        self,
        sender_result,
        url_results,
        content_result,
        attachment_results
    ):

        # ==================================================
        # GET COMPONENT RISK SCORES
        # ==================================================

        sender_score = sender_result.get(
            "risk_score",
            0
        )

        if url_results:

            url_score = max(
                url.get("risk_score", 0)
                for url in url_results
            )

        else:

            url_score = 0


        content_score = content_result.get(
            "risk_score",
            0
        )


        if attachment_results:

            attachment_score = max(
                attachment.get("risk_score", 0)
                for attachment in attachment_results
            )

        else:

            attachment_score = 0


        # ==================================================
        # WEIGHTED RISK SCORE
        # ==================================================

        weighted_score = (
            sender_score * 0.20
            + url_score * 0.25
            + content_score * 0.35
            + attachment_score * 0.20
        )

        risk_score = round(
            weighted_score
        )


        # ==================================================
        # COLLECT REASONS
        # ==================================================

        reasons = []


        # Sender reasons

        for indicator in sender_result.get(
            "suspicious_indicators",
            []
        ):

            reasons.append(
                f"Suspicious sender: {indicator}"
            )


        # URL reasons

        for url in url_results:

            for indicator in url.get(
                "suspicious_indicators",
                []
            ):

                reasons.append(
                    f"Suspicious URL: {indicator}"
                )


        # Content reasons

        if content_result.get(
            "urgency_detected"
        ):

            reasons.append(
                "Urgent language detected"
            )


        if content_result.get(
            "credential_request_detected"
        ):

            reasons.append(
                "Credential request detected"
            )


        if content_result.get(
            "threat_detected"
        ):

            reasons.append(
                "Threat or account suspension language detected"
            )


        if content_result.get(
            "verification_request_detected"
        ):

            reasons.append(
                "Account verification request detected"
            )


        if content_result.get(
            "financial_request_detected"
        ):

            reasons.append(
                "Financial request detected"
            )


        # Attachment reasons

        for attachment in attachment_results:

            for indicator in attachment.get(
                "suspicious_indicators",
                []
            ):

                reasons.append(
                    f"Suspicious attachment: {indicator}"
                )


        # ==================================================
        # CRITICAL INDICATORS
        # ==================================================

        critical_indicators = 0


        if content_result.get(
            "credential_request_detected"
        ):

            critical_indicators += 1


        if content_result.get(
            "threat_detected"
        ):

            critical_indicators += 1


        if content_result.get(
            "verification_request_detected"
        ):

            critical_indicators += 1


        # Check HTTP URLs

        for url in url_results:

            if url.get(
                "protocol",
                ""
            ).lower() == "http":

                critical_indicators += 1


        # Check dangerous attachments

        dangerous_extensions = [
            ".exe",
            ".scr",
            ".bat",
            ".cmd",
            ".msi",
            ".vbs",
            ".vbe",
            ".js",
            ".jar",
            ".ps1",
            ".hta"
        ]


        for attachment in attachment_results:

            extension = attachment.get(
                "extension",
                ""
            ).lower()

            if extension in dangerous_extensions:

                critical_indicators += 2


        # ==================================================
        # ADJUST RISK
        # ==================================================

        if critical_indicators >= 3:

            risk_score += 25

        elif critical_indicators == 2:

            risk_score += 15

        elif critical_indicators == 1:

            risk_score += 5


        # Keep score between 0 and 100

        risk_score = min(
            risk_score,
            100
        )


        # ==================================================
        # CLASSIFICATION
        # ==================================================

        if risk_score >= 75:

            risk_level = "CRITICAL"

            decision = "PHISHING"

            recommended_action = "QUARANTINE"


        elif risk_score >= 50:

            risk_level = "HIGH"

            decision = "LIKELY PHISHING"

            recommended_action = "QUARANTINE"


        elif risk_score >= 25:

            risk_level = "MEDIUM"

            decision = "SUSPICIOUS"

            recommended_action = "WARN USER"


        else:

            risk_level = "LOW"

            decision = "LIKELY SAFE"

            recommended_action = "ALLOW"


        # ==================================================
        # CONFIDENCE
        # ==================================================

        evidence_count = len(
            reasons
        )


        if evidence_count >= 5:

            confidence = "HIGH"

        elif evidence_count >= 3:

            confidence = "MEDIUM"

        else:

            confidence = "LOW"


        # ==================================================
        # FINAL DECISION OBJECT
        # ==================================================

        return {

            "risk_score": risk_score,

            "risk_level": risk_level,

            "decision": decision,

            "confidence": confidence,

            "recommended_action":
                recommended_action,

            "component_scores": {

                "sender":
                    sender_score,

                "url":
                    url_score,

                "content":
                    content_score,

                "attachment":
                    attachment_score
            },

            "critical_indicators":
                critical_indicators,

            "reasons":
                reasons
        }
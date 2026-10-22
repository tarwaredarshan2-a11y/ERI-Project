import os


class AttachmentAnalysisAgent:

    def analyze(self, attachments):

        results = []

        dangerous_extensions = [
            ".exe",
            ".scr",
            ".bat",
            ".cmd",
            ".com",
            ".msi",
            ".vbs",
            ".vbe",
            ".js",
            ".jar",
            ".ps1",
            ".hta"
        ]

        macro_extensions = [
            ".docm",
            ".xlsm",
            ".pptm"
        ]

        archive_extensions = [
            ".zip",
            ".rar",
            ".7z"
        ]

        suspicious_keywords = [
            "invoice",
            "payment",
            "urgent",
            "verify",
            "account",
            "password",
            "document",
            "refund"
        ]

        for attachment in attachments:

            filename = attachment.get(
                "filename",
                "unknown"
            )

            content_type = attachment.get(
                "content_type",
                "unknown"
            )

            size = attachment.get(
                "size",
                0
            )

            filename_lower = filename.lower()

            extension = os.path.splitext(
                filename_lower
            )[1]

            risk_score = 0

            suspicious_indicators = []

            # Dangerous executable
            if extension in dangerous_extensions:

                risk_score += 60

                suspicious_indicators.append(
                    f"Dangerous executable file type: {extension}"
                )

            # Macro-enabled document
            if extension in macro_extensions:

                risk_score += 40

                suspicious_indicators.append(
                    f"Macro-enabled Office document: {extension}"
                )

            # Archive
            if extension in archive_extensions:

                risk_score += 20

                suspicious_indicators.append(
                    f"Compressed archive detected: {extension}"
                )

            # Double extension
            parts = filename_lower.split(".")

            if len(parts) >= 3:

                risk_score += 30

                suspicious_indicators.append(
                    "Multiple file extensions detected"
                )

            # Suspicious filename keywords
            detected_keywords = []

            for keyword in suspicious_keywords:

                if keyword in filename_lower:

                    detected_keywords.append(
                        keyword
                    )

            if detected_keywords:

                risk_score += 10

                suspicious_indicators.append(
                    "Suspicious filename keywords: "
                    + ", ".join(detected_keywords)
                )

            # Limit risk score
            risk_score = min(
                risk_score,
                100
            )

            results.append({

                "filename": filename,

                "extension": extension,

                "content_type": content_type,

                "size": size,

                "risk_score": risk_score,

                "suspicious_indicators":
                    suspicious_indicators
            })

        return results
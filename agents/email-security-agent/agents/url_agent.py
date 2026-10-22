class URLAnalysisAgent:

    def analyze(self, urls):

        results = []

        for url in urls:

            result = {
                "url": url,
                "protocol": "",
                "domain": "",
                "path": "",
                "is_https": False,
                "is_ip_address": False,
                "is_shortened": False,
                "suspicious_keywords": [],
                "suspicious_indicators": [],
                "risk_score": 0
            }

            # Parse URL
            from urllib.parse import urlparse

            parsed = urlparse(url)

            result["protocol"] = parsed.scheme.lower()
            result["domain"] = parsed.netloc.lower()
            result["path"] = parsed.path

            # HTTPS
            if result["protocol"] == "https":

                result["is_https"] = True

            else:

                result["suspicious_indicators"].append(
                    "URL does not use HTTPS"
                )

                result["risk_score"] += 15

            # Suspicious keywords
            suspicious_keywords = [
                "login",
                "signin",
                "verify",
                "account",
                "password",
                "security",
                "secure",
                "update",
                "confirm",
                "payment"
            ]

            for keyword in suspicious_keywords:

                if keyword in url.lower():

                    result["suspicious_keywords"].append(
                        keyword
                    )

            if result["suspicious_keywords"]:

                result["suspicious_indicators"].append(
                    "Suspicious keywords detected: "
                    + ", ".join(
                        result["suspicious_keywords"]
                    )
                )

                result["risk_score"] += 15

            # Multiple hyphens
            if result["domain"].count("-") >= 2:

                result["suspicious_indicators"].append(
                    "Domain contains multiple hyphens"
                )

                result["risk_score"] += 15

            # IP address
            import re

            ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

            if re.match(
                ip_pattern,
                result["domain"]
            ):

                result["is_ip_address"] = True

                result["suspicious_indicators"].append(
                    "URL uses an IP address instead of a domain"
                )

                result["risk_score"] += 25

            # URL shorteners
            shortened_domains = [
                "bit.ly",
                "tinyurl.com",
                "t.co",
                "goo.gl",
                "is.gd",
                "ow.ly"
            ]

            if result["domain"] in shortened_domains:

                result["is_shortened"] = True

                result["suspicious_indicators"].append(
                    "URL uses a URL shortening service"
                )

                result["risk_score"] += 20

            # @ symbol
            if "@" in url:

                result["suspicious_indicators"].append(
                    "URL contains @ symbol"
                )

                result["risk_score"] += 20

            # Limit score
            result["risk_score"] = min(
                result["risk_score"],
                100
            )

            results.append(result)

        return results
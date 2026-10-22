import time

class ThreatIntelEngine:
    def query_all(self, file_hash, file_name):
        time.sleep(0.2)
        return {
            "virustotal": {
                "detected": 68,
                "total_engines": 94,
                "score_text": "68/94 Security Vendors Flagged Malicious",
                "threat_label": "Trojan.GenericKD.68491",
                "status": "MALICIOUS"
            },
            "alienvault_otx": {
                "pulses_count": 14,
                "adversary": "APT29 (CozyBear) Campaign",
                "tags": ["cobalt-strike", "powershell-dropper"]
            },
            "abuseipdb": {
                "c2_ip": "185.220.101.5",
                "confidence_score": 100,
                "country": "Netherlands (Tor Exit Node)"
            }
        }

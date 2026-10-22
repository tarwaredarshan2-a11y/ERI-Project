class BayesianRiskEngine:
    def __init__(self, prior_probability=0.15):
        self.prior = prior_probability

    def calculate_posterior(self, evidence_list):
        prior_odds = self.prior / (1.0 - self.prior)
        cumulative_lr = 1.0
        details = []

        lr_map = {
            "pe_injection_api": (8.5, "Process Injection APIs in IAT (VirtualAllocEx/WriteProcessMemory)"),
            "high_entropy": (5.2, "Packed / Obfuscated Section Entropy (> 7.2)"),
            "yara_dropper_match": (12.0, "YARA Match: Obfuscated PowerShell Dropper"),
            "vt_positive_detection": (20.0, "VirusTotal: > 55/92 Security Vendors Flagged Malicious"),
            "c2_network_beacon": (15.0, "CAPE Sandbox: High-frequency outbound C2 Beaconing"),
            "registry_persistence": (6.0, "CAPE Sandbox: Unauthorized HKCU RunKey Persistence"),
            "masquerading_detected": (9.0, "MITRE T1036: Header Mismatch / Extension Spoofing")
        }

        for ev_key in evidence_list:
            if ev_key in lr_map:
                lr_val, desc = lr_map[ev_key]
                cumulative_lr *= lr_val
                details.append({"evidence": desc, "likelihood_ratio": lr_val})

        posterior_odds = prior_odds * cumulative_lr
        posterior_prob = posterior_odds / (1.0 + posterior_odds)
        
        ci_lower = max(0.01, posterior_prob - (0.05 * (1.0 - posterior_prob)))
        ci_upper = min(0.999, posterior_prob + (0.02 * (1.0 - posterior_prob)))

        return {
            "prior_probability": round(self.prior * 100, 2),
            "posterior_probability": round(posterior_prob * 100, 2),
            "confidence_interval": [round(ci_lower * 100, 2), round(ci_upper * 100, 2)],
            "cumulative_likelihood_ratio": round(cumulative_lr, 2),
            "evidence_breakdown": details
        }

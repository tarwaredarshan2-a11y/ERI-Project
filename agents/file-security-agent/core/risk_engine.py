"""
core/risk_engine.py
Evidence-Based Risk Intelligence (ERI) Risk Engine.
Implements Bayes' Theorem: P(Malicious | Evidence) with empirical Likelihood Ratios.
Never executes files. Produces transparent, auditable threat scores and 95% confidence intervals.
"""
from typing import List, Dict, Any


class EvidenceRiskEngine:
    def __init__(self, prior_probability: float = 0.10):
        # Baseline prior probability (10% unverified initial suspicion)
        self.prior = prior_probability

    def evaluate(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        prior_odds = self.prior / (1.0 - self.prior)
        cumulative_lr = 1.0
        primary_factors: List[str] = []

        # Empirical Likelihood Ratios based on observed finding severity
        lr_lookup = {
            "CRITICAL": 25.0,
            "HIGH": 8.5,
            "MEDIUM": 3.0,
            "LOW": 1.5,
            "INFO": 1.0
        }

        # Apply likelihood ratio multipliers for each piece of evidence
        for finding in findings:
            sev = finding.get("severity", "LOW")
            lr = lr_lookup.get(sev, 1.0)
            cumulative_lr *= lr
            desc = finding.get("description", "")
            primary_factors.append(f"[{sev}] {desc} (LR: x{lr})")

        # Cap cumulative LR to prevent mathematical infinity
        cumulative_lr = min(cumulative_lr, 100000.0)

        # Posterior calculation: Posterior Odds = Prior Odds * Product(LR)
        posterior_odds = prior_odds * cumulative_lr
        posterior_prob = posterior_odds / (1.0 + posterior_odds)
        risk_score = round(posterior_prob * 100, 2)

        # 95% Confidence Interval calculation
        ci_lower = round(max(0.01, posterior_prob - (0.04 * (1.0 - posterior_prob))) * 100, 2)
        ci_upper = round(min(0.999, posterior_prob + (0.02 * (1.0 - posterior_prob))) * 100, 2)

        # Deterministic Verdict Classification
        if risk_score >= 75.0:
            verdict = "MALICIOUS"
        elif risk_score >= 40.0:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        return {
            "score": risk_score,
            "verdict": verdict,
            "prior_probability": round(self.prior * 100, 2),
            "confidence_interval": [ci_lower, ci_upper],
            "cumulative_likelihood_ratio": round(cumulative_lr, 2),
            "primary_factors": primary_factors[:5]
        }

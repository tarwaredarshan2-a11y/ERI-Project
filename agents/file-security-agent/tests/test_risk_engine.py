"""
tests/test_risk_engine.py
Unit tests for the EvidenceRiskEngine.
Tests Bayesian scoring, Likelihood Ratio weights, deterministic verdict thresholds,
and confidence interval bounds.
"""
from core.risk_engine import EvidenceRiskEngine


def test_empty_findings_clean_verdict():
    engine = EvidenceRiskEngine(prior_probability=0.10)
    res = engine.evaluate([])
    assert res["verdict"] == "CLEAN"
    assert res["score"] == 10.0
    assert res["cumulative_likelihood_ratio"] == 1.0


def test_critical_finding_malicious_verdict():
    engine = EvidenceRiskEngine(prior_probability=0.10)
    findings = [
        {"severity": "CRITICAL", "description": "Process Injection APIs in IAT"},
        {"severity": "HIGH", "description": "High Section Entropy (>7.2)"}
    ]
    res = engine.evaluate(findings)
    assert res["verdict"] == "MALICIOUS"
    assert res["score"] >= 75.0
    assert len(res["confidence_interval"]) == 2
    assert res["confidence_interval"][0] <= res["score"] <= res["confidence_interval"][1]


def test_medium_finding_suspicious_verdict():
    engine = EvidenceRiskEngine(prior_probability=0.10)
    findings = [
        {"severity": "MEDIUM", "description": "Suspicious metadata tag"},
        {"severity": "MEDIUM", "description": "Malformed atom header"}
    ]
    res = engine.evaluate(findings)
    assert res["verdict"] == "SUSPICIOUS"
    assert 40.0 <= res["score"] < 75.0


def test_confidence_interval_bounds():
    engine = EvidenceRiskEngine(prior_probability=0.10)
    findings = [{"severity": "HIGH", "description": "Suspicious macro"}]
    res = engine.evaluate(findings)
    ci = res["confidence_interval"]
    assert 0.0 <= ci[0] <= 100.0
    assert 0.0 <= ci[1] <= 100.0
    assert ci[0] <= ci[1]

import json

from integrations.log_adapter import LogAdapter
from integrations.network_adapter import NetworkAdapter


def test_log_adapter_requires_external_ai_approval(tmp_path):
    log_path = tmp_path / "sample.log"
    log_path.write_text("login failure for user=alice from 192.0.2.5\n", encoding="utf-8")

    result = LogAdapter().analyze(log_path)

    assert result.status == "blocked"
    assert result.findings == []
    assert "sends log content to Google's Gemini API" in result.errors[0]


def test_log_adapter_maps_explicitly_approved_ai_result(tmp_path, monkeypatch):
    log_path = tmp_path / "sample.log"
    log_path.write_text("synthetic login failure\n", encoding="utf-8")
    monkeypatch.setenv("GEMINI_API_KEY", "test-placeholder")
    adapter = LogAdapter()
    monkeypatch.setattr(
        adapter,
        "_run_native",
        lambda content, key: {
            "status": "SUSPICIOUS",
            "threat_type": "Possible brute force",
            "risk_level": "HIGH",
            "reason": "Repeated failed logins.",
            "recommended_action": "Review account activity.",
        },
    )

    result = adapter.analyze(log_path, allow_external_ai=True)

    assert result.status == "completed"
    assert result.findings[0]["analysis_origin"].startswith("AI-generated")
    assert result.findings[0]["raw"]["risk_level"] == "HIGH"
    assert result.recommendations[0].endswith("(AI-generated; not executed): Review account activity.")


def test_network_adapter_blocks_real_dataset_not_supported(tmp_path):
    data_path = tmp_path / "network.json"
    data_path.write_text(json.dumps({"host": "192.0.2.1"}), encoding="utf-8")

    result = NetworkAdapter().analyze(data_path)

    assert result.status == "blocked"
    assert "hardcoded synthetic fixtures" in result.errors[0]


def test_network_adapter_requires_local_llm_and_marks_synthetic_output(tmp_path, monkeypatch):
    data_path = tmp_path / "network.json"
    evidence = {
        "host": "192.168.1.24",
        "destination": "185.220.101.7",
        "connections": 12,
        "protocol": "TCP",
        "interval_minutes": 5,
    }
    data_path.write_text(json.dumps(evidence), encoding="utf-8")
    adapter = NetworkAdapter()
    monkeypatch.setattr(
        adapter,
        "_run_native",
        lambda _: [
            {
                "type": "observation",
                "result": {"beacon_like": True},
                "text": "Synthetic fixture observation",
            },
            {"type": "final", "report": {"verdict": "suspicious"}},
        ],
    )

    blocked = adapter.analyze(data_path, synthetic=True)
    assert blocked.status == "blocked"

    monkeypatch.setenv("OLLAMA_HOST", "http://localhost:11434")
    result = adapter.analyze(
        data_path,
        synthetic=True,
        allow_local_llm=True,
    )

    assert result.status == "completed"
    assert len(result.findings) == 2
    assert result.metadata["analysis_origin"] == "synthetic; AI-generated"
    assert result.findings[0]["entities"][1]["value"] == "185.220.101.7"

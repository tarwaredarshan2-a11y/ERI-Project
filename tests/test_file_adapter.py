from types import SimpleNamespace

import pytest

from integrations.file_adapter import FileAdapter


def test_file_adapter_maps_native_file_agent_response(monkeypatch, tmp_path):
    calls = []
    (tmp_path / "agents" / "file-security-agent").mkdir(parents=True)

    class FakeOrchestrator:
        def run_investigation(self, **kwargs):
            calls.append(kwargs)
            return {
                "findings": [
                    {
                        "category": "SIGNATURE",
                        "description": "Synthetic test signature found.",
                        "evidence": "EICAR test pattern",
                        "severity": "CRITICAL",
                    }
                ],
                "indicators": [
                    {"indicator_type": "FILE_HASH", "value": "abc123", "context": "file"}
                ],
                "eri_event": {
                    "file_metadata": {"sha256": "abc123", "filename": "sample.txt"},
                    "risk_assessment": {"score": 98.0, "verdict": "MALICIOUS"},
                    "limitations": ["Native static analysis limitation."],
                },
                "format_analyzed": "TXT",
                "verdict": "MALICIOUS",
                "risk_score": 98.0,
                "intel": {"is_simulated": True},
                "sandbox": {"is_simulated": True},
                "soar": [{"status": "EXECUTED (simulated)"}],
            }

    monkeypatch.setattr(
        "integrations.file_adapter.importlib.import_module",
        lambda _: SimpleNamespace(AIOrchestrator=FakeOrchestrator),
    )
    result = FileAdapter(tmp_path).analyze_bytes(
        "sample.txt",
        b"synthetic bytes",
        requesting_agent="email-security-agent",
    )

    assert calls[0]["file_name"] == "sample.txt"
    assert calls[0]["file_bytes"] == b"synthetic bytes"
    assert calls[0]["source_agent"] == "email-security-agent"
    assert result.findings[0]["raw"]["description"] == "Synthetic test signature found."
    assert result.metadata["risk_assessment"]["score"] == 98.0
    assert "intel" not in result.to_dict()
    assert "sandbox" not in result.to_dict()
    assert "soar" not in result.to_dict()
    assert any("synthetic" in limitation.lower() for limitation in result.limitations)
    assert "no containment or remediation action was executed" in result.recommendations[0]


def test_file_adapter_reports_missing_project(tmp_path):
    adapter = FileAdapter(tmp_path)

    with pytest.raises(FileNotFoundError, match="File Agent project not found"):
        adapter.analyze_bytes("sample.txt", b"bytes")


def test_file_adapter_rejects_non_byte_content(tmp_path):
    (tmp_path / "agents" / "file-security-agent").mkdir(parents=True)
    adapter = FileAdapter(tmp_path)

    with pytest.raises(TypeError, match="must be bytes"):
        adapter.analyze_bytes("sample.txt", "not bytes")  # type: ignore[arg-type]


def test_file_adapter_calls_existing_static_agent():
    result = FileAdapter().analyze_bytes(
        "synthetic-test.txt",
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
        input_ref="synthetic:test-file",
    )

    assert result.status == "completed"
    assert result.source_agent == "file-security-agent"
    assert any(
        finding["raw"]["category"] == "SIGNATURE"
        for finding in result.findings
    )
    assert result.metadata["file_metadata"]["filename"] == "synthetic-test.txt"

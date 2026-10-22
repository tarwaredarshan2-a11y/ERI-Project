from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace

from eri_core.evidence_schema import AdapterResult, EvidenceRecord, FollowUpInput
from eri_core.orchestrator import ERIOrchestrator
from eri_core.correlation import correlate


class FakeEmailAdapter:
    def __init__(self, attachment_name="suspicious.xlsm", attachment_bytes=b"same content"):
        self.attachment_name = attachment_name
        self.attachment_bytes = attachment_bytes

    def analyze(self, path):
        filename_entity = {"type": "filename", "value": self.attachment_name}
        return AdapterResult(
            source_agent="email-security-agent",
            input_ref=f"email:{path.name}",
            status="completed",
            findings=[
                {
                    "type": "attachment_analysis",
                    "raw": {"filename": self.attachment_name, "risk_score": 40},
                    "entities": [filename_entity],
                }
            ],
            follow_ups=[
                FollowUpInput(
                    agent="file",
                    reason="Email Agent reported suspicious attachment metadata.",
                    input_ref=f"email:{path.name}#attachment:{self.attachment_name}",
                    filename=self.attachment_name,
                    content=self.attachment_bytes,
                )
            ],
        )


class FakeFileAdapter:
    def __init__(self, *, fail=False):
        self.calls = []
        self.fail = fail

    def analyze(self, path):
        self.calls.append(("file", path.name))
        if self.fail:
            raise RuntimeError("native file analysis failed")
        return AdapterResult(
            source_agent="file-security-agent",
            input_ref=f"file:{path.name}",
            status="completed",
            findings=[],
        )

    def analyze_bytes(self, filename, file_bytes, *, input_ref=None, requesting_agent=None):
        self.calls.append((filename, file_bytes, requesting_agent))
        return AdapterResult(
            source_agent="file-security-agent",
            input_ref=input_ref or f"file:{filename}",
            status="completed",
            findings=[
                {
                    "type": "SIGNATURE",
                    "raw": {
                        "category": "SIGNATURE",
                        "description": "Synthetic test signature found.",
                        "evidence": "synthetic marker",
                        "severity": "HIGH",
                    },
                    "entities": [{"type": "filename", "value": filename}],
                }
            ],
        )


def test_orchestrator_selects_file_agent_by_extension(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"synthetic file")
    file_adapter = FakeFileAdapter()
    email_adapter = FakeEmailAdapter()
    orchestrator = ERIOrchestrator(file_adapter=file_adapter, email_adapter=email_adapter)

    report = orchestrator.investigate(path)

    assert report["input_type"] == "file"
    assert file_adapter.calls == [("file", "sample.bin")]
    assert report["execution_trace"][0]["agent"] == "file-security-agent"
    assert email_adapter is not None


def test_orchestrator_delegates_flagged_email_attachment_and_correlates(tmp_path):
    email_path = tmp_path / "message.eml"
    email_path.write_bytes(b"synthetic email")
    file_adapter = FakeFileAdapter()
    orchestrator = ERIOrchestrator(
        email_adapter=FakeEmailAdapter("invoice.xlsm", b"synthetic payload"),
        file_adapter=file_adapter,
    )

    report = orchestrator.investigate(email_path, input_type="email", synthetic=True)

    assert [call["agent"] for call in report["execution_trace"]] == [
        "email-security-agent",
        "file-security-agent",
    ]
    assert file_adapter.calls == [
        ("invoice.xlsm", b"synthetic payload", "email-security-agent")
    ]
    assert {item["source_agent"] for item in report["evidence"]} == {
        "email-security-agent",
        "file-security-agent",
    }
    assert report["correlations"][0]["relationship"] == "shared_entity"
    assert report["correlations"][0]["causation"] == "not_established"
    assert report["data_origin"] == "synthetic (caller-declared)"
    assert report["assessment"]["combined_risk_score"] is None


def test_orchestrator_respects_agent_call_limit(tmp_path):
    email_path = tmp_path / "message.eml"
    email_path.write_bytes(b"synthetic email")
    file_adapter = FakeFileAdapter()
    orchestrator = ERIOrchestrator(
        email_adapter=FakeEmailAdapter(),
        file_adapter=file_adapter,
    )

    report = orchestrator.investigate(
        email_path,
        input_type="email",
        max_agent_calls=1,
    )

    assert file_adapter.calls == []
    assert [call["status"] for call in report["execution_trace"]] == [
        "completed",
        "skipped",
    ]
    assert "call limit" in report["execution_trace"][1]["skip_reason"].lower()
    assert report["assessment"]["status"] == "partial"


def test_orchestrator_rejects_oversized_input_before_agent_call(tmp_path, monkeypatch):
    path = tmp_path / "large.bin"
    path.write_bytes(b"small placeholder")
    file_adapter = FakeFileAdapter()
    monkeypatch.setattr(Path, "stat", lambda _: SimpleNamespace(st_size=50 * 1024 * 1024 + 1))

    report = ERIOrchestrator(file_adapter=file_adapter).investigate(path)

    assert file_adapter.calls == []
    assert report["assessment"]["status"] == "failed"
    assert "limit is 52428800 bytes" in report["errors"][0]


def test_orchestrator_records_adapter_errors(tmp_path):
    path = tmp_path / "payload.bin"
    path.write_bytes(b"file bytes")
    orchestrator = ERIOrchestrator(file_adapter=FakeFileAdapter(fail=True))

    report = orchestrator.investigate(path)

    assert report["assessment"]["status"] == "failed"
    assert report["execution_trace"][0]["status"] == "failed"
    assert "native file analysis failed" in report["errors"][0]
    assert report["agent_results"][0]["errors"] == ["RuntimeError: native file analysis failed"]


def test_orchestrator_selects_explicit_log_and_network_agents(tmp_path):
    class FakeOptInAdapter:
        def __init__(self, agent_name):
            self.agent_name = agent_name
            self.call = None

        def analyze(self, path, **kwargs):
            self.call = (path.name, kwargs)
            return AdapterResult(
                source_agent=self.agent_name,
                input_ref=f"{self.agent_name}:{path.name}",
                status="blocked",
                errors=["Explicit analysis gate is closed."],
            )

    log_path = tmp_path / "events.txt"
    network_path = tmp_path / "events.json"
    log_path.write_text("synthetic log", encoding="utf-8")
    network_path.write_text("{}", encoding="utf-8")
    log_adapter = FakeOptInAdapter("log-security-agent")
    network_adapter = FakeOptInAdapter("network-security-agent")
    orchestrator = ERIOrchestrator(
        log_adapter=log_adapter,
        network_adapter=network_adapter,
    )

    log_report = orchestrator.investigate(log_path, input_type="log")
    network_report = orchestrator.investigate(network_path, input_type="network")

    assert log_adapter.call == ("events.txt", {"allow_external_ai": False})
    assert network_adapter.call == (
        "events.json",
        {"synthetic": False, "allow_local_llm": False},
    )
    assert log_report["execution_trace"][0]["agent"] == "log-security-agent"
    assert network_report["execution_trace"][0]["agent"] == "network-security-agent"


def test_orchestrator_skips_repeated_unchanged_evidence(tmp_path):
    email_path = tmp_path / "message.eml"
    email_path.write_bytes(b"synthetic email")
    email_adapter = FakeEmailAdapter("same.xlsm", b"unchanged bytes")
    original_analyze = email_adapter.analyze

    def analyze_with_duplicate(path):
        result = original_analyze(path)
        result.follow_ups.append(result.follow_ups[0])
        return result

    email_adapter.analyze = analyze_with_duplicate
    file_adapter = FakeFileAdapter()
    report = ERIOrchestrator(
        email_adapter=email_adapter,
        file_adapter=file_adapter,
    ).investigate(email_path, input_type="email")

    assert len(file_adapter.calls) == 1
    assert [call["status"] for call in report["execution_trace"]] == [
        "completed",
        "completed",
        "skipped",
    ]
    assert report["errors"] == []
    assert report["assessment"]["status"] == "completed"


def test_correlation_uses_only_explicit_entities_and_source_times():
    first = EvidenceRecord(
        evidence_id="e1",
        source_agent="email-security-agent",
        input_ref="email:sample.eml",
        finding_type="email",
        raw_finding={"source": "native"},
        analysis_status="completed",
        entities=[{"type": "domain", "value": "Example.test"}],
        observed_at="2026-10-22T10:00:00+00:00",
    )
    second = EvidenceRecord(
        evidence_id="e2",
        source_agent="log-security-agent",
        input_ref="log:sample.log",
        finding_type="log",
        raw_finding={"source": "native"},
        analysis_status="completed",
        entities=[{"type": "domain", "value": "example.test"}],
        observed_at="2026-10-22T10:04:00+00:00",
    )

    relationships = correlate([first, second])

    assert [item["relationship"] for item in relationships] == [
        "shared_entity",
        "temporal_proximity",
    ]
    assert all(item["causation"] == "not_established" for item in relationships)


def test_real_email_to_file_workflow_uses_both_existing_agents(tmp_path):
    message = EmailMessage()
    message["From"] = "alerts@example.test"
    message["To"] = "analyst@example.test"
    message["Subject"] = "Synthetic security review"
    message.set_content("Please review the attached invoice.")
    message.add_attachment(
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
        maintype="application",
        subtype="octet-stream",
        filename="invoice.xlsm",
    )
    email_path = tmp_path / "synthetic_message.eml"
    email_path.write_bytes(message.as_bytes())

    report = ERIOrchestrator().investigate(
        email_path,
        input_type="email",
        synthetic=True,
    )

    assert report["assessment"]["status"] == "completed"
    assert {item["source_agent"] for item in report["evidence"]} == {
        "email-security-agent",
        "file-security-agent",
    }
    assert any(
        item["raw_finding"].get("category") == "SIGNATURE"
        for item in report["evidence"]
        if item["source_agent"] == "file-security-agent"
    )
    assert any(item["relationship"] == "shared_entity" for item in report["correlations"])
    assert report["data_origin"] == "synthetic (caller-declared)"

from email.message import EmailMessage

import pytest

from integrations.email_adapter import EmailAdapter


def _write_eml(tmp_path, *, attachment_name=None):
    message = EmailMessage()
    message["From"] = "Security <alerts@verify-login.example>"
    message["To"] = "analyst@example.test"
    message["Subject"] = "Urgent account verification"
    message["Date"] = "Thu, 22 Oct 2026 12:00:00 +0000"
    message.set_content("Verify your account immediately.")
    if attachment_name:
        message.add_attachment(
            b"SYNTHETIC ATTACHMENT BYTES",
            maintype="application",
            subtype="octet-stream",
            filename=attachment_name,
        )
    path = tmp_path / "sample.eml"
    path.write_bytes(message.as_bytes())
    return path


def test_email_adapter_maps_existing_agent_findings_and_attachment(tmp_path):
    path = _write_eml(tmp_path, attachment_name="invoice.xlsm")

    result = EmailAdapter().analyze(path)

    findings = {finding["type"]: finding["raw"] for finding in result.findings}
    assert result.status == "completed"
    assert result.source_agent == "email-security-agent"
    assert findings["sender_analysis"]["domain"] == "verify-login.example"
    assert findings["content_analysis"]["urgency_detected"] is True
    assert findings["attachment_analysis"][0]["filename"] == "invoice.xlsm"
    assert len(result.follow_ups) == 1
    assert result.follow_ups[0].filename == "invoice.xlsm"
    assert result.follow_ups[0].content == b"SYNTHETIC ATTACHMENT BYTES"
    assert result.follow_ups[0].input_ref.endswith("#attachment:invoice.xlsm")
    assert any(entity == {"type": "filename", "value": "invoice.xlsm"} for entity in result.entities)
    assert result.to_dict()["recommendations"][0].startswith(
        "Email Agent recommendation (not executed): "
    )


def test_email_adapter_does_not_schedule_unflagged_attachment(tmp_path):
    path = _write_eml(tmp_path, attachment_name="notes.txt")

    result = EmailAdapter().analyze(path)

    assert result.findings[3]["raw"][0]["risk_score"] == 0
    assert result.follow_ups == []


def test_email_adapter_reports_flagged_but_empty_attachment(tmp_path):
    path = _write_eml(tmp_path, attachment_name="invoice.xlsm")
    message = EmailMessage()
    message["From"] = "sender@example.test"
    message["To"] = "analyst@example.test"
    message.set_content("Review the attachment.")
    message.add_attachment(
        b"",
        maintype="application",
        subtype="octet-stream",
        filename="invoice.xlsm",
    )
    path.write_bytes(message.as_bytes())

    result = EmailAdapter().analyze(path)

    assert result.follow_ups == []
    assert any("was empty" in limitation for limitation in result.limitations)


def test_email_adapter_surfaces_missing_input_error(tmp_path):
    missing_path = tmp_path / "missing.eml"

    with pytest.raises(FileNotFoundError):
        EmailAdapter().analyze(missing_path)

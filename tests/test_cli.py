import json
import subprocess
import sys
from email.message import EmailMessage
from pathlib import Path


def test_cli_runs_synthetic_email_to_file_investigation(tmp_path):
    message = EmailMessage()
    message["From"] = "alerts@example.test"
    message["To"] = "analyst@example.test"
    message["Subject"] = "Synthetic attachment review"
    message.set_content("Please review the attached file.")
    message.add_attachment(
        b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
        maintype="application",
        subtype="octet-stream",
        filename="invoice.xlsm",
    )
    email_path = tmp_path / "synthetic.eml"
    email_path.write_bytes(message.as_bytes())
    repository_root = Path(__file__).resolve().parents[1]

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "eri_core.cli",
            str(email_path),
            "--kind",
            "email",
            "--synthetic",
        ],
        cwd=repository_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    assert report["assessment"]["status"] == "completed"
    assert {
        result["source_agent"] for result in report["agent_results"]
    } == {"email-security-agent", "file-security-agent"}

"""Adapter for the existing email parsing and phishing-analysis agents."""

from __future__ import annotations

import importlib.util
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from eri_core.evidence_schema import AdapterResult, FollowUpInput

SOURCE_AGENT = "email-security-agent"
LIMITATIONS = [
    "Email analysis uses the existing local heuristic agents; it does not verify sender identity or contact URLs.",
    "The existing email attachment analyzer evaluates metadata only; file content is analyzed separately by the File Agent.",
]


def _load_agent_class(agent_root: Path, module_name: str, class_name: str) -> type:
    module_path = agent_root / "agents" / f"{module_name}.py"
    spec = importlib.util.spec_from_file_location(
        f"_eri_email_{module_name}",
        module_path,
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load existing email agent: {module_path.name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, class_name)


def _parse_observed_at(message: Any) -> str | None:
    date_header = message.get("Date")
    if not date_header:
        return None
    try:
        timestamp = parsedate_to_datetime(date_header)
    except (TypeError, ValueError, OverflowError):
        return None
    if timestamp.tzinfo is None:
        return None
    return timestamp.isoformat()


def _safe_filename(filename: str, index: int) -> str:
    name = Path(filename.replace("\\", "/")).name
    return name or f"attachment-{index}"


class EmailAdapter:
    """Call existing email agents without invoking Gmail or writing attachments."""

    def __init__(self, project_root: str | Path | None = None) -> None:
        self.project_root = Path(project_root) if project_root else Path(__file__).resolve().parents[1]

    def analyze(self, email_path: str | Path) -> AdapterResult:
        path = Path(email_path)
        agent_root = self.project_root / "agents" / "email-security-agent"
        parser_class = _load_agent_class(agent_root, "parser_agent", "EmailParserAgent")
        sender_class = _load_agent_class(agent_root, "sender_agent", "SenderAnalysisAgent")
        url_class = _load_agent_class(agent_root, "url_agent", "URLAnalysisAgent")
        content_class = _load_agent_class(agent_root, "content_agent", "ContentAnalysisAgent")
        attachment_class = _load_agent_class(agent_root, "attachment_agent", "AttachmentAnalysisAgent")
        decision_class = _load_agent_class(agent_root, "decision_agent", "DecisionAgent")

        parsed_email = parser_class().parse_email(str(path))
        message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
        observed_at = _parse_observed_at(message)
        input_ref = f"email:{path.name}"

        sender_result = sender_class().analyze(parsed_email.get("sender", ""))
        url_results = url_class().analyze(parsed_email.get("urls", []))
        content_result = content_class().analyze(
            parsed_email.get("body", ""),
            parsed_email.get("subject", ""),
        )
        attachment_results = attachment_class().analyze(
            parsed_email.get("attachments", []),
        )
        decision_result = decision_class().decide(
            sender_result,
            url_results,
            content_result,
            attachment_results,
        )

        entities: list[dict[str, str]] = []
        sender_entities = []
        if sender_result.get("domain"):
            sender_entity = {"type": "domain", "value": sender_result["domain"]}
            entities.append(sender_entity)
            sender_entities.append(sender_entity)
        for result in url_results:
            if result.get("url"):
                entities.append({"type": "url", "value": result["url"]})
            if result.get("domain"):
                entities.append({"type": "domain", "value": result["domain"]})
        for attachment in attachment_results:
            if attachment.get("filename"):
                entities.append({"type": "filename", "value": attachment["filename"]})

        findings = [
            {"type": "sender_analysis", "raw": sender_result, "entities": sender_entities},
            {"type": "url_analysis", "raw": url_results, "entities": [
                entity for entity in entities if entity["type"] in {"url", "domain"}
            ]},
            {"type": "content_analysis", "raw": content_result, "entities": []},
            {"type": "attachment_analysis", "raw": attachment_results, "entities": [
                entity for entity in entities if entity["type"] == "filename"
            ]},
            {"type": "email_decision", "raw": decision_result, "entities": []},
        ]
        if observed_at:
            for finding in findings:
                finding["observed_at"] = observed_at

        follow_ups: list[FollowUpInput] = []
        limitations = LIMITATIONS.copy()
        mime_attachments = [
            part
            for part in message.iter_attachments()
            if part.get_filename()
        ]
        for index, native_result in enumerate(attachment_results, start=1):
            indicators = native_result.get("suspicious_indicators", [])
            if not indicators:
                continue
            if index > len(mime_attachments):
                limitations.append(
                    f"Suspicious attachment {native_result.get('filename', index)!r} had no matching MIME payload; "
                    "File Agent follow-up was not possible."
                )
                continue
            part = mime_attachments[index - 1]
            content = part.get_payload(decode=True) or b""
            if not content:
                limitations.append(
                    f"Suspicious attachment {native_result.get('filename', index)!r} was empty; "
                    "File Agent follow-up was not possible."
                )
                continue
            filename = _safe_filename(native_result.get("filename", ""), index)
            follow_ups.append(
                FollowUpInput(
                    agent="file",
                    reason=(
                        "The existing Email Agent reported suspicious attachment metadata: "
                        + "; ".join(str(value) for value in indicators)
                    ),
                    input_ref=f"{input_ref}#attachment:{filename}",
                    filename=filename,
                    content=content,
                )
            )

        recommendations = []
        native_recommendation = decision_result.get("recommended_action")
        if native_recommendation:
            recommendations.append(
                f"Email Agent recommendation (not executed): {native_recommendation}"
            )

        return AdapterResult(
            source_agent=SOURCE_AGENT,
            input_ref=input_ref,
            status="completed",
            findings=findings,
            entities=entities,
            limitations=limitations,
            recommendations=recommendations,
            follow_ups=follow_ups,
        )

"""Bounded orchestrator for evidence-led ERI investigations."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from eri_core.correlation import CORRELATION_LIMITATION, correlate
from eri_core.evidence_schema import AdapterResult, EvidenceRecord, FollowUpInput
from eri_core.investigation_state import InvestigationState, utc_now
from integrations.email_adapter import EmailAdapter
from integrations.file_adapter import FileAdapter
from integrations.log_adapter import LogAdapter
from integrations.network_adapter import NetworkAdapter

AGENT_LIMIT = 16
MAX_INPUT_BYTES = 50 * 1024 * 1024


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _reference(input_type: str, filename: str) -> str:
    return f"{input_type}:{Path(filename).name}"


def _detect_input_type(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".eml":
        return "email"
    if suffix in {".log"}:
        return "log"
    if suffix in {".pcap", ".pcapng", ".json", ".jsonl"}:
        return "network"
    return "file"


def _safe_error(error: Exception) -> str:
    message = f"{type(error).__name__}: {error}"
    for name in ("GEMINI_API_KEY", "GOOGLE_API_KEY"):
        secret = os.getenv(name)
        if secret:
            message = message.replace(secret, "[REDACTED]")
    return message


class ERIOrchestrator:
    """Select an initial agent, record calls, and allow bounded follow-ups."""

    def __init__(
        self,
        *,
        email_adapter: EmailAdapter | None = None,
        file_adapter: FileAdapter | None = None,
        log_adapter: LogAdapter | None = None,
        network_adapter: NetworkAdapter | None = None,
    ) -> None:
        self.email_adapter = email_adapter if email_adapter is not None else EmailAdapter()
        self.file_adapter = file_adapter if file_adapter is not None else FileAdapter()
        self.log_adapter = log_adapter if log_adapter is not None else LogAdapter()
        self.network_adapter = network_adapter if network_adapter is not None else NetworkAdapter()

    def investigate(
        self,
        input_path: str | Path,
        *,
        input_type: str = "auto",
        max_agent_calls: int = 5,
        synthetic: bool = False,
        allow_external_ai: bool = False,
        allow_local_llm: bool = False,
        allow_local_analysis: bool = False,
    ) -> dict[str, Any]:
        if (
            isinstance(max_agent_calls, bool)
            or not isinstance(max_agent_calls, int)
            or not 1 <= max_agent_calls <= AGENT_LIMIT
        ):
            raise ValueError(f"max_agent_calls must be between 1 and {AGENT_LIMIT}.")

        path = Path(input_path)
        selected_type = _detect_input_type(path) if input_type == "auto" else input_type.lower()
        if selected_type not in {"email", "file", "log", "network"}:
            raise ValueError("input_type must be auto, email, file, log, or network.")

        state = InvestigationState(
            input_type=selected_type,
            input_ref=_reference(selected_type, path.name),
            data_origin="synthetic (caller-declared)" if synthetic else "caller-supplied (origin unverified)",
        )
        try:
            input_size = path.stat().st_size
            if input_size > MAX_INPUT_BYTES:
                state.errors.append(
                    f"Input is {input_size} bytes; ERI limit is {MAX_INPUT_BYTES} bytes. No agent was called."
                )
                state.limitations.append("Oversized input was rejected before parsing or analysis.")
                return self._build_report(state, [])
            input_bytes = path.read_bytes()
        except OSError as error:
            state.errors.append(_safe_error(error))
            state.limitations.append("The input could not be read; no agent analysis was performed.")
            return self._build_report(state, [])

        initial_reason = f"Input type selected as {selected_type} from extension or explicit caller selection."
        initial_result = self._invoke_initial(
            selected_type,
            path,
            max_agent_calls=max_agent_calls,
            reason=initial_reason,
            fingerprint=_sha256(input_bytes),
            synthetic=synthetic,
            allow_external_ai=allow_external_ai,
            allow_local_llm=allow_local_llm,
            allow_local_analysis=allow_local_analysis,
            state=state,
        )

        # Connected Email -> File Attachment Follow-Up
        if initial_result and selected_type == "email":
            for follow_up in initial_result.follow_ups:
                if state._calls_started >= max_agent_calls:
                    self._record_skipped_follow_up(
                        state,
                        follow_up,
                        max_agent_calls,
                        "The email attachment was not analyzed because the investigation call limit was reached.",
                    )
                    continue
                self._invoke_file_follow_up(
                    follow_up,
                    max_agent_calls=max_agent_calls,
                    state=state,
                )

        state.limitations.append(CORRELATION_LIMITATION)
        correlations = correlate(state.evidence)
        return self._build_report(state, correlations)

    def _invoke_initial(
        self,
        input_type: str,
        path: Path,
        *,
        max_agent_calls: int,
        reason: str,
        fingerprint: str,
        synthetic: bool,
        allow_external_ai: bool,
        allow_local_llm: bool,
        allow_local_analysis: bool,
        state: InvestigationState,
    ) -> AdapterResult | None:
        adapters = {
            "email": (self.email_adapter, "email-security-agent"),
            "file": (self.file_adapter, "file-security-agent"),
            "log": (self.log_adapter, "log-security-agent"),
            "network": (self.network_adapter, "network-security-agent"),
        }
        adapter, agent_name = adapters[input_type]
        trace_index = state.reserve_call(
            agent=agent_name,
            reason=reason,
            input_ref=state.input_ref,
            fingerprint=fingerprint,
            max_agent_calls=max_agent_calls,
            trigger=f"Artifact ingestion: {path.name}",
            action=f"Primary {agent_name} triage and inspection",
        )
        if trace_index is None:
            return None

        try:
            if input_type == "email":
                result = adapter.analyze(path)
            elif input_type == "file":
                result = adapter.analyze(path)
            elif input_type == "log":
                if allow_local_analysis:
                    result = adapter.analyze(
                        path,
                        allow_external_ai=allow_external_ai,
                        allow_local_analysis=True,
                    )
                else:
                    result = adapter.analyze(path, allow_external_ai=allow_external_ai)
            else:
                result = adapter.analyze(
                    path,
                    synthetic=synthetic,
                    allow_local_llm=allow_local_llm,
                )
        except Exception as error:
            safe_error = _safe_error(error)
            result = AdapterResult(
                source_agent=agent_name,
                input_ref=state.input_ref,
                status="failed",
                errors=[safe_error],
            )
        self._record_result(state, trace_index, result)
        return result

    def _invoke_file_follow_up(
        self,
        follow_up: FollowUpInput,
        *,
        max_agent_calls: int,
        state: InvestigationState,
    ) -> None:
        fingerprint = _sha256(follow_up.filename.encode("utf-8") + b"\0" + follow_up.content)
        trace_index = state.reserve_call(
            agent="file-security-agent",
            reason=follow_up.reason,
            input_ref=follow_up.input_ref,
            fingerprint=fingerprint,
            max_agent_calls=max_agent_calls,
            trigger=f"Suspicious attachment extracted from {follow_up.input_ref}",
            action=f"Deep static analysis of {follow_up.filename}",
        )
        if trace_index is None:
            return
        try:
            result = self.file_adapter.analyze_bytes(
                follow_up.filename,
                follow_up.content,
                input_ref=follow_up.input_ref,
                requesting_agent="email-security-agent",
            )
        except Exception as error:
            result = AdapterResult(
                source_agent="file-security-agent",
                input_ref=follow_up.input_ref,
                status="failed",
                errors=[_safe_error(error)],
            )
        self._record_result(state, trace_index, result)

    @staticmethod
    def _record_skipped_follow_up(
        state: InvestigationState,
        follow_up: FollowUpInput,
        max_agent_calls: int,
        reason: str,
    ) -> None:
        state.execution_trace.append(
            {
                "timestamp": utc_now(),
                "trigger": f"Attachment follow-up for {follow_up.filename}",
                "reason": follow_up.reason,
                "target_agent": "file-security-agent",
                "agent": "file-security-agent",
                "action": "Static inspection of email attachment",
                "outcome": "skipped",
                "input_ref": follow_up.input_ref,
                "input_sha256": _sha256(follow_up.content),
                "status": "skipped",
                "skip_reason": reason,
                "error": None,
                "call_limit": max_agent_calls,
                "finding_count": 0,
                "supporting_evidence": [],
                "duration_ms": 0.0,
            }
        )
        state.limitations.append(reason)

    @staticmethod
    def _record_result(
        state: InvestigationState,
        trace_index: int,
        result: AdapterResult,
    ) -> None:
        findings = result.findings
        state.agent_results.append(result.to_dict())
        state.limitations.extend(result.limitations)
        state.recommendations.extend(result.recommendations)

        evidence_summaries = []
        for finding in findings:
            raw = finding.get("raw")
            if raw is None:
                continue
            desc = ""
            if isinstance(raw, dict):
                desc = raw.get("description") or raw.get("threat_type") or raw.get("verdict") or ""
            summary_str = f"[{finding.get('type', 'finding')}] {desc}".strip()
            evidence_summaries.append(summary_str)

            state.evidence.append(
                EvidenceRecord(
                    evidence_id=f"EVD-{uuid4().hex[:12].upper()}",
                    source_agent=result.source_agent,
                    input_ref=result.input_ref,
                    finding_type=str(finding.get("type", "agent_finding")),
                    raw_finding=raw,
                    analysis_status=result.status,
                    errors=list(result.errors),
                    entities=list(finding.get("entities", [])),
                    observed_at=finding.get("observed_at"),
                    limitations=list(result.limitations),
                )
            )

        state.finish_call(
            trace_index,
            status=result.status,
            finding_count=len(findings),
            error="; ".join(result.errors) if result.errors else None,
            supporting_evidence=evidence_summaries[:5] or [f"{len(findings)} source finding group(s)"],
        )

    @staticmethod
    def _build_report(
        state: InvestigationState,
        correlations: list[dict[str, object]],
    ) -> dict[str, Any]:
        statuses = [item.get("status") for item in state.agent_results]
        completed = statuses.count("completed")
        limit_skipped = any(
            item.get("status") == "skipped"
            and "limit" in str(item.get("skip_reason", "")).lower()
            for item in state.execution_trace
        )
        if statuses and completed == len(statuses) and not state.errors and not limit_skipped:
            status = "completed"
        elif completed:
            status = "partial"
        elif statuses or state.errors:
            status = "failed"
        else:
            status = "failed"

        severity_values = {
            "INFO": 0,
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4,
        }
        observed_severities = [
            str(record.raw_finding.get("severity", "")).upper()
            for record in state.evidence
            if isinstance(record.raw_finding, dict)
        ]
        highest = max(
            (value for value in observed_severities if value in severity_values),
            key=severity_values.get,
            default=None,
        )
        severity_text = (
            f"Highest source-reported severity: {highest}."
            if highest
            else "No source severity was supplied; ERI did not assign one."
        )
        summary = (
            f"{len(state.evidence)} source finding(s) were recorded across "
            f"{completed} completed agent run(s). {severity_text}"
        )
        source_assessments = [
            {
                "agent": result["source_agent"],
                "input_ref": result["input_ref"],
                "status": result["status"],
                "assessment": result["metadata"],
            }
            for result in state.agent_results
            if result.get("metadata")
        ]

        # Separated Interpretations derived strictly from observed correlations
        interpretations = []
        for rel in correlations:
            if rel.get("relationship") == "shared_entity":
                interpretations.append(
                    {
                        "hypothesis": (
                            f"Shared {rel.get('entity_type')} '{rel.get('entity_value')}' observed "
                            f"across {', '.join(rel.get('source_agents', []))} indicates potential infrastructure overlap."
                        ),
                        "basis": rel.get("explanation"),
                        "causation": "not_established",
                        "supporting_evidence_ids": rel.get("evidence_ids", []),
                    }
                )
            elif rel.get("relationship") == "temporal_proximity":
                interpretations.append(
                    {
                        "hypothesis": (
                            f"Temporal proximity (Δt={rel.get('observed_delta_seconds')}s) observed "
                            f"between {', '.join(rel.get('source_agents', []))} suggests contemporaneous activity."
                        ),
                        "basis": rel.get("explanation"),
                        "causation": "not_established",
                        "supporting_evidence_ids": rel.get("evidence_ids", []),
                    }
                )

        report = state.to_dict()
        report["assessment"] = {
            "status": status,
            "summary": summary,
            "source_assessments": source_assessments,
            "combined_risk_score": None,
            "combined_risk_score_note": (
                "ERI does not calculate a combined risk score; source assessments remain separate."
            ),
            "observations": [r.to_dict() for r in state.evidence],
            "correlations": correlations,
            "interpretations": interpretations,
            "uncertainty": {
                "errors": state.errors,
                "limitations": list(dict.fromkeys(state.limitations)),
            },
            "recommendations": [
                {"action": rec, "status": "PROPOSED (NOT EXECUTED)"}
                for rec in dict.fromkeys(state.recommendations)
            ],
        }
        report["correlations"] = correlations
        report["limitations"] = list(dict.fromkeys(state.limitations))
        report["recommendations"] = list(dict.fromkeys(state.recommendations))
        return report

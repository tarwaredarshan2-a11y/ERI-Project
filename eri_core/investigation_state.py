"""In-memory investigation state and structured execution trace."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from eri_core.evidence_schema import EvidenceRecord


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class InvestigationState:
    input_type: str
    input_ref: str
    data_origin: str
    investigation_id: str = field(default_factory=lambda: f"INV-{uuid4().hex[:12].upper()}")
    evidence: list[EvidenceRecord] = field(default_factory=list)
    agent_results: list[dict[str, Any]] = field(default_factory=list)
    execution_trace: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)
    _call_fingerprints: set[tuple[str, str]] = field(default_factory=set, repr=False)
    _calls_started: int = field(default=0, repr=False)
    _call_start_times: dict[int, float] = field(default_factory=dict, repr=False)

    def reserve_call(
        self,
        *,
        agent: str,
        reason: str,
        input_ref: str,
        fingerprint: str,
        max_agent_calls: int,
        trigger: str | None = None,
        action: str | None = None,
    ) -> int | None:
        key = (agent, fingerprint)
        status = "running"
        detail = None
        if self._calls_started >= max_agent_calls:
            status = "skipped"
            detail = f"Investigation call limit ({max_agent_calls}) reached."
        elif key in self._call_fingerprints:
            status = "skipped"
            detail = "The same agent/input evidence was already analyzed."
        else:
            self._call_fingerprints.add(key)
            self._calls_started += 1

        resolved_trigger = trigger or f"Artifact ingestion: {input_ref}"
        resolved_action = action or f"Run {agent} forensic inspection"

        trace_entry = {
            "timestamp": utc_now(),
            "trigger": resolved_trigger,
            "reason": reason,
            "target_agent": agent,
            "agent": agent,  # Preserved for compatibility
            "action": resolved_action,
            "outcome": status,
            "status": status,  # Preserved for compatibility
            "input_ref": input_ref,
            "input_sha256": fingerprint,
            "skip_reason": detail if status == "skipped" else None,
            "error": None,
            "finding_count": 0,
            "supporting_evidence": [],
            "duration_ms": 0.0,
        }
        self.execution_trace.append(trace_entry)
        index = len(self.execution_trace) - 1
        self._call_start_times[index] = time.perf_counter()

        if status == "skipped":
            if detail and "call limit" in detail.lower():
                self.limitations.append(detail)
            return None
        return index

    def finish_call(
        self,
        trace_index: int,
        *,
        status: str,
        finding_count: int = 0,
        error: str | None = None,
        supporting_evidence: list[str] | None = None,
    ) -> None:
        entry = self.execution_trace[trace_index]
        start_t = self._call_start_times.pop(trace_index, None)
        duration_ms = round((time.perf_counter() - start_t) * 1000.0, 1) if start_t else 0.0

        entry["status"] = status
        entry["outcome"] = status
        entry["completed_at"] = utc_now()
        entry["finding_count"] = finding_count
        entry["duration_ms"] = duration_ms
        entry["supporting_evidence"] = (
            supporting_evidence if supporting_evidence is not None
            else [f"{finding_count} source finding group(s) recorded"]
        )
        entry["error"] = error
        if error:
            self.errors.append(error)

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "input_type": self.input_type,
            "input_ref": self.input_ref,
            "data_origin": self.data_origin,
            "evidence": [record.to_dict() for record in self.evidence],
            "agent_results": self.agent_results,
            "execution_trace": self.execution_trace,
            "errors": self.errors,
            "limitations": list(dict.fromkeys(self.limitations)),
            "recommendations": list(dict.fromkeys(self.recommendations)),
        }

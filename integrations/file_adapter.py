"""Adapter for the existing File Agent's in-process static analysis entry point."""

from __future__ import annotations

import importlib
import sys
import threading
from pathlib import Path
from typing import Any

from eri_core.evidence_schema import AdapterResult

SOURCE_AGENT = "file-security-agent"
IMPORT_LOCK = threading.RLock()
LIMITATIONS = [
    "The File Agent performs static analysis only; ERI does not execute uploaded or attached files.",
    "File Agent threat-intelligence and sandbox fields are synthetic and excluded from ERI evidence.",
    "File Agent SOAR action statuses are generated recommendations/simulations; ERI does not execute response actions.",
]


def _as_dict(value: Any) -> Any:
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {key: _as_dict(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_as_dict(item) for item in value]
    return value


class FileAdapter:
    """Run the File Agent directly, without requiring its HTTP service."""

    def __init__(self, project_root: str | Path | None = None) -> None:
        self.project_root = Path(project_root) if project_root else Path(__file__).resolve().parents[1]
        self.agent_root = self.project_root / "agents" / "file-security-agent"

    def analyze(self, file_path: str | Path, *, requesting_agent: str = "eri-orchestrator") -> AdapterResult:
        path = Path(file_path)
        return self.analyze_bytes(
            path.name,
            path.read_bytes(),
            input_ref=f"file:{path.name}",
            requesting_agent=requesting_agent,
        )

    def analyze_bytes(
        self,
        filename: str,
        file_bytes: bytes,
        *,
        input_ref: str | None = None,
        requesting_agent: str = "eri-orchestrator",
    ) -> AdapterResult:
        if not filename:
            raise ValueError("A filename is required for File Agent analysis.")
        if not isinstance(file_bytes, bytes):
            raise TypeError("File Agent input must be bytes.")
        if not self.agent_root.is_dir():
            raise FileNotFoundError(f"File Agent project not found: {self.agent_root}")

        reference = input_ref or f"file:{Path(filename).name}"
        with IMPORT_LOCK:
            module_prefixes = ("core", "engines")
            saved_modules = {
                name: module
                for name, module in sys.modules.items()
                if any(name == prefix or name.startswith(f"{prefix}.") for prefix in module_prefixes)
            }
            for name in saved_modules:
                sys.modules.pop(name, None)
            agent_root = str(self.agent_root.resolve())
            sys.path.insert(0, agent_root)
            try:
                module = importlib.import_module("core.orchestrator")
                native_result = module.AIOrchestrator().run_investigation(
                    file_name=Path(filename).name,
                    file_bytes=file_bytes,
                    attack_scenario="ERI static investigation",
                    source_agent=requesting_agent,
                )
            finally:
                sys.path.remove(agent_root)
                for name in tuple(sys.modules):
                    if any(
                        name == prefix or name.startswith(f"{prefix}.")
                        for prefix in module_prefixes
                    ):
                        sys.modules.pop(name, None)
                sys.modules.update(saved_modules)

        event = _as_dict(native_result.get("eri_event", {}))
        event_metadata = event.get("file_metadata", {})
        hash_value = event_metadata.get("sha256")
        entities = [{"type": "filename", "value": Path(filename).name}]
        if hash_value:
            entities.append({"type": "sha256", "value": hash_value})
        for indicator in native_result.get("indicators", []):
            value = indicator.get("value")
            indicator_type = indicator.get("indicator_type", "").lower()
            if value and indicator_type:
                entities.append({"type": indicator_type, "value": str(value)})

        findings = [
            {
                "type": finding.get("category", "file_finding"),
                "raw": _as_dict(finding),
                "entities": entities,
            }
            for finding in native_result.get("findings", [])
        ]
        limitations = list(LIMITATIONS)
        limitations.extend(event.get("limitations", []))

        return AdapterResult(
            source_agent=SOURCE_AGENT,
            input_ref=reference,
            status="completed",
            findings=findings,
            entities=entities,
            limitations=list(dict.fromkeys(limitations)),
            recommendations=[
                "Review the static findings manually; no containment or remediation action was executed."
            ],
            metadata={
                "format_analyzed": native_result.get("format_analyzed"),
                "file_metadata": event_metadata,
                "risk_assessment": event.get("risk_assessment", {}),
                "verdict": native_result.get("verdict"),
                "risk_score": native_result.get("risk_score"),
                "assessment_source": SOURCE_AGENT,
            },
        )

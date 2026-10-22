"""Report exporter for ERI investigations: produces human-readable Markdown SOC reports."""

from __future__ import annotations

import json
from typing import Any


def generate_soc_markdown_report(report: dict[str, Any]) -> str:
    """Format an ERI investigation report as a professional SOC analyst incident briefing."""
    inv_id = report.get("investigation_id", "INV-UNKNOWN")
    input_ref = report.get("input_ref", "Unknown artifact")
    data_origin = report.get("data_origin", "Unspecified")
    assessment = report.get("assessment", {})
    status = assessment.get("status", "UNKNOWN").upper()
    summary = assessment.get("summary", "No summary available.")

    trace = report.get("execution_trace", [])
    evidence = report.get("evidence", [])
    correlations = report.get("correlations", [])
    interpretations = assessment.get("interpretations", [])
    limitations = report.get("limitations", [])
    errors = report.get("errors", [])
    recommendations = report.get("recommendations", [])

    lines = [
        f"# ERI INCIDENT INVESTIGATION BRIEFING",
        f"**Case Reference:** `{inv_id}`  ",
        f"**Target Artifact:** `{input_ref}`  ",
        f"**Investigation Status:** `{status}`  ",
        f"**Data Provenance:** `{data_origin}`  ",
        f"**Report Generated:** `{report.get('execution_trace', [{}])[0].get('timestamp', 'N/A')}`  ",
        "",
        "---",
        "",
        "## 1. EXECUTIVE ASSESSMENT SUMMARY",
        f"{summary}",
        "",
        "> **Methodology Note:** ERI coordinates independent specialist agents. Correlations represent explicit entity overlap or temporal proximity; causation is not established. No automated quarantine or remediation actions were executed.",
        "",
        "---",
        "",
        "## 2. STRUCTURED AGENT EXECUTION TRACE",
        "| Step | Target Agent | Trigger | Action | Outcome | Duration |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for idx, call in enumerate(trace, start=1):
        agent = call.get("target_agent", call.get("agent", "unknown"))
        trigger = call.get("trigger", "Artifact ingestion")
        action = call.get("action", "Analysis")
        outcome = call.get("outcome", call.get("status", "unknown")).upper()
        dur = f"{call.get('duration_ms', 0.0)} ms"
        lines.append(f"| {idx:02d} | `{agent}` | {trigger} | {action} | **{outcome}** | {dur} |")

    lines.extend([
        "",
        "---",
        "",
        f"## 3. PRIMARY EVIDENCE REGISTRY ({len(evidence)} Findings)",
    ])

    for idx, ev in enumerate(evidence, start=1):
        ev_id = ev.get("evidence_id", f"EVD-{idx}")
        agent = ev.get("source_agent", "unknown")
        ftype = ev.get("finding_type", "observation")
        status = ev.get("analysis_status", "unknown").upper()
        raw = ev.get("raw_finding", {})
        desc = raw.get("description") or raw.get("verdict") or raw.get("threat_type") or "Finding recorded."
        sev = raw.get("severity", "NOT SPECIFIED")

        lines.extend([
            f"### Finding {idx:02d}: `{ev_id}` · `{agent}`",
            f"- **Finding Type:** `{ftype}` | **Severity:** `{sev}` | **Status:** `{status}`",
            f"- **Observation:** {desc}",
            f"- **Provenance:** `{ev.get('input_ref')}`",
        ])
        entities = ev.get("entities", [])
        if entities:
            ent_str = ", ".join(f"`{e.get('type')}: {e.get('value')}`" for e in entities)
            lines.append(f"- **Extracted Entities:** {ent_str}")
        lines.append("")

    lines.extend([
        "---",
        "",
        f"## 4. CROSS-AGENT CORRELATIONS ({len(correlations)} Relationships)",
    ])

    if not correlations:
        lines.append("No explicit cross-agent entity overlap or temporal proximity was observed.\n")
    else:
        for idx, rel in enumerate(correlations, start=1):
            rtype = rel.get("relationship", "relationship").replace("_", " ").title()
            expl = rel.get("explanation", "")
            lines.extend([
                f"**Relationship {idx:02d}: {rtype}**",
                f"- **Basis:** {expl}",
                f"- **Evidence IDs:** {', '.join(f'`{eid}`' for eid in rel.get('evidence_ids', []))}",
                f"- **Agents:** {', '.join(f'`{a}`' for a in rel.get('source_agents', []))}",
                f"- **Causation Status:** `NOT ESTABLISHED`",
                "",
            ])

    lines.extend([
        "---",
        "",
        "## 5. SEPARATED INTERPRETATIONS & HYPOTHESES",
    ])
    if not interpretations:
        lines.append("No multi-source interpretations were formed from the available evidence.\n")
    else:
        for idx, inter in enumerate(interpretations, start=1):
            lines.extend([
                f"{idx}. **Hypothesis:** {inter.get('hypothesis')}",
                f"   - *Basis:* {inter.get('basis')}",
                f"   - *Causation:* Not established (requires analyst confirmation)",
            ])

    lines.extend([
        "",
        "---",
        "",
        "## 6. UNCERTAINTY, ERRORS & OPERATIONAL BOUNDARIES",
    ])
    if errors:
        lines.append("**Encountered Errors:**")
        for err in errors:
            lines.append(f"- ❌ `{err}`")
    if limitations:
        lines.append("\n**Operational Limitations:**")
        for lim in limitations:
            lines.append(f"- ⚠️ {lim}")
    if not errors and not limitations:
        lines.append("No investigation-level errors or limitations recorded.")

    lines.extend([
        "",
        "---",
        "",
        "## 7. PROPOSED COUNTERMEASURES (NOT EXECUTED)",
    ])
    if not recommendations:
        lines.append("No automated countermeasures were proposed.\n")
    else:
        for idx, rec in enumerate(recommendations, start=1):
            rec_text = rec.get("action", rec) if isinstance(rec, dict) else str(rec)
            lines.append(f"{idx}. [ ] **PROPOSED:** {rec_text}")

    lines.extend([
        "",
        "---",
        "*Report generated by ERI (Evidence-based Risk Intelligence). Verification by human security analyst required prior to enforcement.*",
    ])

    return "\n".join(lines)

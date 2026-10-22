"""Explicit evidence relationships; overlap and timing are not causal proof."""

from __future__ import annotations

import html
from datetime import datetime
from itertools import combinations
from typing import Any

from eri_core.evidence_schema import EvidenceRecord, normalize_entities

CORRELATION_LIMITATION = (
    "Correlations identify exact entity overlap or temporal proximity only; "
    "they do not establish causation."
)


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if timestamp.tzinfo is None:
        return None
    return timestamp


def correlate(
    evidence: list[EvidenceRecord],
    *,
    temporal_window_seconds: int = 300,
) -> list[dict[str, object]]:
    """Correlate findings only on exact normalized entities or source times."""
    if temporal_window_seconds < 0:
        raise ValueError("temporal_window_seconds must be non-negative.")

    relationships: list[dict[str, object]] = []
    for first, second in combinations(evidence, 2):
        if first.source_agent == second.source_agent:
            continue
        first_entities = normalize_entities(first.entities)
        second_entities = normalize_entities(second.entities)
        second_values = {(entity["type"], entity["value"]) for entity in second_entities}
        matched_values: set[tuple[str, str]] = set()
        for entity in first_entities:
            key = (entity["type"], entity["value"])
            if key in second_values and key not in matched_values:
                matched_values.add(key)
                relationships.append(
                    {
                        "relationship": "shared_entity",
                        "entity_type": entity["type"],
                        "entity_value": entity["value"],
                        "evidence_ids": [first.evidence_id, second.evidence_id],
                        "source_agents": [first.source_agent, second.source_agent],
                        "explanation": (
                            f"Both source findings explicitly reference the same "
                            f"{entity['type']} value."
                        ),
                        "causation": "not_established",
                    }
                )

        first_time = _parse_timestamp(first.observed_at)
        second_time = _parse_timestamp(second.observed_at)
        if first_time and second_time:
            delta = abs((first_time - second_time).total_seconds())
            if delta <= temporal_window_seconds:
                relationships.append(
                    {
                        "relationship": "temporal_proximity",
                        "window_seconds": temporal_window_seconds,
                        "observed_delta_seconds": delta,
                        "evidence_ids": [first.evidence_id, second.evidence_id],
                        "source_agents": [first.source_agent, second.source_agent],
                        "explanation": (
                            "Source-reported observation times fall within the configured "
                            "window; timing alone does not prove a shared event."
                        ),
                        "causation": "not_established",
                    }
                )
    return relationships


def generate_correlation_graph_dot(
    evidence: list[dict[str, Any] | EvidenceRecord],
    correlations: list[dict[str, Any]],
) -> str:
    """Generate Graphviz DOT syntax formatted for IBM Carbon SOC dark theme visualization."""
    agent_colors = {
        "email-security-agent": {"fill": "#0f62fe", "text": "#ffffff", "border": "#4589ff"},
        "file-security-agent": {"fill": "#8a3ffc", "text": "#ffffff", "border": "#a56eff"},
        "network-security-agent": {"fill": "#0072c3", "text": "#ffffff", "border": "#1192e8"},
        "log-security-agent": {"fill": "#007d79", "text": "#ffffff", "border": "#009d9a"},
    }

    lines = [
        "digraph ERI_Evidence_Graph {",
        '    graph [bgcolor="transparent", rankdir="LR", fontname="sans-serif", pad="0.3", nodesep="0.6", ranksep="0.9"];',
        '    node [fontname="sans-serif", fontsize="9", style="filled,rounded", shape="box", penwidth="1.5"];',
        '    edge [fontname="monospace", fontsize="8", color="#6f6f6f", fontcolor="#c6c6c6", penwidth="1.2"];',
    ]

    # Map evidence records
    ev_map: dict[str, Any] = {}
    for ev in evidence:
        ev_dict = ev.to_dict() if hasattr(ev, "to_dict") else ev
        ev_id = ev_dict.get("evidence_id", "")
        if ev_id:
            ev_map[ev_id] = ev_dict

    # Render Evidence Nodes
    for ev_id, ev in ev_map.items():
        agent = ev.get("source_agent", "unknown")
        ftype = ev.get("finding_type", "observation")
        colors = agent_colors.get(agent, {"fill": "#393939", "text": "#f4f4f4", "border": "#525252"})
        short_id = ev_id[-8:]
        label = f"{agent}\\n[{ftype}]\\n{short_id}"
        lines.append(
            f'    "{ev_id}" ['
            f'label="{label}", '
            f'fillcolor="{colors["fill"]}", '
            f'fontcolor="{colors["text"]}", '
            f'color="{colors["border"]}", '
            f'shape="box"'
            f'];'
        )

    # Render Entity Nodes & Edges from Correlations
    entity_nodes = set()
    for rel in correlations:
        if rel.get("relationship") == "shared_entity":
            etype = rel.get("entity_type", "entity")
            evalue = str(rel.get("entity_value", ""))
            short_val = evalue if len(evalue) <= 24 else f"{evalue[:12]}...{evalue[-8:]}"
            node_key = f"ent_{etype}_{evalue}"
            if node_key not in entity_nodes:
                entity_nodes.add(node_key)
                label = f"{etype.upper()}\\n{short_val}"
                lines.append(
                    f'    "{node_key}" ['
                    f'label="{label}", '
                    f'fillcolor="#262626", '
                    f'fontcolor="#42be65", '
                    f'color="#24a148", '
                    f'shape="hexagon", '
                    f'penwidth="1.8"'
                    f'];'
                )
            for ev_id in rel.get("evidence_ids", []):
                if ev_id in ev_map:
                    lines.append(
                        f'    "{ev_id}" -> "{node_key}" ['
                        f'label=" shares {etype}", '
                        f'color="#42be65", '
                        f'style="solid"'
                        f'];'
                    )
        elif rel.get("relationship") == "temporal_proximity":
            ev_ids = rel.get("evidence_ids", [])
            if len(ev_ids) == 2 and ev_ids[0] in ev_map and ev_ids[1] in ev_map:
                delta = rel.get("observed_delta_seconds", 0)
                lines.append(
                    f'    "{ev_ids[0]}" -> "{ev_ids[1]}" ['
                    f'label=" Δt={delta}s", '
                    f'color="#f1c21b", '
                    f'style="dashed", '
                    f'dir="both"'
                    f'];'
                )

    lines.append("}")
    return "\n".join(lines)

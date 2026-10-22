import json
import os

from ollama import chat


# ============================================================
# OLLAMA CONFIGURATION
# ============================================================

MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")

OLLAMA_HOST = os.getenv(
    "OLLAMA_HOST",
    "http://localhost:11434"
)


# ============================================================
# ERI SYSTEM PROMPT
# ============================================================

SYSTEM_PROMPT = """
You are ERI's Network Security Analysis Agent.

You are an autonomous cybersecurity investigation decision-maker.

Your job is NOT simply to summarize network evidence.

You must investigate using this loop:

PERCEPTION
→ DECISION
→ ACTION
→ OBSERVATION
→ REASSESSMENT
→ DECISION
→ FINALIZE

The application will execute the tools you select.

IMPORTANT RULES:

1. Analyze only the supplied synthetic evidence.
2. Never invent tool results.
3. Never invent tools.
4. Do not claim beaconing alone proves C2.
5. IP reputation is an indicator, not proof.
6. Correlate multiple independent pieces of evidence.
7. Do not repeat tools unnecessarily.
8. If evidence is incomplete, investigate further.
9. Use log/endpoint investigation when additional corroboration
   is required.
10. MITRE context is supporting information, not proof.
11. Never attack, scan, or contact real systems.
12. Never claim that a tool was executed unless the application
    provides its result.
13. When enough evidence exists, choose "finalize".
14. Keep decisions concise.
15. Never reveal private chain-of-thought.

Your response must contain ONLY valid JSON.
"""


# ============================================================
# LOW-LEVEL OLLAMA CALL
# ============================================================

def _generate(prompt):
    try:

        response = chat(
            model=MODEL,
            messages=[
                {
                    "role": "system",
                    "content": SYSTEM_PROMPT
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            format="json",
            options={
                "temperature": 0
            }
        )

        text = response["message"]["content"]

        if not text:
            raise RuntimeError(
                "Ollama returned an empty response."
            )

        return json.loads(text)

    except Exception as e:
        raise RuntimeError(
            f"Ollama LLM error: {e}"
        ) from e


# ============================================================
# AGENT DECISION
# ============================================================

def decide(state):

    tools = "\n".join(
        f"- {name}: {description}"
        for name, description
        in state["available_tools"].items()
    )

    used = state["tools_used"]

    prompt = f"""
CURRENT NETWORK EVIDENCE:

{json.dumps(
    state["raw_evidence"],
    indent=2
)}

TOOLS ALREADY USED:

{json.dumps(
    used,
    indent=2
)}

PREVIOUS TOOL RESULTS:

{json.dumps(
    state["tool_results"],
    indent=2
)}

AVAILABLE TOOLS:

{tools}


You must now decide the NEXT investigation action.

Do NOT follow a fixed sequence.

Use the current evidence and previous observations to decide
what investigation would provide the most useful additional
evidence.

Possible action:

- choose one available tool
OR
- choose "finalize" if sufficient evidence exists.

For example, if the evidence shows periodic connections,
investigating beaconing may be appropriate.

If beaconing is detected, another useful investigation could
be destination reputation, related hosts, DNS, logs, or another
available source of corroboration.

Do not assume that one indicator proves malicious activity.

Return ONLY this JSON structure:

{{
    "action": "tool_name_or_finalize",
    "args": {{}},
    "decision": "short explanation of why this action is appropriate"
}}
"""

    return _generate(prompt)


# ============================================================
# FINAL SOC REPORT
# ============================================================

def final_report(state):

    prompt = f"""
You are the senior cybersecurity analyst producing the final
SOC-style assessment for ERI's Network Security Analysis Agent.

Use ONLY the supplied synthetic evidence.

RAW EVIDENCE:

{json.dumps(
    state["raw_evidence"],
    indent=2
)}

INVESTIGATION RESULTS:

{json.dumps(
    state["tool_results"],
    indent=2
)}

Create a professional and cautious SOC report.

Do NOT claim that a host is definitely compromised unless the
supplied evidence explicitly establishes that.

Clearly separate:

OBSERVED FACTS
INFERENCE
REMAINING UNCERTAINTY
RECOMMENDATION

Return ONLY valid JSON using exactly this structure:

{{
    "threat_type": "Possible C2 Communication",
    "severity": "HIGH",
    "confidence": 0.0,
    "affected_host": "",
    "suspicious_destination": "",
    "summary": "",
    "observed_facts": [],
    "correlated_evidence": [],
    "inference": "",
    "remaining_uncertainty": [],
    "mitre_context": "",
    "recommended_next_step": ""
}}
"""

    return _generate(prompt)


# ============================================================
# CONNECTION TEST
# ============================================================

def test_connection():

    result = _generate(
        """
Return exactly this JSON:

{
    "status": "OLLAMA_OK"
}
"""
    )

    if result.get("status") != "OLLAMA_OK":
        raise RuntimeError(
            "Unexpected Ollama response."
        )

    return True
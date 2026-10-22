import json
from datetime import datetime

from tools import (
    TOOLS,
    TOOL_DESCRIPTIONS,
)

from llm_client import (
    decide,
    final_report,
)


MAX_STEPS = 7


def normalize_args(
    tool,
    args,
    evidence,
):

    host = evidence["host"]
    destination = evidence["destination"]

    defaults = {

        "analyze_pcap": {
            "host": host,
            "destination": destination,
        },

        "detect_beaconing": {
            "host": host,
            "destination": destination,
            "connections":
                evidence["connections"],
            "interval_minutes":
                evidence["interval_minutes"],
        },

        "check_ip_reputation": {
            "ip": destination,
        },

        "find_related_hosts": {
            "destination": destination,
        },

        "analyze_ports": {
            "host": host,
        },

        "analyze_dns": {
            "host": host,
        },

        "search_network_logs": {
            "host": host,
            "destination": destination,
        },

        "request_log_agent_investigation": {
            "host": host,
            "reason":
                "Network evidence requires endpoint corroboration.",
        },

        "get_mitre_context": {
            "topic": "beaconing",
        },
    }

    result = defaults.get(
        tool,
        {}
    ).copy()

    if isinstance(args, dict):
        allowed = {
            "analyze_pcap": {
                "host",
                "destination",
            },
            "detect_beaconing": {
                "host",
                "destination",
                "connections",
                "interval_minutes",
            },
            "check_ip_reputation": {
                "ip",
            },
            "find_related_hosts": {
                "destination",
            },
            "analyze_ports": {
                "host",
            },
            "analyze_dns": {
                "host",
            },
            "search_network_logs": {
                "host",
                "destination",
            },
            "request_log_agent_investigation": {
                "host",
                "reason",
            },
            "get_mitre_context": {
                "topic",
            },
        }

        for key, value in args.items():
            if (
                key in allowed.get(tool, set())
                and value not in (None, "")
            ):
                result[key] = value
    return result


def observation_text(
    tool,
    result,
):

    if tool == "detect_beaconing":

        return (
            f"Beacon-like={result.get('beacon_like')}; "
            f"mean interval="
            f"{result.get('mean_interval_seconds')}s; "
            f"jitter="
            f"{result.get('jitter_percent')}%."
        )

    if tool == "check_ip_reputation":

        return (
            f"Destination reputation="
            f"{result.get('reputation_score')}/100; "
            f"known malicious="
            f"{result.get('known_malicious')}."
        )

    if tool == "find_related_hosts":

        return (
            f"{result.get('host_count')} "
            "internal host(s) communicate with "
            "the destination."
        )

    if tool == "search_network_logs":

        return (
            f"{result.get('historical_events')} "
            "historical event(s) found; "
            f"possible exfiltration="
            f"{result.get('possible_exfiltration')}."
        )

    if tool == "analyze_ports":

        return (
            f"{result.get('port_count')} ports observed; "
            f"scan pattern="
            f"{result.get('scan_detected')}."
        )

    if tool == "analyze_dns":

        return (
            f"{len(result.get('suspicious_domains', []))} "
            "suspicious domain(s) detected."
        )

    if tool == "request_log_agent_investigation":

        return result.get(
            "verdict",
            "Log Agent returned a result."
        )

    if tool == "get_mitre_context":

        context = result.get(
            "context",
            {}
        )

        return (
            f"{context.get('id')} — "
            f"{context.get('name')}"
        )

    if tool == "analyze_pcap":

        return (
            f"{result.get('connection_count')} "
            "connections analyzed; "
            f"{result.get('bytes_out')} bytes outbound."
        )

    return str(result)


def reassessment_text(
    tool,
    result,
):

    if tool == "detect_beaconing":

        if result.get("beacon_like"):

            return (
                "Periodic timing is a supporting indicator. "
                "Beaconing alone does not prove C2, so "
                "additional evidence should be correlated."
            )

        return (
            "The timing does not strongly support "
            "a beacon-like pattern."
        )

    if tool == "check_ip_reputation":

        return (
            "Destination reputation is an indicator. "
            "It must be correlated with network behavior "
            "before drawing conclusions."
        )

    if tool == "find_related_hosts":

        return (
            "Related hosts increase the scope of the "
            "investigation and may provide corroborating evidence."
        )

    if tool == "search_network_logs":

        if result.get("possible_exfiltration"):

            return (
                "Historical logs contain a large outbound "
                "transfer, so possible exfiltration should "
                "also be investigated."
            )

        return (
            "Historical activity was checked and "
            "added to the investigation state."
        )

    if tool == "request_log_agent_investigation":

        return (
            "Endpoint corroboration has been added "
            "to the network investigation."
        )

    return (
        "New evidence has been added. "
        "Gemini will reassess the investigation state."
    )


def run(evidence):

    state = {

        "raw_evidence":
            evidence,

        "tools_used":
            [],

        "tool_results":
            [],

        "available_tools":
            TOOL_DESCRIPTIONS,

        "timeline":
            [],
    }

    yield {
        "type": "perception",
        "text": (
            f"Observed {evidence['connections']} "
            f"connections from "
            f"{evidence['host']} to "
            f"{evidence['destination']} "
            f"over {evidence['protocol']}."
        ),
    }

    for step in range(
        1,
        MAX_STEPS + 1
    ):

        try:

            decision = decide(
                state
            )

        except Exception as error:

            yield {
                "type": "fatal",
                "message": str(error),
            }

            return

        action = decision.get(
            "action"
        )

        reason = decision.get(
            "decision",
            "Gemini selected the next investigation step."
        )

        yield {
            "type": "decision",
            "step": step,
            "action": action,
            "text": reason,
        }

        if action == "finalize":
            break

        if action not in TOOLS:

            yield {
                "type": "fatal",
                "message":
                    f"Gemini selected unsupported tool: {action}",
            }

            return

        args = normalize_args(
            action,
            decision.get("args", {}),
            evidence,
        )

        yield {
            "type": "action",
            "step": step,
            "tool": action,
            "args": args,
        }

        try:

            result = TOOLS[action](
                **args
            )

        except Exception as error:

            yield {
                "type": "fatal",
                "message":
                    f"Tool {action} failed: {error}",
            }

            return

        state["tools_used"].append(
            action
        )

        state["tool_results"].append(
            {
                "step": step,
                "tool": action,
                "args": args,
                "result": result,
                "timestamp":
                    datetime.now().strftime(
                        "%H:%M:%S"
                    ),
            }
        )

        yield {
            "type": "observation",
            "step": step,
            "text":
                observation_text(
                    action,
                    result,
                ),
            "result": result,
        }

        yield {
            "type": "reassessment",
            "step": step,
            "text":
                reassessment_text(
                    action,
                    result,
                ),
        }

    try:

        report = final_report(
            state
        )

    except Exception as error:

        yield {
            "type": "fatal",
            "message":
                f"Final report failed: {error}",
        }

        return

    yield {
        "type": "final",
        "report": report,
        "state": state,
    }
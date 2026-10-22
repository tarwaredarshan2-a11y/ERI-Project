"""Command-line entry point for backend investigations."""

from __future__ import annotations

import argparse
import json
import sys

from eri_core.orchestrator import ERIOrchestrator


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run a bounded, reporting-only ERI investigation."
    )
    parser.add_argument("input", help="Path to an .eml, file, log, or network JSON/PCAP input.")
    parser.add_argument(
        "--kind",
        choices=("auto", "email", "file", "log", "network"),
        default="auto",
        help="Input type. Auto uses the file extension; use an explicit type for .txt logs.",
    )
    parser.add_argument("--max-agent-calls", type=int, default=5)
    parser.add_argument(
        "--synthetic",
        action="store_true",
        help="Declare input synthetic (required before running the synthetic Network Agent).",
    )
    parser.add_argument(
        "--allow-external-ai",
        action="store_true",
        help="Allow the Log Agent to send logs to its configured Gemini API.",
    )
    parser.add_argument(
        "--allow-local-llm",
        action="store_true",
        help="Allow the synthetic Network Agent to use the configured loopback Ollama service.",
    )
    parser.add_argument(
        "--allow-local-analysis",
        action="store_true",
        help="Allow the Log Agent to run deterministic local heuristic and brute force analysis.",
    )
    args = parser.parse_args(argv)

    report = ERIOrchestrator().investigate(
        args.input,
        input_type=args.kind,
        max_agent_calls=args.max_agent_calls,
        synthetic=args.synthetic,
        allow_external_ai=args.allow_external_ai,
        allow_local_llm=args.allow_local_llm,
        allow_local_analysis=args.allow_local_analysis,
    )
    json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0 if report["assessment"]["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

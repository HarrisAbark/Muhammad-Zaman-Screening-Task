#!/usr/bin/env python
"""Minimal Policy-Gated Packet Assembler — CLI entry point.

Usage::

    python assembler.py <input.yaml> [--db packets.db]

The tool reads a YAML component definition, assembles a micro-packet,
runs it through the policy gate, and either:
  * prints the signed packet JSON and exits 0, or
  * prints a structured rejection JSON and exits 1.

Operational errors (bad file, unreadable YAML, counter failure) exit 2.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

from counter import CounterError
from packet import assemble_packet, sign_packet
from policies import evaluate
from yaml_parser import ParseError, parse_component_file

DEFAULT_DB = "packets.db"


# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def _print_json(payload: Dict[str, Any]) -> None:
    """Pretty-print *payload* as JSON to stdout."""
    print(json.dumps(payload, indent=2, sort_keys=True))


def build_rejection(
    packet: Dict[str, Any], failures: List
) -> Dict[str, Any]:
    """Build the structured rejection payload from policy *failures*."""
    return {
        "status": "rejected",
        "packet_id": packet.get("packet_id"),
        "component_id": packet.get("component_id"),
        "failures": [
            {"rule": f.rule, "reason": f.reason} for f in failures
        ],
    }


# ---------------------------------------------------------------------------
# Core pipeline
# ---------------------------------------------------------------------------

def run(input_path: str, db_path: str) -> int:
    """Execute the full assemble → evaluate → sign pipeline.

    Returns:
        Process exit code (0 success, 1 policy rejection, 2 operational error).
    """
    # Step 1 — YAML Ingestion
    try:
        component = parse_component_file(input_path)
    except ParseError as exc:
        _print_json({"status": "error", "error": str(exc)})
        return 2

    # Step 2 — Packet Assembly (allocates packet_id via SQLite counter)
    try:
        packet = assemble_packet(component, db_path)
    except CounterError as exc:
        _print_json({"status": "error", "error": str(exc)})
        return 2

    # Step 3 — Policy Gate
    failures = evaluate(packet)
    if failures:
        _print_json(build_rejection(packet, failures))
        return 1

    # Step 4 — Signed Output (only when all policies pass)
    packet = sign_packet(packet)
    _print_json(packet)
    return 0


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Minimal Policy-Gated Packet Assembler",
    )
    parser.add_argument(
        "input",
        help="Path to the YAML component definition file.",
    )
    parser.add_argument(
        "--db",
        default=DEFAULT_DB,
        help=f"Path to the SQLite counter database (default: {DEFAULT_DB}).",
    )
    return parser.parse_args(argv)


def main(argv: List[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    return run(args.input, args.db)


if __name__ == "__main__":
    sys.exit(main())
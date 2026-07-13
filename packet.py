"""Step 2 & Step 4 — Packet Assembly and Signed Output.

Assembles a packet dict from a parsed component, assigns a unique
``packet_id`` using the SQLite atomic counter, and produces a
deterministic SHA-256 ``packet_hash`` over the canonical (sorted-key)
JSON representation.

The hash is computed *before* the ``packet_hash`` field is inserted so
that it does not depend on itself (which would be circular).
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict

from counter import next_sequence

ASSEMBLER_VERSION = "test-assembler-v0.1"


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO 8601 string ending in ``Z``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_packet_id(db_path: str) -> tuple[str, str]:
    """Allocate a unique ``packet_id`` and return ``(packet_id, date_key)``.

    Format: ``BAP-YYYYMMDD-NNN`` where ``NNN`` comes from the SQLite
    atomic counter scoped to the current UTC date.
    """
    date_key = datetime.now(timezone.utc).strftime("%Y%m%d")
    seq = next_sequence(db_path, date_key)
    packet_id = f"BAP-{date_key}-{seq:03d}"
    return packet_id, date_key


def assemble_packet(
    component: Dict[str, Any], db_path: str
) -> Dict[str, Any]:
    """Build a packet dict from the parsed *component* mapping.

    Args:
        component: The ``component`` dict produced by :mod:`yaml_parser`.
        db_path: Path to the SQLite counter database.

    Returns:
        A new dict with the 12 required packet fields.  The
        ``packet_hash`` field is NOT yet present (see
        :func:`sign_packet`).
    """
    packet_id, _date_key = make_packet_id(db_path)

    return {
        "packet_id": packet_id,
        "component_id": component.get("id"),
        "component_name": component.get("name"),
        "release": component.get("release"),
        "owns": component.get("owns"),
        "does_not_own": component.get("does_not_own"),
        "fail_closed_behaviour": component.get("fail_closed_behaviour"),
        "cr_authority": component.get("cr_authority"),
        "zones": component.get("zones"),
        "acceptance_tests": component.get("acceptance_tests"),
        "assembled_at": utc_now_iso(),
        "assembler_version": ASSEMBLER_VERSION,
    }


def sign_packet(packet: Dict[str, Any]) -> Dict[str, Any]:
    """Add a deterministic SHA-256 ``packet_hash`` to *packet*.

    The canonical form uses ``json.dumps(..., sort_keys=True)`` so that
    the hash is reproducible regardless of dict insertion order.

    Returns the same dict (mutated in place) for convenience.
    """
    canonical = json.dumps(packet, sort_keys=True).encode("utf-8")
    packet["packet_hash"] = hashlib.sha256(canonical).hexdigest()
    return packet
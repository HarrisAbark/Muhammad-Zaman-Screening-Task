"""Step 3 — Policy Gate.

Each rule is implemented as an explicit, named function returning a
``PolicyResult`` (namedtuple of ``passed`` and ``reason``).  The
evaluator collects results from every rule so that *all* failures are
reported at once.
"""

from __future__ import annotations

import re
from collections import namedtuple
from typing import Any, Callable, Dict, List

PolicyResult = namedtuple("PolicyResult", ["passed", "reason"])

# Registered policy rules, keyed by rule id.  Order is preserved for
# deterministic output.
RULES: List[tuple[str, Callable[[Dict[str, Any]], PolicyResult]]] = []


def rule(rule_id: str):
    """Decorator to register a policy function under *rule_id*."""

    def decorator(func):
        RULES.append((rule_id, func))
        return func

    return decorator


# ---------------------------------------------------------------------------
# Individual policy rules
# ---------------------------------------------------------------------------

# C-NNN where NNN is exactly three digits.
_COMPONENT_ID_RE = re.compile(r"^C-\d{3}$")


@rule("RULE-001")
def rule_001_component_id(packet: Dict[str, Any]) -> PolicyResult:
    """component_id must be present and match C-NNN (3-digit number)."""
    value = packet.get("component_id")
    if value is None or str(value).strip() == "":
        return PolicyResult(False, "component_id is missing or empty.")
    if not _COMPONENT_ID_RE.match(str(value)):
        return PolicyResult(
            False,
            "component_id must match format C-NNN (3-digit number).",
        )
    return PolicyResult(True, "OK")


@rule("RULE-002")
def rule_002_release(packet: Dict[str, Any]) -> PolicyResult:
    """release must be exactly 'Release1-MVP'."""
    value = packet.get("release")
    if value != "Release1-MVP":
        return PolicyResult(
            False,
            "release must be exactly 'Release1-MVP'.",
        )
    return PolicyResult(True, "OK")


@rule("RULE-003")
def rule_003_owns(packet: Dict[str, Any]) -> PolicyResult:
    """owns must be non-empty and must not contain 'TBD' or 'TODO'."""
    value = packet.get("owns")
    if value is None or str(value).strip() == "":
        return PolicyResult(False, "owns is missing or empty.")
    upper = str(value).upper()
    if "TBD" in upper or "TODO" in upper:
        return PolicyResult(
            False,
            "owns must not contain the phrase 'TBD' or 'TODO'.",
        )
    return PolicyResult(True, "OK")


@rule("RULE-004")
def rule_004_does_not_own(packet: Dict[str, Any]) -> PolicyResult:
    """does_not_own must be non-empty; the value 'None' is not acceptable."""
    value = packet.get("does_not_own")
    if value is None or str(value).strip() == "":
        return PolicyResult(False, "does_not_own is missing or empty.")
    if str(value).strip() == "None":
        return PolicyResult(
            False,
            "does_not_own must not be the literal string 'None'; "
            "every component must have explicit non-responsibilities.",
        )
    return PolicyResult(True, "OK")


@rule("RULE-005")
def rule_005_fail_closed(packet: Dict[str, Any]) -> PolicyResult:
    """fail_closed_behaviour must be non-empty and contain a denial keyword."""
    value = packet.get("fail_closed_behaviour")
    if value is None or str(value).strip() == "":
        return PolicyResult(False, "fail_closed_behaviour is missing or empty.")
    lower = str(value).lower()
    if not any(kw in lower for kw in ("rejected", "blocked", "denied", "refused")):
        return PolicyResult(
            False,
            "fail_closed_behaviour must describe what happens to requests "
            "(contain 'rejected', 'blocked', 'denied', or 'refused').",
        )
    return PolicyResult(True, "OK")


@rule("RULE-006")
def rule_006_acceptance_tests(packet: Dict[str, Any]) -> PolicyResult:
    """acceptance_tests must be a non-empty list."""
    value = packet.get("acceptance_tests")
    if not isinstance(value, list):
        return PolicyResult(
            False,
            "acceptance_tests must be a list.",
        )
    if len(value) == 0:
        return PolicyResult(
            False,
            "acceptance_tests must be a non-empty list.",
        )
    return PolicyResult(True, "OK")


@rule("RULE-007")
def rule_007_assembled_at(packet: Dict[str, Any]) -> PolicyResult:
    """assembled_at must be a valid ISO 8601 UTC timestamp ending in 'Z'."""
    value = packet.get("assembled_at")
    if value is None or str(value).strip() == "":
        return PolicyResult(False, "assembled_at is missing or empty.")
    if not str(value).endswith("Z"):
        return PolicyResult(
            False,
            "assembled_at must end with 'Z' to indicate UTC.",
        )
    try:
        from datetime import datetime

        datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return PolicyResult(
            False,
            "assembled_at is not a valid ISO 8601 timestamp.",
        )
    return PolicyResult(True, "OK")


# ---------------------------------------------------------------------------
# Evaluator
# ---------------------------------------------------------------------------

PolicyFailure = namedtuple("PolicyFailure", ["rule", "reason"])


def evaluate(packet: Dict[str, Any]) -> List[PolicyFailure]:
    """Run every registered rule and return a list of failures.

    If the returned list is empty, the packet passed all policies.
    """
    failures: List[PolicyFailure] = []
    for rule_id, func in RULES:
        result = func(packet)
        if not result.passed:
            failures.append(PolicyFailure(rule_id, result.reason))
    return failures
"""Step 1 — YAML Ingestion.

Parses a YAML component definition file into a Python dictionary and
performs light structural validation so that downstream code can rely on
the expected top-level shape.
"""

from __future__ import annotations

import os
from typing import Any, Dict

import yaml


class ParseError(Exception):
    """Raised when the YAML file cannot be read or is structurally invalid."""


def parse_component_file(path: str) -> Dict[str, Any]:
    """Parse a YAML component definition file.

    Args:
        path: Path to the YAML file.

    Returns:
        The ``component`` mapping contained in the file.

    Raises:
        ParseError: If the file is missing, not valid YAML, or does not
            contain a top-level ``component`` mapping.
    """
    if not os.path.isfile(path):
        raise ParseError(f"Input file not found: {path}")

    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = yaml.safe_load(handle)
    except yaml.YAMLError as exc:
        raise ParseError(f"Invalid YAML syntax in '{path}': {exc}") from exc
    except OSError as exc:
        raise ParseError(f"Could not read file '{path}': {exc}") from exc

    if not isinstance(raw, dict) or "component" not in raw:
        raise ParseError(
            "YAML must contain a top-level 'component' mapping."
        )

    component = raw["component"]
    if not isinstance(component, dict):
        raise ParseError("'component' must be a mapping (dict).")

    return component
"""JSON serialisation and safe loading of saved reports."""

from __future__ import annotations

import json
import os
from typing import Any

from ._common import to_report_dict

MAX_JSON_BYTES = 50 * 1024 * 1024
REQUIRED_KEYS = ("target", "results")


def to_json(report: Any, indent: int | None = 2) -> str:
    if hasattr(report, "to_dict") and not isinstance(report, dict):
        d = report.to_dict()
    elif isinstance(report, dict):
        d = report
    else:
        raise TypeError("report must be a ScanReport or a dict")
    return json.dumps(d, indent=indent, ensure_ascii=False, default=str)


def load_json(path: str | os.PathLike, max_bytes: int = MAX_JSON_BYTES) -> dict[str, Any]:
    """Load a saved report. Raises ValueError for oversized, invalid or unexpected content."""
    try:
        size = os.path.getsize(path)
    except OSError as e:
        raise ValueError(f"Cannot read report: {e}") from None
    if size > max_bytes:
        raise ValueError(f"Report file too large ({size} bytes > {max_bytes})")
    with open(path, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("Report file too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
        raise ValueError(f"Invalid JSON report: {e}") from None
    if not isinstance(data, dict):
        raise ValueError("Invalid report: top-level JSON value must be an object")
    missing = [k for k in REQUIRED_KEYS if k not in data]
    if missing:
        raise ValueError(f"Invalid report: missing keys {missing}")
    if not isinstance(data["results"], list) or not all(isinstance(r, dict) for r in data["results"]):
        raise ValueError("Invalid report: 'results' must be a list of objects")
    if not isinstance(data["target"], str):
        raise ValueError("Invalid report: 'target' must be a string")
    if "findings" in data and not isinstance(data["findings"], list):
        raise ValueError("Invalid report: 'findings' must be a list")
    return data


__all__ = ["to_json", "load_json", "to_report_dict", "MAX_JSON_BYTES"]

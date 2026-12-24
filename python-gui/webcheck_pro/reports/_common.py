"""Shared helpers for report renderers: normalise ScanReport/dict input defensively."""

from __future__ import annotations

import re
from typing import Any

from ..core.models import Severity

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}   # INFO=0 .. CRITICAL=4
SEV_COLORS = {s.name: s.color for s in Severity}   # white text on these reaches WCAG AA (4.5:1)
# grade badges carry white text (the 12px score too), so each colour reaches WCAG AA (4.5:1) with white
GRADE_COLORS = {"A": "#1a7f37", "B": "#3b7d23", "C": "#9a6700", "D": "#bc4c00", "E": "#b62324", "F": "#da3633"}

MAX_STR = 2000        # characters shown for a single string value
MAX_ITEMS = 200       # list items / dict keys rendered per container
MAX_DEPTH = 8         # nesting depth rendered


def to_report_dict(report: Any) -> dict[str, Any]:
    """Accept a ScanReport (anything with to_dict()) or its dict form; return a sanitised dict."""
    if hasattr(report, "to_dict") and not isinstance(report, dict):
        report = report.to_dict()
    if not isinstance(report, dict):
        raise TypeError("report must be a ScanReport or a dict")
    d = dict(report)
    results = [r for r in (d.get("results") or []) if isinstance(r, dict)] if isinstance(d.get("results"), list) else []
    d["results"] = results
    findings = d.get("findings")
    if not isinstance(findings, list):
        findings = [dict(f, module=f.get("module") or r.get("module", ""))
                    for r in results for f in (r.get("findings") or []) if isinstance(f, dict)]
    findings = [f for f in findings if isinstance(f, dict)]
    findings.sort(key=lambda f: (-sev_rank(f.get("severity")), str(f.get("module", "")), str(f.get("title", ""))))
    d["findings"] = findings
    counts = {s: 0 for s in reversed(SEVERITIES)}
    for f in findings:
        counts[norm_sev(f.get("severity"))] += 1
    d["severity_counts"] = counts
    if not isinstance(d.get("score"), (int, float)) or isinstance(d.get("score"), bool):
        d["score"] = _score(findings)
    if not isinstance(d.get("grade"), str) or d["grade"] not in GRADE_COLORS:
        d["grade"] = _grade(int(d["score"]))
    for k in ("target", "host", "profile", "started_at", "finished_at"):
        d[k] = "" if d.get(k) is None else str(d.get(k))
    return d


# C0 controls (except tab/newline), DEL, C1 controls (incl. 8-bit CSI \x9b) and bidi/zero-width format
# characters: target-derived text must not carry terminal escape sequences or trojan-source style
# reordering into report files (people `cat` Markdown/HTML reports).
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


def strip_controls(s: str) -> str:
    return _CTRL_RE.sub("\ufffd", s)


def norm_sev(s: Any) -> str:
    s = str(s or "INFO").upper()
    return s if s in SEV_RANK else "INFO"


def sev_rank(s: Any) -> int:
    return SEV_RANK[norm_sev(s)]


def truncate(s: Any, limit: int = MAX_STR) -> str:
    s = strip_controls(str(s))
    if len(s) > limit:
        return s[:limit] + f"… [truncated, {len(s) - limit} more chars]"
    return s


def _score(findings: list[dict]) -> int:
    penalty = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2, "INFO": 0}
    seen: dict[str, int] = {}
    total = 0.0
    for f in findings:
        s = norm_sev(f.get("severity"))
        n = seen.get(s, 0)
        total += penalty[s] * (0.85 ** n)
        seen[s] = n + 1
    return max(0, round(100 - total))


def _grade(s: int) -> str:
    for limit, g in ((90, "A"), (80, "B"), (65, "C"), (50, "D"), (35, "E")):
        if s >= limit:
            return g
    return "F"

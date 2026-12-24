"""SARIF 2.1.0 export of a scan report (for GitHub code scanning, Azure DevOps, DefectDojo, ...).

Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
GitHub's supported subset: https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning

Mapping (similar to OWASP ZAP's SARIF report):
* one ``reportingDescriptor`` (rule) per distinct module + finding title; ``ruleId`` is
  ``<module>/<slug-of-title>``, ``defaultConfiguration.level`` and ``properties.security-severity`` come
  from the highest severity seen for that rule;
* each finding is a ``result`` whose location is the scanned URL (``artifactLocation.uri``), with
  ``partialFingerprints`` from :attr:`Finding.fingerprint` so alerts stay stable across scans;
* module errors become ``toolExecutionNotifications`` and set ``executionSuccessful`` to false.

Accepts a :class:`ScanReport` or the dict from ``ScanReport.to_dict()`` (reloaded history).
"""

from __future__ import annotations

import datetime as dt
import json
import re
from typing import Any

from .models import Finding, ScanReport, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/lissy93/web-check"
FINGERPRINT_KEY = "webcheckFindingHash/v1"
_MAX_TEXT = 20_000
_SLUG = re.compile(r"[^a-z0-9]+")
_SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


def _text(value: Any, limit: int = _MAX_TEXT) -> str:
    s = "" if value is None else str(value)
    return s if len(s) <= limit else s[:limit] + "…"


def _slug(title: str) -> str:
    s = _SLUG.sub("-", (title or "").lower()).strip("-")
    return (s[:64].rstrip("-")) or "finding"


def _utc(stamp: Any) -> str | None:
    """RFC 3339 UTC timestamp ('2026-01-02T03:04:05Z') from our ISO strings (naive = local time)."""
    if not stamp:
        return None
    try:
        d = dt.datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.astimezone()          # interpret as local time
    return d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _uri_ok(u: str) -> bool:
    return isinstance(u, str) and u.startswith(("https://", "http://")) and not any(c.isspace() for c in u)


def _finding(d: dict[str, Any]) -> Finding:
    try:
        sev = Severity.coerce(d.get("severity", 0))
    except ValueError:
        sev = Severity.INFO
    refs = d.get("references") or []
    return Finding(title=_text(d.get("title"), 1000) or "(untitled)", severity=sev,
                   description=_text(d.get("description")), evidence=_text(d.get("evidence"), 5000),
                   recommendation=_text(d.get("recommendation")),
                   references=[str(r) for r in (refs if isinstance(refs, list) else [refs])][:20],
                   module=_text(d.get("module"), 200))


def to_sarif(report: ScanReport | dict[str, Any], tool_version: str | None = None) -> dict[str, Any]:
    """Build the SARIF log (a dict ready for json.dumps)."""
    if tool_version is None:
        from .. import __version__ as tool_version  # type: ignore[no-redef]
    d = report.to_dict() if isinstance(report, ScanReport) else dict(report or {})
    target = _text(d.get("target"), 2000)
    results_in = d.get("results") if isinstance(d.get("results"), list) else []
    findings_raw: list[dict[str, Any]] = []
    for r in results_in:
        if isinstance(r, dict):
            for f in r.get("findings") or []:
                if isinstance(f, dict):
                    findings_raw.append({**f, "module": f.get("module") or r.get("module") or ""})
    if not findings_raw and isinstance(d.get("findings"), list):
        findings_raw = [f for f in d["findings"] if isinstance(f, dict)]
    findings = sorted((_finding(f) for f in findings_raw), key=Finding.sort_key)

    rules: list[dict[str, Any]] = []
    rule_index: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rid = f"{_slug(f.module) or 'webcheck'}/{_slug(f.title)}"
        if rid not in rule_index:
            rule: dict[str, Any] = {
                "id": rid,
                "name": "".join(w.capitalize() for w in _slug(f.title).split("-"))[:100] or "Finding",
                "shortDescription": {"text": _text(f.title, 1000)},
                "defaultConfiguration": {"level": f.severity.sarif_level},
                "properties": {"tags": ["security", "web"], "precision": "medium",
                               "security-severity": f.severity.security_severity,
                               "problem.severity": f.severity.sarif_level.replace("note", "recommendation")},
            }
            if f.description:
                rule["fullDescription"] = {"text": _text(f.description)}
            help_text = f.recommendation or f.description or f.title
            rule["help"] = {"text": _text(help_text)}
            help_uri = next((r for r in f.references if _uri_ok(r)), None)
            if help_uri:
                rule["helpUri"] = help_uri
            rule_index[rid] = len(rules)
            rules.append(rule)       # findings are sorted most severe first: the first one sets the level
        message = f.title if not f.description else f"{f.title}: {f.description}"
        res: dict[str, Any] = {
            "ruleId": rid,
            "ruleIndex": rule_index[rid],
            "level": f.severity.sarif_level,
            "message": {"text": _text(message)},
            "partialFingerprints": {FINGERPRINT_KEY: f.fingerprint},
            "properties": {"severity": f.severity.name, "module": f.module},
        }
        if _uri_ok(target):
            res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": target}}}]
        if f.evidence:
            res["properties"]["evidence"] = _text(f.evidence, 5000)
        if f.recommendation:
            res["properties"]["recommendation"] = _text(f.recommendation)
        results.append(res)

    notifications = []
    for r in results_in:
        if isinstance(r, dict) and r.get("error"):
            notifications.append({"level": "error", "message": {"text": _text(r["error"], 2000)},
                                  "descriptor": {"id": _text(r.get("module") or "unknown", 200)}})
    invocation: dict[str, Any] = {"executionSuccessful": not notifications}
    start, end = _utc(d.get("started_at")), _utc(d.get("finished_at"))
    if start:
        invocation["startTimeUtc"] = start
    if end:
        invocation["endTimeUtc"] = end
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    invocation["properties"] = {"profile": _text(d.get("profile"), 50), "target": target}

    driver: dict[str, Any] = {"name": "WebCheck Pro", "informationUri": TOOL_URI, "version": str(tool_version),
                              "rules": rules}
    if _SEMVER.match(str(tool_version)):
        driver["semanticVersion"] = str(tool_version)
    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "automationDetails": {"id": f"webcheck-pro/{_slug(str(d.get('host') or 'target'))}/"},
        "invocations": [invocation],
        "results": results,
        "columnKind": "unicodeCodePoints",
        "properties": {"score": d.get("score"), "grade": d.get("grade"),
                       "severityCounts": d.get("severity_counts") or {}},
    }
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def render_sarif(report: ScanReport | dict[str, Any]) -> str:
    return json.dumps(to_sarif(report), indent=2, ensure_ascii=False) + "\n"

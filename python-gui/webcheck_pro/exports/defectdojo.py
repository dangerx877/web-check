"""DefectDojo "Generic Findings Import" (JSON) export of scan and vulnerability reports.

Format: the parser ``dojo/tools/generic/json_parser.py`` of https://github.com/DefectDojo/django-DefectDojo
(BSD-3-Clause). Required per finding: ``title``, ``severity`` (Critical/High/Medium/Low/Info) and
``description``; any key outside the parser's allow-list makes the whole import fail, and text longer
than the model's column width is rejected, so this writer only emits allowed keys and caps lengths.
DefectDojo also imports SARIF; this format keeps triage state (false positive / risk accepted /
mitigated) and the scanned endpoint.
"""

from __future__ import annotations

from typing import Any

from .common import GENERATOR, version
from .interchange import Collected, NFinding, collect

SEVERITY = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Info"}
# conservative caps (model column widths): title 511, ids 500, component name 500, versions 100
_CAPS = {"title": 500, "unique_id_from_tool": 500, "vuln_id_from_tool": 500, "component_name": 500,
         "component_version": 100, "cvssv3": 117, "fix_version": 99}


def _cap(d: dict[str, Any]) -> dict[str, Any]:
    for k, n in _CAPS.items():
        if isinstance(d.get(k), str) and len(d[k]) > n:
            d[k] = d[k][: n - 1] + "…"
    return d


def _finding(f: NFinding, col: Collected) -> dict[str, Any]:
    desc = f.description or f.title
    if f.evidence:
        fence = "```"
        while fence in f.evidence:
            fence += "`"
        desc += f"\n\n**Evidence:**\n{fence}\n{f.evidence}\n{fence}"
    if f.notes:
        desc += f"\n\n**Notes:** {f.notes}"
    d: dict[str, Any] = {"title": f.title, "severity": SEVERITY[f.severity], "description": desc,
                         "unique_id_from_tool": f.fingerprint, "vuln_id_from_tool": f.rule_id,
                         "dynamic_finding": col.kind == "scan", "static_finding": False}
    if f.recommendation:
        d["mitigation"] = f.recommendation
    if f.references:
        d["references"] = "\n".join(f.references)
    when = col.started or f.first_seen
    if when:
        d["date"] = when.date().isoformat()
    if f.uri:
        d["endpoints"] = [f.uri]
    if f.vuln_id:
        d["vulnerability_ids"] = [f.vuln_id]
        if f.vuln_id.startswith("CVE-"):
            d["cve"] = f.vuln_id
    if f.cwe_ids:
        d["cwe"] = f.cwe_ids[0]
        if len(f.cwe_ids) > 1:
            d["cwes"] = f.cwe_ids
    if f.cvss_score is not None:
        if f.cvss_version.startswith("4"):
            d["cvssv4_score"] = f.cvss_score
        else:
            d["cvssv3_score"] = f.cvss_score
        if f.cvss_vector.startswith("CVSS:3"):
            d["cvssv3"] = f.cvss_vector
    if f.component:
        d["component_name"] = f.component
        if f.version:
            d["component_version"] = f.version
    if f.fixed_versions:
        d["fix_available"] = True
        d["fix_version"] = f.fixed_versions[0]
    if f.module:
        d["tags"] = [f.module]
    status = f.status
    d["active"] = status in ("open", "confirmed")
    d["verified"] = status == "confirmed"
    if status == "false_positive" or status == "not_affected":
        d["false_p"] = True
    elif status == "accepted_risk":
        d["risk_accepted"] = True
    elif status == "remediated":
        d["is_mitigated"] = True
    return _cap(d)


def build_defectdojo(col: Collected) -> dict[str, Any]:
    return {"name": GENERATOR, "version": version(),
            "description": f"{col.title}" + (f" ({col.target})" if col.target else ""),
            "findings": [_finding(f, col) for f in col.findings]}


def to_defectdojo(report: Any, kind: str | None = None) -> dict[str, Any]:
    """DefectDojo Generic Findings Import document (dict) for a scan or vulnerability report."""
    return build_defectdojo(collect(report, kind))

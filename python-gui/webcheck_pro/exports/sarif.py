"""SARIF 2.1.0 (OASIS Static Analysis Results Interchange Format) export of scan and vulnerability reports.

Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html (schema in
https://github.com/oasis-tcs/sarif-spec). Consumers: GitHub code scanning, Azure DevOps, DefectDojo
("SARIF" parser), VS Code SARIF viewer, OWASP ZAP and Burp extensions emit the same shape.

Mapping:

* one ``run``; ``tool.driver`` = WebCheck Pro with one ``reportingDescriptor`` (rule) per distinct finding
  type (web: ``<module>/<title-slug>``; vulnerabilities: the CVE/GHSA/OSV id);
* severity -> ``level`` (critical/high: ``error``, medium: ``warning``, low/info: ``note``) and the GitHub
  ``security-severity`` property (critical 9.5, high 8.0, medium 5.5, low 2.0; a real CVSS base score is
  used when the report has one);
* location: the scanned URL (web) or the component's package URL (vulnerabilities);
* triage status -> ``suppressions`` (false positive / not affected / accepted risk: ``accepted``) and
  ``baselineState`` stays unset (WebCheck Pro does not diff runs here);
* modules that failed -> ``invocations[0].toolExecutionNotifications`` and ``executionSuccessful: false``.

This module is independent of any CLI SARIF writer in the scanner core; it works on report dicts.
"""

from __future__ import annotations

from typing import Any

from .common import GENERATOR, version
from .interchange import Collected, NFinding, collect, iso_z

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "2.0", "INFO": "0.0"}
_SUPPRESSED = {"false_positive": "False positive", "not_affected": "Not affected",
               "accepted_risk": "Risk accepted"}


def _text(s: str, fallback: str) -> dict[str, str]:
    return {"text": s or fallback}


def _http(refs: list[str]) -> str | None:
    return next((r for r in refs if r.lower().startswith(("https://", "http://")) and " " not in r), None)


def _rule(f: NFinding) -> dict[str, Any]:
    rule: dict[str, Any] = {"id": f.rule_id, "shortDescription": _text(f.title[:1000], f.rule_id)}
    if f.description:
        rule["fullDescription"] = _text(f.description, f.title)
    if f.recommendation:
        rule["help"] = _text(f.recommendation, f.title)
    uri = _http(f.references)
    if not uri and f.vuln_id.startswith("CVE-"):
        uri = f"https://nvd.nist.gov/vuln/detail/{f.vuln_id}"
    elif not uri and f.vuln_id.startswith("GHSA-"):
        uri = f"https://github.com/advisories/{f.vuln_id}"
    if uri:
        rule["helpUri"] = uri
    tags = ["security"] + ([f.module] if f.module else []) + [f"external/cwe/cwe-{c}" for c in f.cwe_ids]
    sec = f"{f.cvss_score:.1f}" if f.cvss_score is not None else SECURITY_SEVERITY[f.severity]
    rule["defaultConfiguration"] = {"level": LEVELS[f.severity]}
    rule["properties"] = {"tags": tags, "security-severity": sec, "problem.severity": LEVELS[f.severity]}
    return rule


def _result(f: NFinding, index: int) -> dict[str, Any]:
    msg = f.title if not f.description else f"{f.title}: {f.description}"
    res: dict[str, Any] = {"ruleId": f.rule_id, "ruleIndex": index, "level": LEVELS[f.severity],
                           "kind": "fail", "message": _text(msg[:5000], f.rule_id)}
    if f.uri:
        res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.uri}}}]
    elif f.purl:
        res["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.purl}},
                             "logicalLocations": [{"name": f.component or f.purl, "kind": "module"}]}]
    elif f.component:
        res["locations"] = [{"logicalLocations": [{"name": f.component, "kind": "module"}]}]
    res["fingerprints"] = {"webcheckpro/v1": f.fingerprint}
    props: dict[str, Any] = {"severity": f.severity}
    for k in ("evidence", "recommendation", "module", "component", "version", "cpe", "asset", "cvss_vector"):
        v = getattr(f, k)
        if v:
            props[k] = v
    if f.references:
        props["references"] = f.references
    if f.fixed_versions:
        props["fixed_versions"] = f.fixed_versions
    if f.vuln_id:
        props["status"] = f.status
    res["properties"] = props
    if f.status in _SUPPRESSED:
        sup: dict[str, Any] = {"kind": "external", "status": "accepted",
                               "justification": (f.notes or _SUPPRESSED[f.status])[:2000]}
        res["suppressions"] = [sup]
    return res


def build_sarif(col: Collected) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    index: dict[str, int] = {}
    results = []
    for f in col.findings:
        if f.rule_id not in index:
            index[f.rule_id] = len(rules)
            rules.append(_rule(f))
        results.append(_result(f, index[f.rule_id]))
    inv: dict[str, Any] = {"executionSuccessful": not col.errors}
    if col.started:
        inv["startTimeUtc"] = iso_z(col.started)
    if col.finished:
        inv["endTimeUtc"] = iso_z(col.finished)
    if col.errors:
        inv["toolExecutionNotifications"] = [
            {"level": "error", "message": _text(f"{m}: {e}" if m else e, "module error"),
             "properties": {"module": m}} for m, e in col.errors[:1000]]
    run: dict[str, Any] = {
        "tool": {"driver": {"name": GENERATOR, "version": version(), "rules": rules}},
        "invocations": [inv],
        "results": results,
        "properties": {"reportKind": col.kind, "target": col.target},
    }
    if col.kind == "scan" and col.host:
        run["automationDetails"] = {"id": f"webcheck-pro/{col.host}/"}
    return {"$schema": SARIF_SCHEMA, "version": SARIF_VERSION, "runs": [run]}


def to_sarif(report: Any, kind: str | None = None) -> dict[str, Any]:
    """SARIF 2.1.0 log (dict) for a scan or vulnerability report."""
    return build_sarif(collect(report, kind))

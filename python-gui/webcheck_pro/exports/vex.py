"""CycloneDX 1.6 VEX (Vulnerability Exploitability eXchange) export of vulnerability reports.

Spec: https://cyclonedx.org/docs/1.6/json/ and the CycloneDX "VEX" use case
(https://cyclonedx.org/capabilities/vex/); schema: https://github.com/CycloneDX/specification
(Apache-2.0). A standalone VEX lists the affected components (by ``bom-ref``, normally the package URL)
and, per vulnerability, the triage ``analysis``:

=====================  ====================  ==========================
WebCheck Pro status    analysis.state        analysis.response
=====================  ====================  ==========================
open                   in_triage             -
confirmed              exploitable           -
accepted_risk          exploitable           will_not_fix
false_positive         false_positive        -
not_affected           not_affected          -
remediated             resolved              update
=====================  ====================  ==========================

The asset-level SBOM+VEX of :func:`webcheck_pro.vulnintel.sbom.export_cyclonedx` (CycloneDX 1.5) stays the
export for one inventory asset; this module works on any vulnerability report dict and produces a VEX-only
document that Dependency-Track, Trivy (``--vex``) and DefectDojo can import.
"""

from __future__ import annotations

import datetime as _dt
import uuid
from typing import Any

from .common import GENERATOR, version
from .interchange import Collected, NFinding, collect, iso_z

SPEC_VERSION = "1.6"
_STATE = {"open": ("in_triage", None), "confirmed": ("exploitable", None),
          "accepted_risk": ("exploitable", "will_not_fix"), "false_positive": ("false_positive", None),
          "not_affected": ("not_affected", None), "remediated": ("resolved", "update")}
_METHOD = {"2.0": "CVSSv2", "3.0": "CVSSv3", "3.1": "CVSSv31", "4.0": "CVSSv4"}


def _source(vid: str) -> dict[str, str]:
    if vid.startswith("CVE-"):
        return {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{vid}"}
    if vid.startswith("GHSA-"):
        return {"name": "GitHub", "url": f"https://github.com/advisories/{vid}"}
    return {"name": "OSV", "url": f"https://osv.dev/vulnerability/{vid}"}


def build_vex(col: Collected, now: _dt.datetime | None = None) -> dict[str, Any]:
    if col.kind != "vuln":
        raise ValueError("CycloneDX VEX needs a vulnerability report (component + vulnerability id + status)")
    ts = iso_z(now or _dt.datetime.now(_dt.timezone.utc))
    components: dict[str, dict[str, Any]] = {}

    def comp_ref(f: NFinding) -> str | None:
        if not (f.purl or f.component):
            return None
        ref = f.purl or f"component-{uuid.uuid5(uuid.NAMESPACE_URL, f'{f.component}@{f.version}')}"
        if ref not in components:
            c: dict[str, Any] = {"type": "library", "bom-ref": ref, "name": f.component or f.purl}
            for k, v in (("version", f.version), ("purl", f.purl), ("cpe", f.cpe)):
                if v:
                    c[k] = v
            components[ref] = c
        return ref

    groups: dict[tuple[str, str], list[NFinding]] = {}
    for f in col.findings:
        groups.setdefault((f.vuln_id, f.status), []).append(f)
    vulns = []
    for (vid, status), fs in sorted(groups.items()):
        f0 = fs[0]
        state, response = _STATE.get(status, ("in_triage", None))
        entry: dict[str, Any] = {"bom-ref": f"vuln-{vid}-{status}", "id": vid, "source": _source(vid)}
        if f0.cvss_score is not None or f0.severity:
            rating: dict[str, Any] = {"severity": f0.severity.lower() if f0.severity != "INFO" else "info"}
            if f0.cvss_score is not None:
                rating["score"] = f0.cvss_score
                rating["method"] = _METHOD.get(f0.cvss_version, "other")
            if f0.cvss_vector:
                rating["vector"] = f0.cvss_vector
            entry["ratings"] = [rating]
        if f0.cwe_ids:
            entry["cwes"] = f0.cwe_ids
        if f0.description:
            entry["description"] = f0.description[:10_000]
        if f0.recommendation:
            entry["recommendation"] = f0.recommendation[:10_000]
        refs = [r for r in f0.references if r.lower().startswith(("https://", "http://")) and " " not in r]
        if refs:
            entry["advisories"] = [{"url": r} for r in refs[:20]]
        analysis: dict[str, Any] = {"state": state}
        if response:
            analysis["response"] = [response]
        notes = "; ".join(dict.fromkeys(f.notes for f in fs if f.notes))
        if notes:
            analysis["detail"] = notes[:5000]
        first = min((f.first_seen for f in fs if f.first_seen), default=None)
        if first:
            analysis["firstIssued"] = iso_z(first)
        analysis["lastUpdated"] = ts
        entry["analysis"] = analysis
        affects = []
        for f in fs:
            ref = comp_ref(f)
            if ref and all(a["ref"] != ref for a in affects):
                affects.append({"ref": ref})
        if affects:
            entry["affects"] = affects
        vulns.append(entry)
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": SPEC_VERSION, "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {"timestamp": ts,
                     "tools": {"components": [{"type": "application", "name": GENERATOR, "version": version()}]}},
        "components": list(components.values()),
        "vulnerabilities": vulns,
    }
    if col.target:
        bom["metadata"]["component"] = {"type": "application", "bom-ref": "asset", "name": col.target}
    return bom


def to_vex(report: Any, kind: str | None = None) -> dict[str, Any]:
    """CycloneDX 1.6 VEX document (dict) for a vulnerability report."""
    return build_vex(collect(report, kind))

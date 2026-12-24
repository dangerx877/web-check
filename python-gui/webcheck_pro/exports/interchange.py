"""Normalised findings shared by the interchange exporters (SARIF, STIX, CycloneDX VEX, DefectDojo).

Two report families carry findings:

* **web scans** (``ScanReport`` / its dict): findings of the scanner modules, located at the target URL;
* **vulnerability reports** (dicts with ``matches`` / ``vulnerabilities`` / ``findings`` / ``cves`` lists of
  objects, as produced by :mod:`webcheck_pro.vulnintel`): a vulnerability id (CVE, GHSA, OSV...) affecting
  a component, with a triage status.

:func:`collect` turns either into a :class:`Collected` (run facts + a list of :class:`NFinding`). Values are
taken only from the report: nothing is looked up or invented.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .common import norm_severity, strip_controls, to_text

MAX_FINDINGS = 100_000
_VULN_ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9._:-]{1,60})$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE_RE = re.compile(r"^(?:CWE-)?(\d{1,6})$", re.I)
_LIST_KEYS = ("matches", "vulnerabilities", "findings", "cves")

# Triage states of :mod:`webcheck_pro.vulnintel` (and common synonyms) -> canonical status.
STATUS_ALIASES = {"open": "open", "new": "open", "active": "open", "in_triage": "open", "triage": "open",
                  "confirmed": "confirmed", "exploitable": "confirmed", "affected": "confirmed",
                  "accepted_risk": "accepted_risk", "risk_accepted": "accepted_risk", "wont_fix": "accepted_risk",
                  "false_positive": "false_positive", "not_affected": "not_affected",
                  "remediated": "remediated", "fixed": "remediated", "resolved": "remediated",
                  "mitigated": "remediated", "closed": "remediated"}


def clean(v: Any, limit: int = 10_000) -> str:
    """Single value -> text without control/bidi-override characters, capped at ``limit`` characters."""
    s = strip_controls(to_text(v)).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def slug(s: str, limit: int = 80) -> str:
    out = re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
    return out[:limit].rstrip("-") or "finding"


def to_utc(v: Any) -> _dt.datetime | None:
    """Parse an ISO timestamp. Naive values (the scan engine writes local time) are read as local time
    of this machine and converted to UTC."""
    if isinstance(v, _dt.datetime):
        d = v
    elif isinstance(v, _dt.date):
        d = _dt.datetime(v.year, v.month, v.day)
    elif isinstance(v, str) and v.strip():
        try:
            d = _dt.datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if d.tzinfo is None:
        try:
            d = d.astimezone()
        except (OverflowError, OSError, ValueError):
            d = d.replace(tzinfo=_dt.timezone.utc)
    return d.astimezone(_dt.timezone.utc)


def iso_z(d: _dt.datetime, millis: bool = False) -> str:
    d = d.astimezone(_dt.timezone.utc)
    if millis:
        return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")


def is_domain(s: str) -> bool:
    s = s.rstrip(".").lower()
    if not s or len(s) > 253 or "." not in s or is_ip(s):
        return False
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    return all(_LABEL.match(p) for p in s.split("."))


@dataclass
class NFinding:
    rule_id: str
    title: str
    severity: str                          # CRITICAL / HIGH / MEDIUM / LOW / INFO
    description: str = ""
    recommendation: str = ""
    evidence: str = ""
    references: list[str] = field(default_factory=list)
    module: str = ""
    uri: str = ""                          # web: the scanned URL
    vuln_id: str = ""                      # CVE-..., GHSA-..., OSV id
    component: str = ""
    version: str = ""
    purl: str = ""
    cpe: str = ""
    status: str = "open"                   # canonical: see STATUS_ALIASES
    notes: str = ""
    cvss_score: float | None = None
    cvss_vector: str = ""
    cvss_version: str = ""
    cwe_ids: list[int] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    first_seen: _dt.datetime | None = None
    asset: str = ""

    @property
    def fingerprint(self) -> str:
        key = "\x1f".join((self.rule_id, self.uri, self.vuln_id, self.purl or self.component, self.version,
                           self.asset))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()


@dataclass
class Collected:
    kind: str                              # "scan" or "vuln"
    title: str
    target: str = ""
    host: str = ""
    started: _dt.datetime | None = None
    finished: _dt.datetime | None = None
    findings: list[NFinding] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)       # (module, message)
    infrastructure: dict[str, Any] = field(default_factory=dict)      # scan: dns / ip facts (STIX)


def _refs(v: Any) -> list[str]:
    if isinstance(v, str):
        v = [v]
    if not isinstance(v, (list, tuple)):
        return []
    out = []
    for r in v[:100]:
        if isinstance(r, Mapping):
            r = r.get("url") or r.get("href") or ""
        s = clean(r, 2048)
        if s:
            out.append(s)
    return out


def _cwes(v: Any) -> list[int]:
    items = v if isinstance(v, (list, tuple)) else ([v] if v not in (None, "") else [])
    out: list[int] = []
    for x in items[:50]:
        if isinstance(x, Mapping):
            x = x.get("cwe_id") or x.get("id")
        if isinstance(x, int) and not isinstance(x, bool):
            n = x
        else:
            m = _CWE_RE.match(str(x).strip())
            if not m:
                continue
            n = int(m.group(1))
        if n > 0 and n not in out:
            out.append(n)
    return out


def _float(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if 0.0 <= f <= 10.0 else None


def _scan(report: Any) -> Collected:
    from ..reports._common import to_report_dict
    d = to_report_dict(report)
    target, host = clean(d.get("target"), 2048), clean(d.get("host"), 255)
    col = Collected("scan", f"Security scan: {host or target}", target=target, host=host,
                    started=to_utc(d.get("started_at")), finished=to_utc(d.get("finished_at")))
    for f in d["findings"][:MAX_FINDINGS]:
        title = clean(f.get("title"), 500) or "Finding"
        module = clean(f.get("module"), 100)
        col.findings.append(NFinding(
            rule_id=f"{slug(module or 'scan', 40)}/{slug(title)}", title=title,
            severity=norm_severity(f.get("severity")) if norm_severity(f.get("severity")) in
            ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "INFO",
            description=clean(f.get("description")), recommendation=clean(f.get("recommendation")),
            evidence=clean(f.get("evidence")), references=_refs(f.get("references")), module=module,
            uri=target))
    infra: dict[str, Any] = {}
    for r in d["results"]:
        if r.get("error"):
            col.errors.append((clean(r.get("module"), 100), clean(r.get("error"), 2000)))
        data = r.get("data") if isinstance(r.get("data"), Mapping) else {}
        if r.get("module") == "dns_records" and data:
            infra["dns"] = data
        elif r.get("module") == "ip_info" and data:
            infra["ip_info"] = data
        elif r.get("module") == "subdomains" and data:
            infra["subdomains"] = data
    col.infrastructure = infra
    return col


def _vuln_rows(d: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    for k in _LIST_KEYS:
        v = d.get(k)
        if isinstance(v, list):
            for x in v:
                if isinstance(x, Mapping):
                    yield x


def _vuln(d: Mapping[str, Any]) -> Collected:
    col = Collected("vuln", clean(d.get("title") or "Vulnerability report", 300),
                    target=clean(d.get("asset") or d.get("inventory_name") or d.get("target") or d.get("name"), 500))
    seen: set[str] = set()
    for row in _vuln_rows(d):
        if len(col.findings) >= MAX_FINDINGS:
            break
        vid = ""
        for k in ("vuln_id", "cve_id", "cve", "id", "vulnerability_id"):
            cand = row.get(k)
            if isinstance(cand, str) and _VULN_ID_RE.match(cand.strip()):
                vid = cand.strip()
                break
        if not vid:
            continue
        comp = clean(row.get("product") or row.get("package") or row.get("component_name") or row.get("component"), 300)
        version = clean(row.get("version") or row.get("component_version"), 100)
        if comp and version and comp.endswith(" " + version):      # match_dict joins "product version"
            comp = comp[: -len(version) - 1]
        status = STATUS_ALIASES.get(str(row.get("status") or "open").strip().lower(), "open")
        cvss_vector, cvss_version, score = "", "", _float(row.get("cvss_score") if row.get("cvss_score") is not None
                                                          else row.get("cvss"))
        metrics = row.get("cvss") if isinstance(row.get("cvss"), list) else []
        for m in metrics:
            if isinstance(m, Mapping) and m.get("score") is not None:
                score = _float(m.get("score")) if score is None else score
                cvss_vector, cvss_version = clean(m.get("vector"), 200), clean(m.get("version"), 10)
                break
        title = clean(row.get("title") or row.get("summary") or row.get("name"), 500) or vid
        fixed = row.get("fixed_versions") or row.get("fixed") or []
        nf = NFinding(
            rule_id=vid, title=title if title != vid else vid,
            severity=_vuln_severity(row.get("severity"), score),
            description=clean(row.get("description") or row.get("reason")),
            recommendation=clean(row.get("remediation") or row.get("recommendation")),
            references=_refs(row.get("references")), vuln_id=vid, component=comp, version=version,
            purl=clean(row.get("purl"), 1000), cpe=clean(row.get("cpe"), 500), status=status,
            notes=clean(row.get("notes"), 5000), cvss_score=score, cvss_vector=cvss_vector,
            cvss_version=cvss_version, cwe_ids=_cwes(row.get("cwe_ids") or row.get("cwes") or row.get("cwe")),
            fixed_versions=[clean(x, 100) for x in fixed[:20]] if isinstance(fixed, list) else [],
            first_seen=to_utc(row.get("first_detected") or row.get("first_seen")),
            asset=clean(row.get("asset"), 300))
        if nf.fingerprint in seen:
            continue
        seen.add(nf.fingerprint)
        col.findings.append(nf)
    return col


def _vuln_severity(sev: Any, score: float | None) -> str:
    s = norm_severity(sev) if sev not in (None, "") else ""
    if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        return s
    if score is None:
        return "INFO"                      # unknown: never guess a higher rating
    # CVSS v3 qualitative rating scale
    return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else \
        "LOW" if score > 0 else "INFO"


def collect(report: Any, kind: str | None = None) -> Collected:
    """Normalise a scan or vulnerability report. Raises ``ValueError`` for other report kinds."""
    from .reports import detect_kind
    if hasattr(report, "to_dict") and not isinstance(report, Mapping):
        kind = kind or "scan"
    elif not isinstance(report, Mapping):
        raise TypeError("report must be a mapping or an object with to_dict()")
    else:
        kind = kind or detect_kind(report)
    if kind == "scan":
        return _scan(report)
    if kind == "vuln" or (isinstance(report, Mapping) and any(isinstance(report.get(k), list) for k in _LIST_KEYS)):
        return _vuln(report)
    raise ValueError(f"interchange formats need a scan or vulnerability report, not {kind!r}")

"""Adapters turning report dictionaries into :class:`ReportDocument` objects.

* ``scan``     – scanner reports (``ScanReport`` / ``ScanReport.to_dict()``), normalised through the existing
                 :mod:`webcheck_pro.reports` helpers so scores/grades/severity counts match the HTML/MD
                 reports exactly.
* ``crawl``    – crawl reports (``pages`` / ``broken_links`` / ``redirects`` / ``duplicates`` ... lists).
* ``vuln``     – vulnerability reports (``vulnerabilities`` / ``matches`` / ``cves`` / ``findings`` lists).
* ``research`` – organisation dossiers (``organisation`` facts + ``records`` / ``officers`` / ``relationships``
                 / ``sources`` lists).
* ``generic``  – anything else: scalar top-level values become the summary, lists of objects become tables.

The domain adapters are deliberately shape-based (they only rely on "list of objects" and a few well
known column names), so the crawler/vulnintel/research packages can evolve their report dicts without
breaking exports. Domains can register a dedicated adapter with :func:`register_adapter`.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Callable, Mapping

from .common import Column, ReportDocument, TableSpec, norm_severity, now_utc

Adapter = Callable[[Mapping[str, Any]], ReportDocument]
_ADAPTERS: dict[str, Adapter] = {}

# preferred column order / types for well-known keys
_PREFERRED = ["severity", "id", "cve_id", "cve", "title", "name", "url", "status", "status_code", "module", "package",
              "product", "vendor", "version", "cvss", "cvss_score", "epss", "kev", "description", "evidence",
              "recommendation", "remediation", "source", "source_url", "retrieved_at"]
_TYPES = {"severity": "severity", "url": "url", "source_url": "url", "final_url": "url", "retrieved_at": "datetime",
          "fetched_at": "datetime", "published": "datetime", "modified": "datetime", "cvss": "float",
          "cvss_score": "float", "epss": "float", "status_code": "int", "kev": "bool"}


def register_adapter(kind: str, fn: Adapter) -> None:
    """Register/replace the adapter for ``kind`` (domain packages may call this in ``register``)."""
    _ADAPTERS[kind] = fn


def detect_kind(d: Mapping[str, Any]) -> str:
    k = str(d.get("kind") or d.get("report_type") or "").lower()
    if k in _ADAPTERS:
        return k
    if "results" in d and "target" in d:
        return "scan"
    if any(x in d for x in ("pages", "broken_links", "crawl_id", "seed")):
        return "crawl"
    if any(x in d for x in ("vulnerabilities", "cves", "matches", "kev", "inventory")):
        return "vuln"
    if any(x in d for x in ("organisation", "organization", "dossier", "officers", "relationships")):
        return "research"
    return "generic"


def _columns_for(rows: list[Mapping[str, Any]]) -> list[Column]:
    keys: dict[str, None] = {}
    for r in rows[:200]:
        for k in r:
            keys.setdefault(str(k), None)
    ordered = [k for k in _PREFERRED if k in keys] + [k for k in keys if k not in _PREFERRED]
    return [Column(k, type=_TYPES.get(k, "auto")) for k in ordered]


def _is_scalar(v: Any) -> bool:
    return v is None or isinstance(v, (str, int, float, bool, _dt.datetime, _dt.date))


def _title(key: str) -> str:
    return key.replace("_", " ").strip().title()


def _sev_counts(tables: list[TableSpec]) -> dict[str, int] | None:
    counts: dict[str, int] = {}
    found = False
    for t in tables:
        for r in t.rows:  # type: ignore[union-attr]
            if isinstance(r, Mapping) and "severity" in r:
                found = True
                s = norm_severity(r.get("severity"))
                counts[s] = counts.get(s, 0) + 1
    return counts if found else None


def _generic(d: Mapping[str, Any], kind: str, title: str, subtitle_keys: tuple[str, ...]) -> ReportDocument:
    summary: dict[str, Any] = {}
    tables: list[TableSpec] = []
    nested: dict[str, Any] = {}
    for k, v in d.items():
        if k in ("kind", "report_type"):
            continue
        if _is_scalar(v):
            summary[_title(k)] = v
        elif isinstance(v, list) and v and all(isinstance(x, Mapping) for x in v):
            rows = [dict(x) for x in v]
            tables.append(TableSpec(_title(k), rows, _columns_for(rows)))
        elif isinstance(v, list):
            summary[_title(k)] = v
        elif isinstance(v, Mapping):
            if all(_is_scalar(x) for x in v.values()):
                nested[k] = v
            else:
                for k2, v2 in v.items():
                    if isinstance(v2, list) and v2 and all(isinstance(x, Mapping) for x in v2):
                        rows = [dict(x) for x in v2]
                        tables.append(TableSpec(f"{_title(k)}: {_title(k2)}", rows, _columns_for(rows)))
                    elif _is_scalar(v2):
                        summary[f"{_title(k)} {_title(k2)}"] = v2
    for k, v in nested.items():
        rows = [{"field": str(a), "value": b} for a, b in v.items()]
        tables.insert(0, TableSpec(_title(k), rows, [Column("field", width=30), Column("value", width=70)]))
    subtitle = next((str(d[k]) for k in subtitle_keys if d.get(k)), "")
    sev = _sev_counts(tables)
    primary = 0
    for i, t in enumerate(tables):
        if t.title.lower() in ("findings", "vulnerabilities", "matches", "pages", "records"):
            primary = i
            break
    return ReportDocument(title=str(d.get("title") or title), kind=kind, subtitle=subtitle, summary=summary,
                          severity_counts=sev, tables=tables, source=d, primary_table=primary)


def scan_adapter(report: Any) -> ReportDocument:
    from ..reports._common import to_report_dict
    d = to_report_dict(report)
    findings = [{
        "severity": f.get("severity"), "title": f.get("title"), "module": f.get("module"),
        "description": f.get("description"), "evidence": f.get("evidence"),
        "recommendation": f.get("recommendation"), "references": f.get("references") or [],
    } for f in d["findings"]]
    modules = []
    for r in d["results"]:
        status = "error" if r.get("error") else ("skipped" if r.get("skipped") else "ok")
        modules.append({"module": r.get("module"), "label": r.get("label"), "category": r.get("category"),
                        "status": status, "findings": len(r.get("findings") or []),
                        "duration_s": round(float(r.get("duration") or 0.0), 3),
                        "note": r.get("error") or r.get("skipped") or ""})
    fcols = [Column("severity", type="severity", width=14), Column("title", width=30), Column("module", width=14),
             Column("description", width=40), Column("evidence", width=30), Column("recommendation", width=34),
             Column("references", width=24)]
    mcols = [Column("module", width=16), Column("label", width=24), Column("category", width=10),
             Column("status", width=9), Column("findings", type="int", width=8),
             Column("duration_s", "Duration (s)", type="float", width=10), Column("note", width=40)]
    summary = {"Target": d["target"], "Host": d.get("host"), "Profile": d.get("profile"), "Score": d["score"],
               "Grade": d["grade"], "Started": d.get("started_at"), "Finished": d.get("finished_at"),
               "Findings": len(findings)}
    return ReportDocument(title=f"Security scan: {d.get('host') or d['target']}", kind="scan", subtitle=d["target"],
                          summary=summary, severity_counts=dict(d["severity_counts"]),
                          tables=[TableSpec("Findings", findings, fcols), TableSpec("Modules", modules, mcols)],
                          source=report.to_dict() if hasattr(report, "to_dict") and not isinstance(report, dict) else report,
                          primary_table=0)


def crawl_adapter(d: Mapping[str, Any]) -> ReportDocument:
    return _generic(d, "crawl", "Crawl report", ("seed", "site", "start_url", "url", "host"))


def vuln_adapter(d: Mapping[str, Any]) -> ReportDocument:
    return _generic(d, "vuln", "Vulnerability report", ("asset", "inventory_name", "target", "name"))


def research_adapter(d: Mapping[str, Any]) -> ReportDocument:
    org = d.get("organisation") or d.get("organization")
    name = (org or {}).get("name") if isinstance(org, Mapping) else None
    doc = _generic(d, "research", f"Organisation dossier: {name}" if name else "Research dossier",
                   ("name", "subject", "query"))
    if name and not doc.subtitle:
        doc.subtitle = str(name)
    return doc


def generic_adapter(d: Mapping[str, Any]) -> ReportDocument:
    return _generic(d, "generic", "Report", ("target", "name", "title"))


register_adapter("scan", scan_adapter)
register_adapter("crawl", crawl_adapter)
register_adapter("vuln", vuln_adapter)
register_adapter("research", research_adapter)
register_adapter("generic", generic_adapter)


def to_document(report: Any, kind: str | None = None, *, title: str | None = None,
                metadata: Mapping[str, Any] | None = None) -> ReportDocument:
    if hasattr(report, "to_dict") and not isinstance(report, Mapping):
        kind = kind or "scan"
        d: Any = report
    elif isinstance(report, Mapping):
        d = report
        kind = kind or detect_kind(report)
    else:
        raise TypeError("report must be a mapping or an object with to_dict()")
    fn = _ADAPTERS.get(kind)
    if fn is None:
        raise ValueError(f"unknown report kind {kind!r}; known: {sorted(_ADAPTERS)}")
    doc = fn(d)
    if title:
        doc.title = title
    if metadata:
        doc.metadata.update(metadata)
    doc.generated_at = now_utc()
    return doc

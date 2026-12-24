"""Turn report dicts (history / JSON files, possibly hand-edited = untrusted) into ScanReport objects,
so every view can work from a single type."""

from __future__ import annotations

import ipaddress
from typing import Any

from ..core.models import Finding, ModuleResult, ScanReport, Severity

_MAX_STR = 100_000
_MAX_ITEMS = 20_000


def _s(v: Any, limit: int = _MAX_STR) -> str:
    if v is None:
        return ""
    return str(v)[:limit]


def _severity(v: Any) -> Severity:
    if isinstance(v, Severity):
        return v
    if isinstance(v, str):
        try:
            return Severity[v.strip().upper()]
        except KeyError:
            pass
    try:
        return Severity(max(0, min(4, int(v))))
    except (TypeError, ValueError):
        return Severity.INFO


def finding_from_dict(d: Any) -> Finding | None:
    if not isinstance(d, dict):
        return None
    refs = d.get("references") or []
    if not isinstance(refs, list):
        refs = [refs]
    return Finding(title=_s(d.get("title"), 2000) or "(untitled)", severity=_severity(d.get("severity")),
                   description=_s(d.get("description")), evidence=_s(d.get("evidence")),
                   recommendation=_s(d.get("recommendation")),
                   references=[_s(r, 2000) for r in refs[:50]], module=_s(d.get("module"), 200))


def result_from_dict(d: Any) -> ModuleResult | None:
    if not isinstance(d, dict):
        return None
    name = _s(d.get("module"), 200) or "unknown"
    data = d.get("data")
    if not isinstance(data, (dict, list)):
        data = {} if data is None else {"value": data}
    try:
        duration = float(d.get("duration") or 0.0)
    except (TypeError, ValueError):
        duration = 0.0
    findings = [f for f in (finding_from_dict(x) for x in (d.get("findings") or [])[:_MAX_ITEMS]) if f]
    for f in findings:
        f.module = f.module or name
    err = d.get("error")
    skp = d.get("skipped")
    return ModuleResult(module=name, label=_s(d.get("label"), 200) or name, category=_s(d.get("category"), 50),
                        data=data, findings=findings, error=_s(err, 2000) if err else None,
                        skipped=_s(skp, 2000) if skp else None, duration=duration)


def report_from_dict(d: dict[str, Any]) -> ScanReport:
    if not isinstance(d, dict):
        raise ValueError("report must be a JSON object")
    results = [r for r in (result_from_dict(x) for x in (d.get("results") or [])[:5000]) if r]
    # Reports with top-level findings but no results (minimal/foreign format)
    if not any(r.findings for r in results) and d.get("findings"):
        by_mod: dict[str, ModuleResult] = {r.module: r for r in results}
        for fd in d["findings"][:_MAX_ITEMS]:
            f = finding_from_dict(fd)
            if not f:
                continue
            key = f.module or "unknown"
            if key not in by_mod:
                by_mod[key] = ModuleResult(key, key, "")
                results.append(by_mod[key])
            by_mod[key].findings.append(f)
    return ScanReport(target=_s(d.get("target"), 2000), host=_s(d.get("host"), 300),
                      profile=_s(d.get("profile"), 50), started_at=_s(d.get("started_at"), 64),
                      finished_at=_s(d.get("finished_at"), 64), results=results)


def as_report(obj: ScanReport | dict[str, Any]) -> ScanReport:
    return obj if isinstance(obj, ScanReport) else report_from_dict(obj)


_IP_KEYS = ("ip", "ip_address", "ips", "ipv4", "ipv6", "a", "aaaa", "a_records", "addresses",
            "resolved_ips", "address", "server_ip")


def _first_ip(v: Any) -> str | None:
    if isinstance(v, str):
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError:
            return None
    if isinstance(v, list):
        for x in v[:20]:
            ip = _first_ip(x)
            if ip:
                return ip
    return None


def find_ip(report: ScanReport) -> str | None:
    """Best-effort: find the target's IP in module data (dns / ip-info modules)."""
    try:
        ipaddress.ip_address(report.host)
        return report.host
    except ValueError:
        pass

    def walk(obj: Any, depth: int) -> str | None:
        if depth > 3 or not isinstance(obj, dict):
            return None
        for k, v in obj.items():
            if str(k).lower() in _IP_KEYS:
                ip = _first_ip(v)
                if ip:
                    return ip
        for v in obj.values():
            if isinstance(v, dict):
                ip = walk(v, depth + 1)
                if ip:
                    return ip
        return None

    for r in report.results:
        ip = walk(r.data, 0) if isinstance(r.data, dict) else None
        if ip:
            return ip
    return None


def result_status(r: ModuleResult) -> str:
    if r.error:
        return "error"
    if r.skipped:
        return "skipped"
    return "ok"

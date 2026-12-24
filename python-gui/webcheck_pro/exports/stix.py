"""STIX 2.1 bundle export: infrastructure observed by a scan and the vulnerabilities found.

Spec: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html (JSON schemas:
https://github.com/oasis-open/cti-stix2-json-schemas).

What goes in (infrastructure only, never people):

* ``identity`` of the producer (``identity_class: system``: the tool, not a person);
* cyber observables (SCOs): the target ``url``, ``domain-name`` objects for the host, its CNAMEs and
  discovered subdomains, ``ipv4-addr``/``ipv6-addr`` objects for resolved addresses, ``software`` for
  vulnerable components; DNS resolution as ``resolves-to`` relationships;
* ``vulnerability`` SDOs for CVE/GHSA/OSV ids (with ``external_references``), linked from the software by
  ``has`` relationships;
* web findings that are not vulnerability ids become ``note`` objects attached to the URL;
* one ``observed-data`` wrapping the observables and one ``report`` listing every object.

Scanned sites are *not* labelled malicious: no ``indicator`` objects (patterns that detection tools would
alert on) are produced, because the target is normally the user's own asset.

SCO ids are deterministic UUIDv5 values over the ID-contributing properties (spec section 2.9), so the
same domain/IP/URL gets the same id in every export and consumers can deduplicate.
"""

from __future__ import annotations

import datetime as _dt
import json
import uuid
from typing import Any, Iterable, Mapping

from .common import GENERATOR, version
from .interchange import Collected, NFinding, collect, is_domain, is_ip, iso_z

SPEC_VERSION = "2.1"
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")    # STIX 2.1 section 2.9
# fixed id/timestamps for the producer identity so it is identical across exports
_PRODUCER_ID = "identity--" + str(uuid.uuid5(uuid.NAMESPACE_URL, "urn:webcheck-pro:identity:tool"))
_PRODUCER_TIME = "2024-01-01T00:00:00.000Z"
MAX_OBSERVABLES = 5000
_ID_PROPS = {"url": ("value",), "domain-name": ("value",), "ipv4-addr": ("value",), "ipv6-addr": ("value",),
             "software": ("name", "cpe", "swid", "vendor", "version")}


def sco_id(obj_type: str, props: Mapping[str, Any]) -> str:
    """Deterministic SCO identifier: UUIDv5 over the JCS-canonical JSON of the ID-contributing properties."""
    contrib = {k: props[k] for k in _ID_PROPS[obj_type] if props.get(k) not in (None, "")}
    canon = json.dumps(contrib, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{obj_type}--{uuid.uuid5(SCO_NAMESPACE, canon)}"


class _Bundle:
    def __init__(self, now: _dt.datetime):
        self.now = iso_z(now, millis=True)
        self.objects: dict[str, dict[str, Any]] = {}
        self.observables: list[str] = []

    def add(self, obj: dict[str, Any]) -> str:
        self.objects.setdefault(obj["id"], obj)
        return obj["id"]

    def sco(self, obj_type: str, **props: Any) -> str | None:
        if len(self.observables) >= MAX_OBSERVABLES:
            return None
        oid = sco_id(obj_type, props)
        if oid not in self.objects:
            self.objects[oid] = {"type": obj_type, "spec_version": SPEC_VERSION, "id": oid,
                                 **{k: v for k, v in props.items() if v not in (None, "")}}
            self.observables.append(oid)
        return oid

    def sdo(self, obj_type: str, **props: Any) -> str:
        oid = f"{obj_type}--{uuid.uuid4()}"
        self.objects[oid] = {"type": obj_type, "spec_version": SPEC_VERSION, "id": oid,
                             "created_by_ref": _PRODUCER_ID, "created": self.now, "modified": self.now,
                             **{k: v for k, v in props.items() if v not in (None, "", [])}}
        return oid

    def rel(self, src: str | None, rtype: str, dst: str | None) -> None:
        if src and dst and src != dst:
            self.sdo("relationship", relationship_type=rtype, source_ref=src, target_ref=dst)


def _addr(b: _Bundle, ip: Any) -> str | None:
    s = str(ip or "").strip()
    if not is_ip(s):
        return None
    return b.sco("ipv6-addr" if ":" in s else "ipv4-addr", value=s)


def _domain(b: _Bundle, name: Any) -> str | None:
    s = str(name or "").strip().rstrip(".").lower()
    return b.sco("domain-name", value=s) if is_domain(s) else None


def _strings(v: Any) -> Iterable[str]:
    if isinstance(v, list):
        for x in v[:1000]:
            if isinstance(x, str):
                yield x
            elif isinstance(x, Mapping):
                for k in ("value", "address", "ip", "data"):
                    if isinstance(x.get(k), str):
                        yield x[k]
                        break


def _infrastructure(b: _Bundle, col: Collected) -> str | None:
    url_id = b.sco("url", value=col.target) if col.target.lower().startswith(("http://", "https://")) else None
    host = col.host.strip("[]")
    host_id = _addr(b, host) if is_ip(host) else _domain(b, host)
    dns = col.infrastructure.get("dns") or {}
    if isinstance(dns, Mapping) and host_id and not is_ip(host):
        for ip in list(_strings(dns.get("A"))) + list(_strings(dns.get("AAAA"))):
            b.rel(host_id, "resolves-to", _addr(b, ip))
        for cname in _strings(dns.get("CNAME")):
            b.rel(host_id, "resolves-to", _domain(b, cname))
    ipi = col.infrastructure.get("ip_info") or {}
    if isinstance(ipi, Mapping) and isinstance(ipi.get("ips"), list):
        for e in ipi["ips"][:200]:
            if isinstance(e, Mapping):
                a = _addr(b, e.get("ip"))
                if host_id and not is_ip(host):
                    b.rel(host_id, "resolves-to", a)
    subs = col.infrastructure.get("subdomains") or {}
    if isinstance(subs, Mapping) and isinstance(subs.get("subdomains"), list):
        for e in subs["subdomains"][:MAX_OBSERVABLES]:
            if not isinstance(e, Mapping):
                continue
            sid = _domain(b, e.get("name"))
            for ip in _strings(e.get("a")):
                b.rel(sid, "resolves-to", _addr(b, ip))
            for cname in _strings(e.get("cname")):
                b.rel(sid, "resolves-to", _domain(b, cname))
    return url_id or host_id


def _ext_refs(f: NFinding) -> list[dict[str, str]]:
    refs: list[dict[str, str]] = []
    if f.vuln_id.startswith("CVE-"):
        refs.append({"source_name": "cve", "external_id": f.vuln_id})
    elif f.vuln_id:
        src = "ghsa" if f.vuln_id.startswith("GHSA-") else "osv"
        refs.append({"source_name": src, "external_id": f.vuln_id})
    refs += [{"source_name": "cwe", "external_id": f"CWE-{c}"} for c in f.cwe_ids]
    for r in f.references[:20]:
        if r.lower().startswith(("https://", "http://")) and " " not in r:
            refs.append({"source_name": "reference", "url": r})
    return refs


def build_stix(col: Collected, now: _dt.datetime | None = None) -> dict[str, Any]:
    b = _Bundle(now or _dt.datetime.now(_dt.timezone.utc))
    b.add({"type": "identity", "spec_version": SPEC_VERSION, "id": _PRODUCER_ID, "created": _PRODUCER_TIME,
           "modified": _PRODUCER_TIME, "name": GENERATOR, "identity_class": "system",
           "description": f"{GENERATOR} automated website and vulnerability analysis"})
    anchor = _infrastructure(b, col) if col.kind == "scan" else None
    vulns: dict[str, str] = {}
    for f in col.findings:
        if f.vuln_id:
            vid = vulns.get(f.vuln_id)
            if vid is None:
                vid = vulns[f.vuln_id] = b.sdo(
                    "vulnerability", name=f.vuln_id, description=f.description[:10_000] or None,
                    external_references=_ext_refs(f), labels=[f.severity.lower()])
            if f.component:
                sw = b.sco("software", name=f.component, version=f.version or None, cpe=f.cpe or None)
                b.rel(sw, "has", vid)
            elif anchor:
                b.rel(anchor, "has", vid)
        elif anchor:
            body = "\n\n".join(x for x in (f.description, f"Recommendation: {f.recommendation}"
                                           if f.recommendation else "", f"Evidence: {f.evidence}"
                                           if f.evidence else "") if x)
            b.sdo("note", abstract=f"[{f.severity}] {f.title}"[:1000], content=(body or f.title)[:20_000],
                  object_refs=[anchor], labels=[f.severity.lower(), f.module] if f.module else [f.severity.lower()],
                  external_references=_ext_refs(f) or None)
    if b.observables:
        first = iso_z(col.started, millis=True) if col.started else b.now
        last = iso_z(col.finished, millis=True) if col.finished else first
        if last < first:
            last = first
        b.sdo("observed-data", first_observed=first, last_observed=last, number_observed=1,
              object_refs=list(b.observables))
    refs = [oid for oid in b.objects if oid != _PRODUCER_ID]
    if refs:
        types = ["vulnerability"] if vulns else []
        if b.observables:
            types.append("observed-data")
        b.sdo("report", name=col.title[:300] or "WebCheck Pro report", published=b.now,
              report_types=types or ["observed-data"], object_refs=refs,
              description=f"Exported by {GENERATOR} {version()}" + (f" for {col.target}" if col.target else ""))
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(b.objects.values())}


def to_stix(report: Any, kind: str | None = None) -> dict[str, Any]:
    """STIX 2.1 bundle (dict) for a scan or vulnerability report."""
    return build_stix(collect(report, kind))

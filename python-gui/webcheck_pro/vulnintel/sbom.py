"""SBOM import (CycloneDX JSON 1.2–1.6 / XML, SPDX JSON 2.2–2.3 / tag-value, SPDX 3.0 JSON-LD) and CycloneDX 1.5
export with VEX-style vulnerability analysis."""

from __future__ import annotations

import datetime as _dt
import json
import re
import uuid
from typing import Any

from .cpe import Cpe, CpeError
from .purl import PackageURL, PurlError
from .vex import OPENVEX_TO_CDX

MAX_SBOM_BYTES = 64 * 1024 * 1024
MAX_COMPONENTS = 100_000


class SbomError(ValueError):
    pass


# Type-tolerant accessors: SBOMs are untrusted input, and a wrongly typed field (``"licenses": ["MIT"]``,
# ``"supplier": "Acme"``, ``"name": 5``) must degrade to "field missing", never to AttributeError/TypeError.
def _d(x: Any) -> dict[str, Any]:
    return x if isinstance(x, dict) else {}


def _l(x: Any) -> list[Any]:
    return x if isinstance(x, list) else []


def _s(x: Any) -> str:
    """Scalars (str/int/float) as text; containers, booleans and null as ''."""
    if isinstance(x, bool) or x is None:
        return ""
    return str(x) if isinstance(x, (str, int, float)) else ""


def _component(name: str, version: str = "", *, vendor: str = "", purl: str = "", cpe: str = "",
               bom_ref: str = "", licenses: list[str] | None = None, hashes: dict[str, str] | None = None,
               ctype: str = "") -> dict[str, Any] | None:
    name = (name or "").strip()[:500]
    p = None
    if purl:
        try:
            p = PackageURL.parse(purl)
        except PurlError:
            p = None
    c = None
    if cpe:
        try:
            c = Cpe.parse(cpe)
        except CpeError:
            c = None
    if not name and p:
        name = p.name
    if not name:
        return None
    version = (version or (p.version if p and p.version else "") or "").strip()[:200]
    return {"vendor": (vendor or (p.namespace if p and p.type == "maven" else "") or (c.raw("vendor") if c else ""))[:200],
            "product": name, "version": version, "purl": str(p) if p else "", "cpe": c.to_fs() if c else "",
            "ecosystem": (p.ecosystem or "") if p else "", "package_name": p.package_name if p else "",
            "bom_ref": (bom_ref or "")[:500], "licenses": licenses or [], "hashes": hashes or {},
            "type": ctype}


def detect_format(data: bytes) -> str:
    try:
        return _detect_format(data)
    except RecursionError:
        raise SbomError("SBOM nesting too deep") from None


def _detect_format(data: bytes) -> str:
    head = data[:4096].lstrip()
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    if head.startswith(b"{"):
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError) as e:
            raise SbomError(f"invalid JSON: {e}") from None
        if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
            return "cyclonedx-json"
        if not isinstance(doc, dict):
            raise SbomError("JSON document is neither CycloneDX nor SPDX")
        if str(doc.get("spdxVersion", "")).startswith("SPDX-"):
            return "spdx-json"
        if "spdx.org/rdf/3" in json.dumps(doc.get("@context", ""))[:2000] and isinstance(doc.get("@graph"), list):
            return "spdx3-json"
        raise SbomError("JSON document is neither CycloneDX nor SPDX")
    if head.startswith(b"<"):
        if b"cyclonedx.org/schema/bom" in data[:8192]:
            return "cyclonedx-xml"
        raise SbomError("XML document is not a CycloneDX BOM")
    if b"SPDXVersion:" in data[:8192]:
        return "spdx-tag"
    raise SbomError("unrecognised SBOM format")


def parse_sbom(data: bytes) -> dict[str, Any]:
    """Returns ``{"format", "spec_version", "name", "components": [...]}``."""
    if len(data) > MAX_SBOM_BYTES:
        raise SbomError("SBOM too large")
    try:
        return _parse_sbom(data)
    except SbomError:
        raise
    except RecursionError:
        raise SbomError("SBOM nesting too deep") from None
    except (TypeError, AttributeError, KeyError, ValueError, UnicodeError, SyntaxError) as e:
        # SyntaxError covers xml.etree.ElementTree.ParseError (and defusedxml's errors derive from ValueError)
        raise SbomError(f"malformed SBOM: {type(e).__name__}: {str(e)[:200]}") from None


def _parse_sbom(data: bytes) -> dict[str, Any]:
    fmt = detect_format(data)
    if fmt == "cyclonedx-json":
        res = _cdx_json(json.loads(data.decode("utf-8-sig")))
    elif fmt == "spdx-json":
        res = _spdx_json(json.loads(data.decode("utf-8-sig")))
    elif fmt == "spdx3-json":
        res = _spdx3_json(json.loads(data.decode("utf-8-sig")))
    elif fmt == "cyclonedx-xml":
        res = _cdx_xml(data)
    else:
        res = _spdx_tag(data.decode("utf-8", errors="replace"))
    res["format"] = fmt
    if len(res["components"]) > MAX_COMPONENTS:
        raise SbomError("too many components")
    return res


def _cdx_json(doc: dict[str, Any]) -> dict[str, Any]:
    comps: list[dict[str, Any]] = []

    def walk(items: list[Any], depth: int = 0) -> None:
        if depth > 20:
            return
        for c in _l(items):
            if not isinstance(c, dict):
                continue
            lic = []
            for l_ in _l(c.get("licenses")):
                l_ = _d(l_)
                lo = _d(l_.get("license"))
                lid = _s(lo.get("id")) or _s(lo.get("name")) or _s(l_.get("expression"))
                if lid:
                    lic.append(lid)
            hashes = {_s(h.get("alg")): _s(h.get("content")) for h in map(_d, _l(c.get("hashes")))
                      if _s(h.get("alg"))}
            vendor = _s(c.get("group")) or _s(_d(c.get("supplier")).get("name")) or _s(c.get("publisher"))
            e = _component(_s(c.get("name")), _s(c.get("version")), vendor=vendor, purl=_s(c.get("purl")),
                           cpe=_s(c.get("cpe")), bom_ref=_s(c.get("bom-ref")), licenses=lic, hashes=hashes,
                           ctype=_s(c.get("type")))
            if e:
                comps.append(e)
            walk(c.get("components"), depth + 1)

    walk(doc.get("components"))
    meta = _d(doc.get("metadata"))
    return {"spec_version": _s(doc.get("specVersion")), "name": _s(_d(meta.get("component")).get("name")),
            "components": comps}


def _cdx_xml(data: bytes) -> dict[str, Any]:
    try:
        from defusedxml.ElementTree import fromstring  # type: ignore
    except ImportError:  # pragma: no cover
        from xml.etree.ElementTree import fromstring  # noqa: S405
    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:   # anywhere, not just the header
        raise SbomError("XML with DTD/entity declarations refused")
    # DTD/entity declarations rejected above, so no entity expansion/XXE is possible.
    root = fromstring(data)  # nosec B314
    m = re.search(r"cyclonedx\.org/schema/bom/([\d.]+)", root.tag)
    ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
    comps = []

    def walk(parent: Any, depth: int = 0) -> None:
        # only <bom><components> (and nested <components>): <metadata><component> is the SBOM subject and
        # <metadata><tools><components> are the generating tools - neither is installed software
        if parent is None or depth > 20:
            return
        for c in parent.findall(f"{ns}component"):
            g = lambda t: (c.findtext(f"{ns}{t}") or "").strip()  # noqa: E731
            lic = [(l_.findtext(f"{ns}id") or l_.findtext(f"{ns}name") or "").strip()
                   for l_ in c.iter(f"{ns}license")]
            hashes = {h.get("alg"): (h.text or "").strip() for h in c.findall(f"{ns}hashes/{ns}hash") if h.get("alg")}
            e = _component(g("name"), g("version"), vendor=g("group") or g("publisher"), purl=g("purl"),
                           cpe=g("cpe"), bom_ref=c.get("bom-ref", ""), licenses=[x for x in lic if x],
                           hashes=hashes, ctype=c.get("type", ""))
            if e:
                comps.append(e)
            walk(c.find(f"{ns}components"), depth + 1)

    walk(root.find(f"{ns}components"))
    meta_name = (root.findtext(f"{ns}metadata/{ns}component/{ns}name") or "").strip()
    return {"spec_version": m[1] if m else "", "name": meta_name, "components": comps}


def _spdx_pkg(p: dict[str, Any]) -> dict[str, Any] | None:
    purl = cpe = ""
    for r in map(_d, _l(p.get("externalRefs"))):
        t = _s(r.get("referenceType"))
        if t == "purl" and not purl:
            purl = _s(r.get("referenceLocator"))
        elif t in ("cpe23Type", "cpe22Type") and not cpe:
            cpe = _s(r.get("referenceLocator"))
    supplier = _s(p.get("supplier"))
    vendor = re.sub(r"^(Organization|Person):\s*", "", supplier) if supplier not in ("NOASSERTION", "") else ""
    lic = [_s(p.get(k)) for k in ("licenseConcluded", "licenseDeclared")
           if _s(p.get(k)) and _s(p.get(k)) not in ("NOASSERTION", "NONE")]
    hashes = {_s(c.get("algorithm")): _s(c.get("checksumValue")) for c in map(_d, _l(p.get("checksums")))
              if _s(c.get("algorithm"))}
    return _component(_s(p.get("name")), _s(p.get("versionInfo")), vendor=vendor, purl=purl, cpe=cpe,
                      bom_ref=_s(p.get("SPDXID")), licenses=lic[:1], hashes=hashes, ctype="library")


def _spdx_json(doc: dict[str, Any]) -> dict[str, Any]:
    comps = [c for c in (_spdx_pkg(p) for p in _l(doc.get("packages")) if isinstance(p, dict)) if c]
    return {"spec_version": _s(doc.get("spdxVersion")), "name": _s(doc.get("name")), "components": comps}


def _spdx_tag(text: str) -> dict[str, Any]:
    pkgs: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    version = name = ""
    in_text = False
    for line in text.splitlines():
        if in_text:
            if "</text>" in line:
                in_text = False
            continue
        if "<text>" in line and "</text>" not in line:
            in_text = True
        k, sep, v = line.partition(":")
        if not sep:
            continue
        k, v = k.strip(), v.strip()
        if k == "SPDXVersion":
            version = v
        elif k == "DocumentName":
            name = v
        elif k == "PackageName":
            cur = {"name": v, "externalRefs": [], "checksums": []}
            pkgs.append(cur)
        elif cur is not None:
            if k == "PackageVersion":
                cur["versionInfo"] = v
            elif k == "SPDXID":
                cur["SPDXID"] = v
            elif k == "PackageSupplier":
                cur["supplier"] = v
            elif k in ("PackageLicenseConcluded", "PackageLicenseDeclared"):
                cur["licenseConcluded" if k.endswith("Concluded") else "licenseDeclared"] = v
            elif k == "ExternalRef":
                parts = v.split()
                if len(parts) >= 3:
                    cur["externalRefs"].append({"referenceCategory": parts[0], "referenceType": parts[1],
                                                "referenceLocator": parts[2]})
            elif k == "PackageChecksum":
                alg, _, val = v.partition(":")
                cur["checksums"].append({"algorithm": alg.strip(), "checksumValue": val.strip()})
    comps = [c for c in (_spdx_pkg(p) for p in pkgs) if c]
    return {"spec_version": version, "name": name, "components": comps}



_SPDX3_PURPOSE = {"application": "application", "library": "library", "framework": "framework",
                  "container": "container", "firmware": "firmware", "device": "device",
                  "operatingSystem": "operating-system"}


def _spdx3_json(doc: dict[str, Any]) -> dict[str, Any]:
    """SPDX 3.0 JSON-LD serialisation: ``software_Package`` elements of ``@graph`` (name,
    ``software_packageVersion``, ``software_packageUrl``, ``externalIdentifier`` cpe23/purl, ``verifiedUsing``
    hashes, ``suppliedBy`` organisation) plus declared/concluded licence relationships."""
    graph = [e for e in doc.get("@graph") or [] if isinstance(e, dict)]
    by_id = {str(e.get("spdxId") or e.get("@id") or ""): e for e in graph}
    lic: dict[str, list[str]] = {}
    for r in graph:
        if r.get("type") == "Relationship" and r.get("relationshipType") in ("hasConcludedLicense",
                                                                             "hasDeclaredLicense"):
            for to in r.get("to") or []:
                el = by_id.get(str(to)) or {}
                expr = el.get("simplelicensing_licenseExpression") or el.get("name")
                if expr:
                    lic.setdefault(str(r.get("from")), []).append(str(expr))
    comps = []
    name = ""
    for e in graph:
        typ = str(e.get("type") or e.get("@type") or "")
        if typ == "SpdxDocument" and not name:
            name = str(e.get("name") or "")
        if typ not in ("software_Package", "Package"):
            continue
        purl = str(e.get("software_packageUrl") or "")
        cpe = ""
        for x in e.get("externalIdentifier") or []:
            if not isinstance(x, dict):
                continue
            t, ident = x.get("externalIdentifierType"), str(x.get("identifier") or "")
            if t == "packageUrl" and not purl:
                purl = ident
            elif t in ("cpe23", "cpe22") and not cpe:
                cpe = ident
        sup = by_id.get(str(e.get("suppliedBy") or "")) or {}
        hashes = {str(h.get("algorithm")): str(h.get("hashValue")) for h in e.get("verifiedUsing") or []
                  if isinstance(h, dict) and h.get("algorithm") and h.get("hashValue")}
        c = _component(str(e.get("name") or ""), str(e.get("software_packageVersion") or ""),
                       vendor=str(sup.get("name") or ""), purl=purl, cpe=cpe,
                       bom_ref=str(e.get("spdxId") or ""), licenses=lic.get(str(e.get("spdxId")), [])[:1],
                       hashes=hashes, ctype=_SPDX3_PURPOSE.get(str(e.get("software_primaryPurpose") or ""), "library"))
        if c:
            comps.append(c)
    return {"spec_version": "SPDX-3.0", "name": name, "components": comps}

# ------------------------------------------------------------------ export --
def _cwe_number(c: Any) -> int | None:
    """``CWE-79`` / ``cwe-79`` / ``79`` / 79 -> 79; anything else -> None."""
    t = str(c or "").strip().upper()
    t = t[4:] if t.startswith("CWE-") else t
    return int(t) if t.isascii() and t.isdigit() and len(t) <= 7 else None


def _vex_of(comp: dict[str, Any] | None, vuln_id: str) -> dict[str, Any] | None:
    vx = ((comp or {}).get("meta") or {}).get("vex") or {}
    st = vx.get(vuln_id.upper()) if isinstance(vx, dict) else None
    return st if isinstance(st, dict) else None


_VEX_STATE = {"open": ("in_triage", None), "accepted_risk": ("exploitable", "will_not_fix"),
              "false_positive": ("false_positive", None), "remediated": ("resolved", "update")}


def export_cyclonedx(asset: dict[str, Any], components: list[dict[str, Any]], matches: list[dict[str, Any]],
                     vulns: dict[str, dict[str, Any]], *, tool_version: str = "3") -> dict[str, Any]:
    """CycloneDX 1.5 JSON BOM for one asset; ``matches`` -> ``vulnerabilities`` with ``analysis``."""
    now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": now,
                     "tools": {"components": [{"type": "application", "name": "WebCheck Pro", "version": tool_version}]},
                     "component": {"type": "application", "bom-ref": f"asset-{asset['id']}", "name": asset["name"]}},
        "components": [], "vulnerabilities": []}
    refs: dict[int, str] = {}
    by_id = {c["id"]: c for c in components}
    for c in components:
        ref = c.get("bom_ref") or f"component-{c['id']}"
        refs[c["id"]] = ref
        e: dict[str, Any] = {"type": c.get("type") or "library", "bom-ref": ref, "name": c["product"]}
        if c.get("vendor"):
            e["group" if c.get("ecosystem") == "Maven" else "publisher"] = c["vendor"]
        for k in ("version", "purl", "cpe"):
            if c.get(k):
                e[k] = c[k]
        if c.get("licenses"):
            e["licenses"] = [{"license": {"id" if re.fullmatch(r"[A-Za-z0-9.+-]+", l_) else "name": l_}}
                             for l_ in c["licenses"]]
        if c.get("hashes"):
            e["hashes"] = [{"alg": k, "content": v} for k, v in c["hashes"].items() if k and v]
        bom["components"].append(e)
    by_vuln: dict[str, list[dict[str, Any]]] = {}
    for m in matches:
        by_vuln.setdefault(m["vuln_id"], []).append(m)
    for vid, ms in sorted(by_vuln.items()):
        v = vulns.get(vid, {})
        entry: dict[str, Any] = {"id": vid, "bom-ref": f"vuln-{vid}"}
        src_url = (f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.startswith("CVE-") else
                   f"https://osv.dev/vulnerability/{vid}")
        entry["source"] = {"name": "NVD" if vid.startswith("CVE-") else "OSV", "url": src_url}
        ratings = []
        for mtr in v.get("cvss") or []:
            meth = {"2.0": "CVSSv2", "3.0": "CVSSv3", "3.1": "CVSSv31", "4.0": "CVSSv4"}.get(mtr.get("version"))
            if meth and mtr.get("score") is not None:
                ratings.append({"score": mtr["score"], "severity": mtr.get("severity") or "unknown",
                                "method": meth, "vector": mtr.get("vector")})
        if ratings:
            entry["ratings"] = ratings
        if v.get("cwe_ids"):
            cwes = [_cwe_number(c) for c in v["cwe_ids"]]
            entry["cwes"] = list(dict.fromkeys(c for c in cwes if c is not None))
        if v.get("description"):
            entry["description"] = v["description"][:10000]
        if v.get("published"):
            entry["published"] = v["published"]
        st = ms[0]["status"]
        state, resp = _VEX_STATE.get(st, ("in_triage", None))
        analysis: dict[str, Any] = {"state": state}
        vx = _vex_of(by_id.get(ms[0]["component_id"]), vid)
        if vx and st == "false_positive" and vx.get("status") == "not_affected":
            analysis["state"] = "not_affected"       # imported VEX: keep the supplier's justification
            just = vx.get("cdx_justification") or OPENVEX_TO_CDX.get(vx.get("justification", ""))
            if just:
                analysis["justification"] = just
        if resp:
            analysis["response"] = [resp]
        if ms[0].get("notes"):
            analysis["detail"] = ms[0]["notes"][:5000]
        entry["analysis"] = analysis
        entry["affects"] = [{"ref": refs[m["component_id"]]} for m in ms if m["component_id"] in refs]
        bom["vulnerabilities"].append(entry)
    return bom

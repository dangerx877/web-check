"""SBOM import (CycloneDX JSON 1.2–1.6 / XML, SPDX JSON 2.2–2.3 / tag-value) and CycloneDX 1.5 export
with VEX-style vulnerability analysis."""

from __future__ import annotations

import datetime as _dt
import json
import re
import uuid
from typing import Any

from .cpe import Cpe, CpeError
from .purl import PackageURL, PurlError

MAX_SBOM_BYTES = 64 * 1024 * 1024
MAX_COMPONENTS = 100_000


class SbomError(ValueError):
    pass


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
    head = data[:4096].lstrip()
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    if head.startswith(b"{"):
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError) as e:
            raise SbomError(f"invalid JSON: {e}") from None
        if doc.get("bomFormat") == "CycloneDX":
            return "cyclonedx-json"
        if str(doc.get("spdxVersion", "")).startswith("SPDX-"):
            return "spdx-json"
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
    fmt = detect_format(data)
    if fmt == "cyclonedx-json":
        res = _cdx_json(json.loads(data.decode("utf-8-sig")))
    elif fmt == "spdx-json":
        res = _spdx_json(json.loads(data.decode("utf-8-sig")))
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
        for c in items or []:
            if not isinstance(c, dict):
                continue
            lic = []
            for l_ in c.get("licenses") or []:
                lid = (l_.get("license") or {}).get("id") or (l_.get("license") or {}).get("name") or l_.get("expression")
                if lid:
                    lic.append(str(lid))
            hashes = {h.get("alg"): h.get("content") for h in c.get("hashes") or [] if h.get("alg")}
            vendor = c.get("group") or (c.get("supplier") or {}).get("name") or c.get("publisher") or ""
            e = _component(c.get("name", ""), c.get("version", ""), vendor=vendor, purl=c.get("purl", ""),
                           cpe=c.get("cpe", ""), bom_ref=c.get("bom-ref", ""), licenses=lic, hashes=hashes,
                           ctype=c.get("type", ""))
            if e:
                comps.append(e)
            walk(c.get("components") or [], depth + 1)

    walk(doc.get("components") or [])
    meta = doc.get("metadata") or {}
    return {"spec_version": str(doc.get("specVersion", "")), "name": (meta.get("component") or {}).get("name", ""),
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
    for c in root.iter(f"{ns}component"):
        g = lambda t: (c.findtext(f"{ns}{t}") or "").strip()  # noqa: E731
        lic = [(l_.findtext(f"{ns}id") or l_.findtext(f"{ns}name") or "").strip() for l_ in c.iter(f"{ns}license")]
        e = _component(g("name"), g("version"), vendor=g("group") or g("publisher"), purl=g("purl"), cpe=g("cpe"),
                       bom_ref=c.get("bom-ref", ""), licenses=[x for x in lic if x], ctype=c.get("type", ""))
        if e:
            comps.append(e)
    return {"spec_version": m[1] if m else "", "name": "", "components": comps}


def _spdx_pkg(p: dict[str, Any]) -> dict[str, Any] | None:
    purl = cpe = ""
    for r in p.get("externalRefs") or []:
        t = r.get("referenceType", "")
        if t == "purl" and not purl:
            purl = r.get("referenceLocator", "")
        elif t in ("cpe23Type", "cpe22Type") and not cpe:
            cpe = r.get("referenceLocator", "")
    supplier = str(p.get("supplier") or "")
    vendor = re.sub(r"^(Organization|Person):\s*", "", supplier) if supplier not in ("NOASSERTION", "") else ""
    lic = [p[k] for k in ("licenseConcluded", "licenseDeclared") if p.get(k) and p[k] not in ("NOASSERTION", "NONE")]
    hashes = {c.get("algorithm"): c.get("checksumValue") for c in p.get("checksums") or [] if c.get("algorithm")}
    return _component(p.get("name", ""), p.get("versionInfo", ""), vendor=vendor, purl=purl, cpe=cpe,
                      bom_ref=p.get("SPDXID", ""), licenses=lic[:1], hashes=hashes, ctype="library")


def _spdx_json(doc: dict[str, Any]) -> dict[str, Any]:
    comps = [c for c in (_spdx_pkg(p) for p in doc.get("packages") or [] if isinstance(p, dict)) if c]
    return {"spec_version": doc.get("spdxVersion", ""), "name": doc.get("name", ""), "components": comps}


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


# ------------------------------------------------------------------ export --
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
            entry["cwes"] = [int(c.split("-")[1]) for c in v["cwe_ids"] if c.split("-")[1].isdigit()]
        if v.get("description"):
            entry["description"] = v["description"][:10000]
        if v.get("published"):
            entry["published"] = v["published"]
        st = ms[0]["status"]
        state, resp = _VEX_STATE.get(st, ("in_triage", None))
        analysis: dict[str, Any] = {"state": state}
        if resp:
            analysis["response"] = [resp]
        if ms[0].get("notes"):
            analysis["detail"] = ms[0]["notes"][:5000]
        entry["analysis"] = analysis
        entry["affects"] = [{"ref": refs[m["component_id"]]} for m in ms if m["component_id"] in refs]
        bom["vulnerabilities"].append(entry)
    return bom

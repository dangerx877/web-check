"""VEX (Vulnerability Exploitability eXchange) import: OpenVEX 0.x and CycloneDX VEX (1.4–1.6, JSON).

A VEX statement says whether a product is affected by a vulnerability. Statements are normalised to

``{"vuln": "CVE-…", "aliases": [...], "products": [{"purl", "cpe", "bom_ref"}], "status", "justification",
"detail", "action", "timestamp", "format"}``

with ``status`` one of ``not_affected`` / ``affected`` / ``fixed`` / ``under_investigation`` (OpenVEX terms;
CycloneDX analysis states are mapped onto them as the CISA "Minimum Requirements for VEX" document does).

Applying statements to matches lives in :mod:`engine` (``vex_decision``). Specifications:
OpenVEX https://github.com/openvex/spec (OPENVEX-SPEC.md), CycloneDX https://cyclonedx.org/docs/1.6/json/
(``vulnerabilities[].analysis``).
"""

from __future__ import annotations

import json
from typing import Any

from .purl import PackageURL, PurlError

MAX_VEX_BYTES = 32 * 1024 * 1024
MAX_STATEMENTS = 200_000

STATUSES = ("not_affected", "affected", "fixed", "under_investigation")
OPENVEX_JUSTIFICATIONS = ("component_not_present", "vulnerable_code_not_present",
                          "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
                          "inline_mitigations_already_exist")
#: CycloneDX analysis.state -> OpenVEX status
_CDX_STATE = {"not_affected": "not_affected", "false_positive": "not_affected", "resolved": "fixed",
              "resolved_with_pedigree": "fixed", "exploitable": "affected", "in_triage": "under_investigation"}
#: OpenVEX justification <-> CycloneDX analysis.justification (CISA VEX minimum requirements mapping)
OPENVEX_TO_CDX = {"component_not_present": "code_not_present", "vulnerable_code_not_present": "code_not_present",
                  "vulnerable_code_not_in_execute_path": "code_not_reachable",
                  "vulnerable_code_cannot_be_controlled_by_adversary": "requires_environment",
                  "inline_mitigations_already_exist": "protected_by_mitigating_control"}
_CDX_TO_OPENVEX = {"code_not_present": "vulnerable_code_not_present",
                   "code_not_reachable": "vulnerable_code_not_in_execute_path",
                   "requires_configuration": "vulnerable_code_cannot_be_controlled_by_adversary",
                   "requires_dependency": "component_not_present",
                   "requires_environment": "vulnerable_code_cannot_be_controlled_by_adversary",
                   "protected_by_compiler": "inline_mitigations_already_exist",
                   "protected_at_runtime": "inline_mitigations_already_exist",
                   "protected_at_perimeter": "inline_mitigations_already_exist",
                   "protected_by_mitigating_control": "inline_mitigations_already_exist"}


class VexError(ValueError):
    pass


def _s(v: Any, limit: int = 2000) -> str:
    return str(v or "").replace("\x00", "").strip()[:limit]


def _product(ident: Any) -> dict[str, str] | None:
    """An OpenVEX product (string IRI or ``{"@id", "identifiers": {"purl", "cpe23", "cpe22"}}``)."""
    purl = cpe = ""
    if isinstance(ident, str):
        raw = ident
    elif isinstance(ident, dict):
        raw = _s(ident.get("@id"))
        ids = ident.get("identifiers") or {}
        if isinstance(ids, dict):
            purl = _s(ids.get("purl"))
            cpe = _s(ids.get("cpe23") or ids.get("cpe22"))
    else:
        return None
    if raw.startswith("pkg:") and not purl:
        purl = raw
    elif raw.lower().startswith("cpe:") and not cpe:
        cpe = raw
    if purl:
        try:
            purl = str(PackageURL.parse(purl))
        except PurlError:
            purl = ""
    if not (purl or cpe):
        return None
    return {"purl": purl, "cpe": cpe, "bom_ref": ""}


def parse_openvex(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for st in doc.get("statements") or []:
        if not isinstance(st, dict):
            continue
        v = st.get("vulnerability")
        if isinstance(v, dict):                                   # v0.2.0
            vid, aliases = _s(v.get("name") or v.get("@id"), 128), [_s(a, 128) for a in v.get("aliases") or []]
        else:                                                     # v0.0.x: plain string
            vid, aliases = _s(v, 128), []
        status = _s(st.get("status"), 32).lower()
        if not vid or status not in STATUSES:
            continue
        prods: list[dict[str, str]] = []
        for p in st.get("products") or []:
            subs = p.get("subcomponents") if isinstance(p, dict) else None
            # a statement about subcomponents of a product applies to those subcomponents (the packages)
            for target in (subs or [p]):
                pr = _product(target)
                if pr:
                    prods.append(pr)
        if not prods:
            continue
        out.append({"vuln": vid, "aliases": [a for a in aliases if a][:20], "products": prods[:1000],
                    "status": status, "justification": _s(st.get("justification"), 64),
                    "detail": _s(st.get("impact_statement") or st.get("status_notes"), 5000),
                    "action": _s(st.get("action_statement"), 5000),
                    "timestamp": _s(st.get("timestamp") or doc.get("timestamp"), 40), "format": "openvex"})
        if len(out) > MAX_STATEMENTS:
            raise VexError("too many VEX statements")
    return out


def parse_cyclonedx_vex(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """``vulnerabilities[]`` with ``analysis`` of a CycloneDX BOM or standalone VEX BOM. ``affects[].ref`` is a
    bom-ref of a component in the same document, a purl, or a BOM-Link (``urn:cdx:…#bom-ref``)."""
    refs: dict[str, dict[str, str]] = {}

    def walk(items: Any, depth: int = 0) -> None:
        if depth > 20:
            return
        for c in items or []:
            if isinstance(c, dict) and c.get("bom-ref"):
                purl = _s(c.get("purl"))
                try:
                    purl = str(PackageURL.parse(purl)) if purl else ""
                except PurlError:
                    purl = ""
                refs[_s(c["bom-ref"], 500)] = {"purl": purl, "cpe": _s(c.get("cpe")), "bom_ref": _s(c["bom-ref"], 500)}
            if isinstance(c, dict):
                walk(c.get("components"), depth + 1)

    walk(doc.get("components"))
    out: list[dict[str, Any]] = []
    for v in doc.get("vulnerabilities") or []:
        if not isinstance(v, dict) or not isinstance(v.get("analysis"), dict):
            continue
        an = v["analysis"]
        status = _CDX_STATE.get(_s(an.get("state"), 32).lower())
        vid = _s(v.get("id"), 128)
        if not status or not vid:
            continue
        aliases = [_s(r.get("id"), 128) for r in v.get("references") or [] if isinstance(r, dict) and r.get("id")]
        prods: list[dict[str, str]] = []
        for a in v.get("affects") or []:
            ref = _s((a or {}).get("ref"), 2000) if isinstance(a, dict) else ""
            if not ref:
                continue
            frag = ref.split("#", 1)[1] if ref.startswith("urn:cdx:") and "#" in ref else ref
            if frag in refs:
                prods.append(refs[frag])
            elif frag.startswith("pkg:"):
                pr = _product(frag)
                if pr:
                    prods.append(pr)
            else:
                prods.append({"purl": "", "cpe": "", "bom_ref": frag[:500]})
        if not prods:
            continue
        cdx_just = _s(an.get("justification"), 64)
        resp = [_s(r, 64) for r in an.get("response") or []]
        out.append({"vuln": vid, "aliases": aliases[:20], "products": prods[:1000], "status": status,
                    "justification": _CDX_TO_OPENVEX.get(cdx_just, ""), "cdx_justification": cdx_just,
                    "detail": _s(an.get("detail"), 5000), "action": ", ".join(r for r in resp if r),
                    "timestamp": _s(an.get("lastUpdated") or an.get("firstIssued"), 40), "format": "cyclonedx"})
        if len(out) > MAX_STATEMENTS:
            raise VexError("too many VEX statements")
    return out


def parse_vex(data: bytes | str | dict[str, Any]) -> dict[str, Any]:
    """-> ``{"format": "openvex"|"cyclonedx", "statements": [...]}``"""
    if isinstance(data, dict):
        doc = data
    else:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if len(raw) > MAX_VEX_BYTES:
            raise VexError("VEX document too large")
        try:
            doc = json.loads(raw.decode("utf-8-sig"))
        except (ValueError, UnicodeDecodeError) as e:
            raise VexError(f"invalid JSON: {e}") from None
    if not isinstance(doc, dict):
        raise VexError("VEX document must be a JSON object")
    ctx = json.dumps(doc.get("@context", ""))[:500]
    if "openvex" in ctx or ("statements" in doc and "bomFormat" not in doc):
        return {"format": "openvex", "statements": parse_openvex(doc)}
    if doc.get("bomFormat") == "CycloneDX":
        return {"format": "cyclonedx", "statements": parse_cyclonedx_vex(doc)}
    raise VexError("not an OpenVEX or CycloneDX VEX document")


def product_matches(prod: dict[str, str], purl: str, cpe: str, bom_ref: str) -> bool:
    """Does a VEX product identify the component? purl: equal ignoring qualifiers/subpath; a version-less
    product purl covers every version (OpenVEX). CPE: equal vendor/product and equal or ANY version."""
    if prod.get("bom_ref") and bom_ref and prod["bom_ref"] == bom_ref:
        return True
    if prod.get("purl") and purl:
        try:
            a, b = PackageURL.parse(prod["purl"]), PackageURL.parse(purl)
        except PurlError:
            return False
        if (a.type, a.namespace, a.name) != (b.type, b.namespace, b.name):
            return False
        return a.version is None or a.version == b.version
    if prod.get("cpe") and cpe:
        from .cpe import ANY, Cpe, CpeError
        try:
            a2, b2 = Cpe.parse(prod["cpe"]), Cpe.parse(cpe)
        except CpeError:
            return False
        return a2.key == b2.key and (a2.version in (ANY,) or a2.raw("version") == b2.raw("version"))
    return False

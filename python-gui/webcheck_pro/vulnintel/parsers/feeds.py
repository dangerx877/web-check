"""Parsers for NVD CVE API 2.0, CVE JSON 5.x (CVE List V5), OSV (incl. GitHub advisory-database files),
GitHub REST ``/advisories``, CISA KEV JSON, EPSS (CSV and API JSON) and MITRE CWE XML."""

from __future__ import annotations

import csv
import functools
import io
from typing import Any, Callable, Iterable, Iterator

from .. import cvss as C
from ..purl import PackageURL, PurlError, purl_for
from . import CVE_RE, Advisory, FeedFormatError, add_ref, clean_text, iso, norm_cwe

def _d(x: Any) -> dict[str, Any]:
    return x if isinstance(x, dict) else {}


def _l(x: Any) -> list[Any]:
    return x if isinstance(x, list) else []


def _dicts(x: Any) -> list[dict[str, Any]]:
    """Only the dict elements of a list (feeds are untrusted: a wrongly typed element is skipped, not fatal)."""
    return [e for e in x if isinstance(e, dict)] if isinstance(x, list) else []


def _record_guard(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Per-record parsers: any type confusion left in a record (a string where an object is expected, ...)
    becomes :class:`FeedFormatError`, which the bulk importers count as a skipped record instead of aborting."""
    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except FeedFormatError:
            raise
        except (TypeError, AttributeError, KeyError, RecursionError) as e:
            raise FeedFormatError(f"malformed record: {type(e).__name__}: {str(e)[:200]}") from None
    return wrapper


# ====================================================================== NVD ===
NVD_SOURCE = "nvd"


def parse_nvd_page(data: dict[str, Any]) -> tuple[list[Advisory], dict[str, Any]]:
    """One NVD CVE API 2.0 response page (``/rest/json/cves/2.0``)."""
    if not isinstance(data, dict) or "vulnerabilities" not in data:
        raise FeedFormatError("not an NVD CVE API 2.0 response")
    meta = {k: data.get(k) for k in ("resultsPerPage", "startIndex", "totalResults", "format", "version",
                                     "timestamp")}
    if not isinstance(data["vulnerabilities"], list):
        raise FeedFormatError("NVD 'vulnerabilities' is not a list")
    out: list[Advisory] = []
    skipped = 0
    for v in data["vulnerabilities"]:
        try:
            a = parse_nvd_cve(_d(_d(v).get("cve")))
        except FeedFormatError:
            a = None
        if a:
            out.append(a)
        else:
            skipped += 1
    meta["skipped"] = skipped      # malformed or non-CVE entries ignored on this page
    return out, meta


@_record_guard
def parse_nvd_cve(cve: dict[str, Any]) -> Advisory | None:
    cid = cve.get("id", "")
    if not CVE_RE.match(cid):
        return None
    desc = next((d.get("value") for d in _dicts(cve.get("descriptions")) if d.get("lang") == "en"), "")
    adv = Advisory(NVD_SOURCE, cid, description=clean_text(desc), published=iso(cve.get("published")),
                   modified=iso(cve.get("lastModified")), status=cve.get("vulnStatus", ""),
                   url=f"https://nvd.nist.gov/vuln/detail/{cid}")
    for w in _dicts(cve.get("weaknesses")):
        for d in _dicts(w.get("description")):
            c = norm_cwe(d.get("value"))
            if c and c not in adv.cwes:
                adv.cwes.append(c)
    for r in _dicts(cve.get("references")):
        add_ref(adv.references, r.get("url"), _l(r.get("tags")), r.get("source", ""))
    metrics = _d(cve.get("metrics"))
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in _dicts(metrics.get(key)):
            d = _d(m.get("cvssData"))
            sev = d.get("baseSeverity") or m.get("baseSeverity")
            e = C.metric_entry(d.get("vectorString", ""), score=d.get("baseScore"), severity=sev,
                               source=m.get("source", ""), type_=m.get("type", ""), origin="nvd")
            if e:
                adv.cvss.append(e)
    for conf in _dicts(cve.get("configurations")):
        cop = conf.get("operator", "OR")
        nodes = _dicts(conf.get("nodes"))
        platform = [cm.get("criteria") for n in nodes for cm in _dicts(n.get("cpeMatch")) if not cm.get("vulnerable")]
        for n in nodes:
            if n.get("negate"):
                continue
            for cm in _dicts(n.get("cpeMatch")):
                if not cm.get("vulnerable") or not cm.get("criteria"):
                    continue
                entry = {"criteria": cm["criteria"], "vulnerable": True, "config_operator": cop,
                         "node_operator": n.get("operator", "OR"), "source": "nvd"}
                for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                          "versionEndExcluding", "matchCriteriaId"):
                    if cm.get(k):
                        entry[k] = cm[k]
                if cop == "AND" and platform:
                    entry["platforms"] = platform[:10]
                adv.configurations.append(entry)
    for k in ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName"):
        if cve.get(k):
            adv.kev = adv.kev or {}
            adv.kev[{"cisaExploitAdd": "dateAdded", "cisaActionDue": "dueDate", "cisaRequiredAction":
                     "requiredAction", "cisaVulnerabilityName": "vulnerabilityName"}[k]] = cve[k]
    return adv


# ================================================================ CVE JSON 5 ===
CVE5_SOURCE = "cvelist"


@_record_guard
def parse_cve5(rec: dict[str, Any]) -> Advisory | None:
    """A CVE JSON 5.x record (``cves/YYYY/NNxxx/CVE-*.json`` in CVEProject/cvelistV5)."""
    if not isinstance(rec, dict) or rec.get("dataType") != "CVE_RECORD":
        raise FeedFormatError("not a CVE JSON 5 record")
    md = _d(rec.get("cveMetadata"))
    cid = md.get("cveId", "")
    if not CVE_RE.match(cid):
        return None
    cont = _d(rec.get("containers"))
    cna = _d(cont.get("cna"))
    adv = Advisory(CVE5_SOURCE, cid, published=iso(md.get("datePublished")), modified=iso(md.get("dateUpdated")),
                   status=md.get("state", ""), url=f"https://www.cve.org/CVERecord?id={cid}")
    if adv.status == "REJECTED":
        adv.description = clean_text(next((d.get("value") for d in _dicts(cna.get("rejectedReasons"))
                                           if str(d.get("lang", "")).startswith("en")), ""))
        return adv
    adv.title = clean_text(cna.get("title"), 500)
    adv.description = clean_text(next((d.get("value") for d in _dicts(cna.get("descriptions"))
                                       if str(d.get("lang", "")).startswith("en")), ""))
    for c in [cna, *(_dicts(cont.get("adp")))]:
        origin = _d(c.get("providerMetadata")).get("shortName", "")
        for pt in _dicts(c.get("problemTypes")):
            for d in _dicts(pt.get("descriptions")):
                cw = norm_cwe(d.get("cweId"))
                if cw and cw not in adv.cwes:
                    adv.cwes.append(cw)
        for r in _dicts(c.get("references")):
            add_ref(adv.references, r.get("url"), _l(r.get("tags")), r.get("name", ""))
        for m in _dicts(c.get("metrics")):
            for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if key in m:
                    d = _d(m[key])
                    e = C.metric_entry(d.get("vectorString", ""), score=d.get("baseScore"),
                                       severity=d.get("baseSeverity"), source=origin,
                                       type_="CNA" if c is cna else "ADP", origin="cvelist")
                    if e:
                        adv.cvss.append(e)
            other = _d(m.get("other"))
            if other.get("type") == "kev" and isinstance(other.get("content"), dict):
                adv.kev = {"dateAdded": other["content"].get("dateAdded"), "reference": other["content"].get("reference")}
    for a in _dicts(cna.get("affected")):
        entry = {k: a.get(k) for k in ("vendor", "product", "packageName", "collectionURL", "defaultStatus",
                                       "versions", "cpes") if a.get(k) is not None}
        adv.cna_affected.append(entry)
        for cpe in _l(a.get("cpes")):
            if isinstance(cpe, str) and cpe.startswith("cpe:2.3:"):
                adv.configurations.append({"criteria": cpe, "vulnerable": True, "source": "cna"})
    for app in _dicts(cna.get("cpeApplicability")):
        for n in _dicts(app.get("nodes")):
            for cm in _dicts(n.get("cpeMatch")):
                if cm.get("vulnerable") and cm.get("criteria"):
                    e = {"criteria": cm["criteria"], "vulnerable": True, "source": "cna"}
                    for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                              "versionEndExcluding"):
                        if cm.get(k):
                            e[k] = cm[k]
                    adv.configurations.append(e)
    return adv


# ======================================================================= OSV ===
@_record_guard
def parse_osv(rec: dict[str, Any], source: str = "osv") -> Advisory:
    """An OSV schema record (OSV bucket, api.osv.dev, github/advisory-database files)."""
    if not isinstance(rec, dict) or not rec.get("id"):
        raise FeedFormatError("not an OSV record")
    oid = str(rec["id"])[:128]
    ds = _d(rec.get("database_specific"))
    adv = Advisory(source, oid, aliases=[str(a)[:128] for a in _l(rec.get("aliases"))][:50],
                   title=clean_text(rec.get("summary"), 500), description=clean_text(rec.get("details")),
                   published=iso(rec.get("published")), modified=iso(rec.get("modified")),
                   withdrawn=iso(rec.get("withdrawn")),
                   url=(f"https://github.com/advisories/{oid}" if oid.startswith("GHSA-")
                        else f"https://osv.dev/vulnerability/{oid}"))
    for c in _l(ds.get("cwe_ids")):
        cw = norm_cwe(c)
        if cw and cw not in adv.cwes:
            adv.cwes.append(cw)
    for r in _dicts(rec.get("references")):
        t = (r.get("type") or "WEB").upper()
        tag = {"FIX": "Patch", "ADVISORY": "Vendor Advisory", "PACKAGE": "Product"}.get(t, t.title())
        add_ref(adv.references, r.get("url"), [tag])
    for s in _dicts(rec.get("severity")):
        typ = s.get("type", "")
        if typ in ("CVSS_V2", "CVSS_V3", "CVSS_V4"):
            e = C.metric_entry(s.get("score", ""), source=oid.split("-")[0], type_="Secondary", origin=source)
            if e:
                adv.cvss.append(e)
    for a in _dicts(rec.get("affected")):
        pkg = _d(a.get("package"))
        eco, name = pkg.get("ecosystem"), pkg.get("name")
        if not (eco and name):
            continue
        entry = {"ecosystem": str(eco)[:100], "name": str(name)[:500], "purl": pkg.get("purl") or "",
                 "ranges": [{"type": r.get("type"), "events": [e for e in _l(r.get("events")) if isinstance(e, dict)][:200]}
                            for r in _l(a.get("ranges")) if isinstance(r, dict)][:50],
                 "versions": [str(v) for v in _l(a.get("versions"))][:5000], "source": source}
        sev = _d(a.get("ecosystem_specific")).get("severity") or _d(a.get("database_specific")).get("severity")
        if sev:
            entry["severity"] = str(sev)
        adv.affected.append(entry)
    if ds.get("severity") and not adv.cvss:
        adv.status = f"severity:{str(ds['severity']).lower()}"
    return adv


# ========================================================== GitHub REST API ===
@_record_guard
def parse_ghsa_rest(item: dict[str, Any]) -> Advisory:
    """One element of GitHub REST ``GET /advisories`` (global security advisories)."""
    gid = item.get("ghsa_id")
    if not gid:
        raise FeedFormatError("not a GitHub advisory")
    aliases = [i.get("value") for i in _dicts(item.get("identifiers")) if i.get("value") and i.get("value") != gid]
    if item.get("cve_id") and item["cve_id"] not in aliases:
        aliases.append(item["cve_id"])
    adv = Advisory("ghsa", gid, aliases=aliases, title=clean_text(item.get("summary"), 500),
                   description=clean_text(item.get("description")), published=iso(item.get("published_at")),
                   modified=iso(item.get("updated_at")), withdrawn=iso(item.get("withdrawn_at")),
                   url=item.get("html_url") or f"https://github.com/advisories/{gid}")
    for c in _dicts(item.get("cwes")):
        cw = norm_cwe(c.get("cwe_id"))
        if cw:
            adv.cwes.append(cw)
    for u in _l(item.get("references")):
        add_ref(adv.references, u if isinstance(u, str) else _d(u).get("url"), [])
    sevs = _d(item.get("cvss_severities"))
    for k in ("cvss_v3", "cvss_v4"):
        v = _d(sevs.get(k))
        if v.get("vector_string"):
            e = C.metric_entry(v["vector_string"], score=v.get("score"), source="GitHub", type_="Secondary", origin="ghsa")
            if e:
                adv.cvss.append(e)
    if not adv.cvss and _d(item.get("cvss")).get("vector_string"):
        e = C.metric_entry(item["cvss"]["vector_string"], score=item["cvss"].get("score"), source="GitHub",
                           type_="Secondary", origin="ghsa")
        if e:
            adv.cvss.append(e)
    eco_map = {"pip": "PyPI", "npm": "npm", "maven": "Maven", "go": "Go", "rust": "crates.io", "rubygems": "RubyGems",
               "nuget": "NuGet", "composer": "Packagist", "erlang": "Hex", "pub": "Pub", "swift": "SwiftURL",
               "actions": "GitHub Actions"}
    for v in _dicts(item.get("vulnerabilities")):
        pkg = _d(v.get("package"))
        eco = eco_map.get(str(pkg.get("ecosystem", "")).lower(), pkg.get("ecosystem"))
        if not (eco and pkg.get("name")):
            continue
        entry = {"ecosystem": eco, "name": pkg["name"], "purl": "", "ranges": [], "versions": [], "source": "ghsa",
                 "vulnerable_range": v.get("vulnerable_version_range") or ""}
        fixed = v.get("first_patched_version")
        if isinstance(fixed, dict):
            fixed = fixed.get("identifier")
        if fixed:
            entry["fixed"] = str(fixed)
        p = purl_for(eco, pkg["name"])
        entry["purl"] = str(p) if p else ""
        adv.affected.append(entry)
    return adv


# ====================================================================== KEV ===
def parse_kev(data: dict[str, Any]) -> tuple[list[Advisory], dict[str, Any]]:
    """CISA Known Exploited Vulnerabilities catalog JSON (schema known_exploited_vulnerabilities_schema)."""
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise FeedFormatError("not a CISA KEV catalog")
    meta = {k: data.get(k) for k in ("title", "catalogVersion", "dateReleased", "count")}
    out = []
    meta["skipped"] = 0
    for v in data["vulnerabilities"]:
        try:
            adv = _kev_entry(v, meta)
        except (TypeError, AttributeError, KeyError):
            adv = None
        if adv is None:
            meta["skipped"] += 1
        else:
            out.append(adv)
    return out, meta


def _kev_entry(v: Any, meta: dict[str, Any]) -> Advisory | None:
    if not isinstance(v, dict):
        return None
    cid = v.get("cveID", "")
    if not isinstance(cid, str) or not CVE_RE.match(cid):
        return None
    kev = {k: v.get(k) for k in ("vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
                                 "requiredAction", "dueDate", "knownRansomwareCampaignUse", "notes")}
    kev["catalogVersion"] = meta.get("catalogVersion")
    adv = Advisory("kev", cid, title=clean_text(v.get("vulnerabilityName"), 500),
                   description=clean_text(v.get("shortDescription")), published=iso(v.get("dateAdded")),
                   modified=iso(v.get("dateAdded")), kev=kev,
                   url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={cid}")
    adv.cwes = [c for c in (norm_cwe(x) for x in _l(v.get("cwes"))) if c]
    for part in str(v.get("notes") or "").split():
        add_ref(adv.references, part.rstrip(";,"), ["KEV note"])
    if v.get("vendorProject") or v.get("product"):
        adv.cna_affected.append({"vendor": v.get("vendorProject"), "product": v.get("product"), "source": "kev"})
    return adv


# ===================================================================== EPSS ===
def iter_epss_csv(text: str) -> tuple[dict[str, Any], Iterator[dict[str, Any]]]:
    """FIRST EPSS daily CSV: ``#model_version:v2025.03.14,score_date:2025-...`` comment, then
    ``cve,epss,percentile``. Returns (meta, iterator of rows)."""
    lines = io.StringIO(text, newline=None)
    meta: dict[str, Any] = {}
    first = lines.readline()
    if first.startswith("#"):
        for part in first[1:].strip().split(","):
            k, _, v = part.partition(":")
            meta[k.strip()] = v.strip()
    else:
        lines.seek(0)
    pos = lines.tell()                 # skip blank lines before the header (e.g. CR CR LF line endings)
    while (line := lines.readline()) and not line.strip():
        pos = lines.tell()
    lines.seek(pos)
    score_date = (meta.get("score_date") or "")[:10] or None

    def rows() -> Iterator[dict[str, Any]]:
        reader = csv.DictReader(lines)
        if reader.fieldnames is None or not {"cve", "epss", "percentile"} <= {f.strip() for f in reader.fieldnames}:
            raise FeedFormatError("EPSS CSV must have cve,epss,percentile columns")
        for r in reader:
            cid = (r.get("cve") or "").strip()
            if not CVE_RE.match(cid):
                continue
            try:
                e, p = float(r["epss"]), float(r["percentile"])
            except (TypeError, ValueError):
                continue
            if 0 <= e <= 1 and 0 <= p <= 1:
                yield {"cve": cid, "epss": e, "percentile": p, "date": score_date,
                       "model_version": meta.get("model_version")}
    return meta, rows()


def parse_epss_api(data: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """api.first.org ``/data/v1/epss`` page."""
    if not isinstance(data, dict) or "data" not in data:
        raise FeedFormatError("not an EPSS API response")
    out = []
    for r in _l(data["data"]):
        try:
            if CVE_RE.match(r.get("cve", "")):
                out.append({"cve": r["cve"], "epss": float(r["epss"]), "percentile": float(r["percentile"]),
                            "date": r.get("date"), "model_version": data.get("model_version")})
        except (KeyError, TypeError, ValueError, AttributeError):
            continue
    return out, {k: data.get(k) for k in ("total", "offset", "limit", "status")}


# ====================================================================== CWE ===
def iter_cwe_xml(data: bytes) -> Iterator[dict[str, Any]]:
    """MITRE CWE XML (cwec_v4.x.xml, namespace http://cwe.mitre.org/cwe-7): weaknesses, categories, views.
    Parsed with defusedxml if available (no entity expansion / external entities), else hardened stdlib."""
    try:
        from defusedxml.ElementTree import iterparse  # type: ignore
    except ImportError:  # pragma: no cover - stdlib expat does not resolve external entities
        from xml.etree.ElementTree import iterparse  # noqa: S405
    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:   # anywhere, not just the header
        raise FeedFormatError("CWE XML with DTD/entity declarations refused")

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def text_of(el: Any) -> str:
        return " ".join(" ".join(el.itertext()).split()) if el is not None else ""

    # DTD/entity declarations rejected above, so no entity expansion/XXE is possible.
    for _ev, el in iterparse(io.BytesIO(data), events=("end",)):  # nosec B314
        tag = local(el.tag)
        if tag not in ("Weakness", "Category", "View"):
            continue
        rec: dict[str, Any] = {"cwe_id": f"CWE-{el.get('ID')}", "name": el.get("Name", "")[:500],
                               "kind": tag.lower(), "abstraction": el.get("Abstraction", ""),
                               "status": el.get("Status", ""), "description": "", "extended_description": "",
                               "likelihood": "", "mitigations": [], "consequences": [], "parents": []}
        for ch in el:
            t = local(ch.tag)
            if t in ("Description", "Summary", "Objective"):
                rec["description"] = text_of(ch)[:20000]
            elif t == "Extended_Description":
                rec["extended_description"] = text_of(ch)[:20000]
            elif t == "Likelihood_Of_Exploit":
                rec["likelihood"] = text_of(ch)[:32]
            elif t == "Related_Weaknesses":
                for rw in ch:
                    if rw.get("Nature") == "ChildOf" and rw.get("View_ID") in ("1000", None):
                        pid = f"CWE-{rw.get('CWE_ID')}"
                        if pid not in rec["parents"]:
                            rec["parents"].append(pid)
            elif t == "Potential_Mitigations":
                for m in ch:
                    phases = [text_of(p) for p in m if local(p.tag) == "Phase"]
                    desc = " ".join(text_of(d) for d in m if local(d.tag) == "Description")
                    eff = " ".join(text_of(d) for d in m if local(d.tag) == "Effectiveness")
                    rec["mitigations"].append({"phases": phases, "description": desc[:5000], "effectiveness": eff})
            elif t == "Common_Consequences":
                for c in ch:
                    rec["consequences"].append({"scope": [text_of(s) for s in c if local(s.tag) == "Scope"],
                                                "impact": [text_of(s) for s in c if local(s.tag) == "Impact"]})
            elif t == "Relationships" and tag == "Category":
                rec["members"] = [f"CWE-{m.get('CWE_ID')}" for m in ch if local(m.tag) == "Has_Member"][:2000]
        has_id = el.get("ID") is not None
        el.clear()
        if has_id:
            yield rec


__all__ = ["parse_nvd_page", "parse_nvd_cve", "parse_cve5", "parse_osv", "parse_ghsa_rest", "parse_kev",
           "iter_epss_csv", "parse_epss_api", "iter_cwe_xml", "PackageURL", "PurlError"]

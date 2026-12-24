"""Web-page based sources: the organisation's own website (JSON-LD), admin-approved directories, and
Nominatim geocoding of organisation addresses.

All three fetch only URLs the user/admin supplied explicitly, honour robots.txt and go through the
platform HTTP client (SSRF guard, size cap, rate limit).
"""

from __future__ import annotations

import fnmatch
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from ..records import Address, OrgBundle, OrgRecord, OrgRef, RelationshipRecord, RoleRecord, dedupe
from .._util import (SelectorError, clean, compile_selector, host_of, iso_date, iter_jsonld_items, jsonld_blocks,
                     jsonld_types, parse_html, robots_allows, robots_url, safe_http_url, select, select_value,
                     valid_coords)
from .base import ResearchConnector, ResearchError, ResearchInputError

ORG_TYPES = {"Organization", "Corporation", "LocalBusiness", "NGO", "EducationalOrganization", "CollegeOrUniversity",
             "GovernmentOrganization", "MedicalOrganization", "NewsMediaOrganization", "Airline", "Consortium",
             "LibrarySystem", "SportsOrganization", "PerformingGroup", "ResearchOrganization", "Store", "Restaurant",
             "ProfessionalService", "LegalService", "FinancialService", "Hospital", "Dentist", "Physician",
             "OnlineBusiness", "OnlineStore", "WorkersUnion", "PoliticalParty", "FundingScheme", "Project"}

MAX_PAGE_BYTES = 5_000_000


def robots_check(conn: ResearchConnector, url: str) -> None:
    """Raise if robots.txt disallows *url* for our user agent (4xx = allowed, 5xx/unreachable = refused)."""
    ua = conn.platform.http.user_agent
    try:
        resp = conn.http().get(robots_url(url), max_bytes=500_000, cache_ttl=3600)
    except Exception as e:  # noqa: BLE001
        raise ResearchError(f"{conn.label}: robots.txt unreachable ({e}) – not fetching") from None
    if 400 <= resp.status < 500:
        return
    if resp.status >= 500:
        raise ResearchError(f"{conn.label}: robots.txt returned HTTP {resp.status} – not fetching (RFC 9309)")
    try:
        from webcheck_pro.crawler.robots import RobotsRules   # crawler package (preferred parser) if installed
        allowed = RobotsRules.parse(resp.content, resp.status).can_fetch(ua, url)
    except ImportError:
        allowed = robots_allows(resp.text, ua, url)
    if not allowed:
        raise ResearchError(f"{conn.label}: robots.txt disallows {url}")


def fetch_html(conn: ResearchConnector, url: str) -> tuple[str, str]:
    robots_check(conn, url)
    resp = conn.get_raw(url, headers={"Accept": "text/html,application/xhtml+xml"})
    assert resp is not None
    ctype = resp.headers.get("content-type", "")
    if "html" not in ctype and "xml" not in ctype and ctype:
        raise ResearchError(f"{conn.label}: {url} is not an HTML page ({ctype})")
    return resp.text, resp.url


def _ld_text(v: Any) -> str:
    if isinstance(v, dict):
        return clean(v.get("name") or v.get("@value") or v.get("url") or "")
    if isinstance(v, list):
        return _ld_text(v[0]) if v else ""
    return clean(v)


def _ld_list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else [v] if v not in (None, "") else []


def org_from_jsonld(conn: ResearchConnector, item: dict, page_url: str, *, source_id: str = "") -> OrgRecord:
    name = _ld_text(item.get("legalName")) or _ld_text(item.get("name"))
    host = host_of(page_url)
    org = OrgRecord(conn.name, source_id or host, name or host, conn.provenance(page_url, method="crawl"),
                    verification=conn.verification)
    org.aliases = dedupe([_ld_text(item.get("name")), *(_ld_text(a) for a in _ld_list(item.get("alternateName")))])
    org.aliases = [a for a in org.aliases if a != org.name]
    if host:
        org.identifiers["domain"] = host
    for key, scheme in (("leiCode", "lei"), ("duns", "duns"), ("taxID", "tax_id"), ("vatID", "vat_id"),
                        ("iso6523Code", "iso6523")):
        if _ld_text(item.get(key)):
            org.identifiers[scheme] = _ld_text(item.get(key))
    for u in [item.get("url"), *_ld_list(item.get("sameAs"))]:
        su = safe_http_url(_ld_text(u) if isinstance(u, dict) else u)
        if su and su not in org.websites:
            org.websites.append(su)
    for a in _ld_list(item.get("address")):
        if isinstance(a, str):
            org.addresses.append(Address("business", [a]))
        elif isinstance(a, dict):
            ad = Address("business", [_ld_text(a.get("streetAddress"))], city=_ld_text(a.get("addressLocality")),
                         region=_ld_text(a.get("addressRegion")), postal_code=_ld_text(a.get("postalCode")),
                         country=_ld_text(a.get("addressCountry")))
            geo = item.get("geo") if isinstance(item.get("geo"), dict) else {}
            c = valid_coords(geo.get("latitude"), geo.get("longitude"))
            if c:
                ad.lat, ad.lon = c
            if not ad.is_empty():
                org.addresses.append(ad)
    org.phones = dedupe(_ld_text(t) for t in _ld_list(item.get("telephone")))       # business numbers published by the org
    for cp in _ld_list(item.get("contactPoint")):
        if isinstance(cp, dict) and cp.get("telephone"):
            org.phones = dedupe([*org.phones, _ld_text(cp["telephone"])])
    org.emails = dedupe(_ld_text(e).removeprefix("mailto:") for e in _ld_list(item.get("email")))
    org.founded = iso_date(_ld_text(item.get("foundingDate")))
    org.dissolved = iso_date(_ld_text(item.get("dissolutionDate")))
    org.description = clean(_ld_text(item.get("description")), 1000)
    org.org_type = sorted(jsonld_types(item))[0] if jsonld_types(item) else "Organization"
    return org


class CompanyWebsiteConnector(ResearchConnector):
    name = "company_website"
    label = "Company website (JSON-LD)"
    category = "web"
    description = ("Organisation details the company publishes about itself on its own site (schema.org "
                   "Organization/LocalBusiness JSON-LD): name, address, business phone, sameAs links.")
    homepage = "https://schema.org/Organization"
    docs_url = "https://schema.org/Organization"
    terms_note = "Fetches only the user-supplied URL, respecting robots.txt; check the site's terms of use."
    rate_limit = 1.0
    cache_ttl = 6 * 3600
    data_types = ["company"]
    reliability = 0.65
    capabilities = ("fetch_organisation",)

    def fetch_organisation(self, source_id: str, **_: Any) -> OrgBundle:
        self.ensure_ready()
        url = safe_http_url(source_id)
        if not url:
            raise ResearchInputError("a full http(s) URL of the organisation's website is required")
        html, final = fetch_html(self, url)
        items: list[dict] = []
        try:
            from webcheck_pro.crawler.extract import extract_page   # reuse crawler extractor when available
            blocks = extract_page(html).jsonld
        except ImportError:
            blocks = jsonld_blocks(parse_html(html))
        for b in blocks:
            items.extend(i for i in iter_jsonld_items(b) if jsonld_types(i) & ORG_TYPES)
        if not items:
            raise ResearchError(f"no schema.org Organization data found on {final}")
        main = max(items, key=lambda i: len(i))
        org = org_from_jsonld(self, main, final, source_id=host_of(final))
        org.source_record = self.source_record(host_of(final), final, main)
        bundle = OrgBundle(org)
        for key, kind, parent_side in (("parentOrganization", "parent_organization", True),
                                       ("subOrganization", "subsidiary", False)):
            for o in _ld_list(main.get(key)):
                nm = _ld_text(o)
                if not nm:
                    continue
                ref = OrgRef(nm, {}, self.name)
                if isinstance(o, dict) and safe_http_url(o.get("url")):
                    ref.identifiers["domain"] = host_of(o["url"])
                rel = RelationshipRecord(ref, org.ref(), kind, org.provenance) if parent_side else \
                    RelationshipRecord(org.ref(), ref, kind, org.provenance)
                bundle.relationships.append(rel)
        return bundle


@dataclass
class DirectorySource:
    """Admin-registered directory (professional association, licensing board, faculty list, foreign
    business register…). ``extraction`` keys:

    * ``mode``: ``"css"`` or ``"jsonld"``
    * css: ``entry`` (selector of one entry), ``fields``: {``name``, ``role``, ``organisation``, ``url``,
      ``licence``, ``city``…: ``"selector"`` or ``"selector@attr"``}, ``entity``: ``"person"`` | ``"organisation"``
    * jsonld: ``types`` (e.g. ["Person"] or ["Organization"]) – Person items need ``jobTitle`` and
      ``worksFor``/``affiliation`` (a professional role) or they are ignored
    """
    name: str
    label: str
    base_url: str
    allowed_paths: list[str]
    extraction: dict[str, Any]
    reliability: float = 0.6
    personal_data: bool = False
    terms_acknowledged: bool = False
    enabled: bool = True
    terms_note: str = ""

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z][a-z0-9_\-]{1,63}", self.name):
            raise ResearchInputError("directory name: 2-64 lowercase letters, digits, '_' or '-'")
        p = urllib.parse.urlsplit(self.base_url)
        if p.scheme != "https" or not p.hostname:
            raise ResearchInputError("base_url must be an https:// URL")
        if not self.allowed_paths or any(not s.startswith("/") or len(s) > 300 for s in self.allowed_paths):
            raise ResearchInputError("allowed_paths: one or more glob patterns starting with '/'")
        if not 0 <= self.reliability <= 1:
            raise ResearchInputError("reliability must be within 0..1")
        mode = self.extraction.get("mode")
        if mode == "css":
            if not self.extraction.get("entry") or not isinstance(self.extraction.get("fields"), dict):
                raise ResearchInputError("css extraction needs 'entry' and 'fields'")
            if "name" not in self.extraction["fields"]:
                raise ResearchInputError("css extraction needs a 'name' field")
            try:
                compile_selector(self.extraction["entry"])
                for spec in self.extraction["fields"].values():
                    sel = str(spec).partition("@")[0].strip()
                    if sel:
                        compile_selector(sel)
            except SelectorError as e:
                raise ResearchInputError(f"invalid selector: {e}") from None
            if self.extraction.get("entity", "person") not in ("person", "organisation"):
                raise ResearchInputError("entity must be 'person' or 'organisation'")
        elif mode == "jsonld":
            if not self.extraction.get("types"):
                raise ResearchInputError("jsonld extraction needs 'types'")
        else:
            raise ResearchInputError("extraction mode must be 'css' or 'jsonld'")

    def url_allowed(self, url: str) -> bool:
        b, u = urllib.parse.urlsplit(self.base_url), urllib.parse.urlsplit(url)
        if u.scheme != "https" or (u.hostname or "").lower() != (b.hostname or "").lower() or u.port != b.port:
            return False
        if u.username or u.password:
            return False
        path = u.path or "/"
        return any(fnmatch.fnmatchcase(path, pat) for pat in self.allowed_paths)

    @property
    def entity(self) -> str:
        if self.extraction.get("mode") == "jsonld":
            return "person" if any(t == "Person" for t in self.extraction.get("types") or []) else "organisation"
        return self.extraction.get("entity", "person")


@dataclass
class DirectoryResult:
    url: str
    organisations: list[OrgRecord] = field(default_factory=list)
    roles: list[RoleRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class ApprovedDirectoryConnector(ResearchConnector):
    name = "approved_directory"
    label = "Approved directories"
    category = "business"
    description = ("Admin-registered directories (professional associations, licensing boards, university "
                   "faculty pages, other business registers). Fetches only explicitly requested pages of an "
                   "approved domain, honours robots.txt, extracts entries with configured CSS/JSON-LD rules.")
    docs_url = "docs/RESEARCH_SOURCES.md#approved-directories"
    terms_note = "Each directory must be registered by an administrator with its terms of use acknowledged."
    rate_limit = 0.5
    cache_ttl = 6 * 3600
    data_types = ["company", "role"]
    reliability = 0.6
    people_connector = "approved_directory_people"

    def fetch_page(self, src: DirectorySource, url: str) -> DirectoryResult:
        self.ensure_ready()
        src.validate()
        if not src.enabled:
            raise ResearchError(f"directory {src.name!r} is disabled")
        if not src.terms_acknowledged:
            raise ResearchError(f"directory {src.name!r}: terms of use not acknowledged by an administrator")
        url = clean(url, 2048)
        if not src.url_allowed(url):
            raise ResearchInputError(f"{url} is outside the approved domain/paths of directory {src.name!r}")
        if src.entity == "person" and not self.people_allowed():
            raise ResearchError("directory lists individuals: connector 'approved_directory_people' must be approved")
        html, final = fetch_html(self, url)
        if not src.url_allowed(final):
            raise ResearchError(f"redirected outside the approved paths ({final})")
        root = parse_html(html)
        res = DirectoryResult(final)
        ex = src.extraction
        prov = self.provenance(final, method="crawl", reliability=src.reliability, note=f"directory:{src.name}")
        if ex.get("mode") == "css":
            entries = select(root, ex["entry"])[:1000]
            for i, node in enumerate(entries):
                vals = {k: select_value(node, str(spec)) for k, spec in ex["fields"].items()}
                if not vals.get("name"):
                    continue
                link = safe_http_url(urllib.parse.urljoin(final, vals["url"])) if vals.get("url") else ""
                sid = f"{src.name}:{link or final + '#' + str(i)}"
                if src.entity == "organisation":
                    org = OrgRecord(self.name, sid, vals["name"], prov, websites=[link] if link else [],
                                    addresses=[Address("business", [vals.get("address", "")], city=vals.get("city", ""),
                                                       region=vals.get("region", ""), country=vals.get("country", ""))]
                                    if any(vals.get(k) for k in ("address", "city", "region", "country")) else [],
                                    phones=[vals["phone"]] if vals.get("phone") else [],
                                    extra={"directory": src.name}, description=vals.get("description", ""))
                    org.source_record = self.source_record(sid, final, vals)
                    res.organisations.append(org)
                else:
                    org_name = vals.get("organisation") or src.label
                    res.roles.append(RoleRecord(vals["name"], vals.get("role") or "Listed professional", "directory_entry",
                                                OrgRef(org_name, {}, self.name), prov, person_ref=link,
                                                details={k: v for k, v in vals.items()
                                                         if k in ("licence", "license", "qualification", "department",
                                                                  "status", "url") and v} | {"directory": src.name},
                                                source_record=self.source_record(sid, final,
                                                                                 {k: v for k, v in vals.items()
                                                                                  if k not in ("email", "phone")},
                                                                                 entity_type="role", personal=True)))
        else:
            wanted = set(ex.get("types") or [])
            for b in jsonld_blocks(root):
                for item in iter_jsonld_items(b):
                    types = jsonld_types(item)
                    if not types & wanted:
                        continue
                    if "Person" in types:
                        employer = _ld_text(item.get("worksFor")) or _ld_text(item.get("affiliation"))
                        title = _ld_text(item.get("jobTitle"))
                        if not (employer and title and _ld_text(item.get("name"))):
                            res.warnings.append("Person entry without jobTitle + worksFor/affiliation ignored")
                            continue
                        sid = f"{src.name}:{safe_http_url(item.get('url')) or _ld_text(item.get('name'))}"
                        res.roles.append(RoleRecord(_ld_text(item["name"]), title, "directory_entry",
                                                    OrgRef(employer, {}, self.name), prov,
                                                    person_ref=safe_http_url(item.get("url")),
                                                    details={"directory": src.name,
                                                             "qualifications": [_ld_text(q) for q in _ld_list(
                                                                 item.get("hasCredential"))][:10]},
                                                    source_record=self.source_record(
                                                        sid, final, {k: item.get(k) for k in ("@type", "name", "jobTitle",
                                                                                              "worksFor", "affiliation", "url")},
                                                        entity_type="role", personal=True)))
                    elif types & ORG_TYPES:
                        org = org_from_jsonld(self, item, final, source_id=f"{src.name}:{_ld_text(item.get('name'))}")
                        org.provenance = prov
                        org.source_record = self.source_record(org.source_id, final, item)
                        res.organisations.append(org)
        return res


class NominatimConnector(ResearchConnector):
    name = "nominatim"
    label = "Nominatim (OpenStreetMap) geocoding"
    category = "geo"
    description = "Geocodes organisation business addresses (never individuals) for maps."
    homepage = "https://nominatim.openstreetmap.org/"
    docs_url = "https://operations.osmfoundation.org/policies/nominatim/"
    terms_note = ("OSMF usage policy: max 1 request/second, identifying User-Agent with contact (http.contact), "
                  "results cached, no bulk geocoding. Data © OpenStreetMap contributors, ODbL. Set "
                  "[connectors.nominatim] base_url to use a self-hosted instance.")
    rate_limit = 1.0
    cache_ttl = 30 * 24 * 3600
    data_types = ["location"]
    reliability = 0.7
    attribution = "© OpenStreetMap contributors"
    license = "ODbL-1.0"

    def missing_configuration(self) -> list[str]:
        missing = super().missing_configuration()
        if not (self.platform.config.http.contact or self.platform.config.http.user_agent):
            missing.append("http.contact (required by the Nominatim usage policy)")
        return missing

    def geocode(self, address: str, *, country: str = "") -> tuple[float, float, str] | None:
        self.ensure_ready()
        q = clean(address, 300)
        if not q:
            return None
        base = safe_http_url(self.options.get("base_url")) or "https://nominatim.openstreetmap.org"
        params: dict[str, Any] = {"q": q, "format": "jsonv2", "limit": 1}
        if re.fullmatch(r"[A-Za-z]{2}", country or ""):
            params["countrycodes"] = country.lower()
        data = self.request_json(base.rstrip("/") + "/search", params=params, expect=list) or []
        if not isinstance(data, list) or not data:
            return None
        c = valid_coords(data[0].get("lat"), data[0].get("lon"))
        return (c[0], c[1], clean(data[0].get("display_name"))) if c else None

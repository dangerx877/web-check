"""Research-publication sources: OpenAlex (institutions + works), Crossref (works), ORCID (by iD only).

* OpenAlex – https://docs.openalex.org/ ; ``/institutions?search=``, ``/institutions/I…`` (or
  ``/institutions/ror:<id>``), ``/works?filter=authorships.institutions.id:I…`` ; polite pool via ``mailto``
  option, optional premium ``api_key``. Credit-based limits: 100 000 credits/day (list request = 10 credits,
  single entity = 1) and at most 100 requests/s. CC0.
* Crossref – https://api.crossref.org/swagger-ui/index.html ; ``/works?query.affiliation=…``; polite pool
  via ``mailto``. Metadata is free to reuse (facts, CC0 for most).
* ORCID public API – https://info.orcid.org/documentation/api-tutorials/ ;
  ``https://pub.orcid.org/v3.0/{orcid}/record`` – **lookup by ORCID iD only**, only the employments and
  works the researcher chose to make public. Names/e-mails/addresses sections are ignored except the
  published name.

Authors are personal data: author names are only kept when ``openalex_people`` / ``crossref_people`` are
approved; otherwise publications keep title/DOI/venue and ``author_count`` only.
"""

from __future__ import annotations

import re
from typing import Any

from ...platform.connectors import CredentialField
from ..records import (Address, AuthorRef, EventRecord, OrgBundle, OrgRecord, OrgRef, PublicationRecord,
                       RelationshipRecord, RoleRecord, dedupe)
from .._util import clean, iso_date, safe_http_url, valid_coords
from .base import ResearchConnector, ResearchError, ResearchInputError

OPENALEX = "https://api.openalex.org"
CROSSREF = "https://api.crossref.org"
ORCID = "https://pub.orcid.org/v3.0"
_OA_INST_RE = re.compile(r"^I\d{1,12}$")
_ORCID_RE = re.compile(r"^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$")


def valid_orcid(s: str) -> str:
    s = clean(s).upper().removeprefix("HTTPS://ORCID.ORG/").removeprefix("HTTP://ORCID.ORG/")
    if not _ORCID_RE.match(s):
        raise ResearchInputError(f"invalid ORCID iD {s!r}")
    digits = s.replace("-", "")
    total = 0
    for ch in digits[:-1]:
        total = (total + int(ch)) * 2
    check = (12 - total % 11) % 11
    if digits[-1] != ("X" if check == 10 else str(check)):
        raise ResearchInputError(f"ORCID iD {s} has an invalid checksum")
    return s


def _short_oa(id_: str) -> str:
    return clean(id_).rsplit("/", 1)[-1]


_ROR_ID_RE = re.compile(r"^(?:https?://)?(?:ror\.org/)?(0[0-9a-hjkmnp-tv-z]{6}[0-9]{2})$", re.IGNORECASE)


class _Mailto:
    def _mailto(self) -> dict[str, str]:
        m = clean(self.options.get("mailto", "") or self.platform.config.http.contact, 200)  # type: ignore[attr-defined]
        out = {"mailto": m} if "@" in m else {}
        key = self.credential("api_key") if any(f.name == "api_key" for f in self.credential_fields) else None  # type: ignore[attr-defined]
        if key:
            out["api_key"] = key
        return out


def filter_value(v: str, limit: int = 200) -> str:
    """A value for an OpenAlex ``filter=key:value`` expression: ``,`` separates filters, ``|`` means OR and
    a leading ``!`` negates, so they are replaced by spaces to keep user text from changing the query."""
    return clean(" ".join(clean(v, limit).replace(",", " ").replace("|", " ").split()).lstrip("!"), limit)


class OpenAlexConnector(_Mailto, ResearchConnector):
    name = "openalex"
    label = "OpenAlex"
    category = "research"
    description = "Research institutions (ROR, geo, parent institutions) and their works/affiliations."
    homepage = "https://openalex.org/"
    docs_url = "https://docs.openalex.org/"
    terms_note = ("Free, no key needed, CC0. 100 000 credits/day (a list request costs 10, a single entity 1), "
                  "max 100 requests/s; set [connectors.openalex] mailto (or http.contact) to join the polite pool. "
                  "A premium API key is optional.")
    credential_fields = [CredentialField("api_key", "Premium API key (optional)", secret=True, required=False,
                                         help="Only for OpenAlex Premium subscribers; raises the daily credit limit")]
    rate_limit = 5.0
    cache_ttl = 24 * 3600
    data_types = ["institution", "publication"]
    reliability = 0.75
    capabilities = ("search_organisations", "fetch_organisation", "search_publications")
    people_connector = "openalex_people"
    attribution = "OpenAlex (CC0)"
    license = "CC0 1.0"

    def parse_institution(self, d: dict) -> OrgRecord:
        iid = _short_oa(d.get("id"))
        url = f"{OPENALEX}/institutions/{iid}"
        org = OrgRecord(self.name, iid, clean(d.get("display_name")) or iid, self.provenance(url),
                        identifiers={"openalex_id": iid}, verification=self.verification)
        ids = d.get("ids") or {}
        if d.get("ror") or ids.get("ror"):
            org.identifiers["ror"] = clean(d.get("ror") or ids.get("ror"))
        if ids.get("wikidata"):
            q = _short_oa(ids["wikidata"])
            if q.startswith("Q"):
                org.identifiers["wikidata_qid"] = q
        if ids.get("grid"):
            org.identifiers["grid"] = clean(ids["grid"])
        org.aliases = dedupe([*(d.get("display_name_alternatives") or []), *(d.get("display_name_acronyms") or [])])
        org.country = clean(d.get("country_code")).upper()
        geo = d.get("geo") or {}
        c = valid_coords(geo.get("latitude"), geo.get("longitude"))
        a = Address("headquarters", [], city=clean(geo.get("city")), region=clean(geo.get("region")),
                    country=clean(geo.get("country_code") or org.country), lat=c[0] if c else None, lon=c[1] if c else None)
        if not a.is_empty():
            org.addresses.append(a)
        if safe_http_url(d.get("homepage_url")):
            org.websites.append(safe_http_url(d["homepage_url"]))
        org.org_type = clean(d.get("type"))
        org.extra = {"works_count": d.get("works_count"), "cited_by_count": d.get("cited_by_count")}
        org.source_record = self.source_record(iid, url, {k: v for k, v in d.items() if k not in ("counts_by_year",
                                                                                                  "x_concepts", "topics")})
        return org

    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        params: dict[str, Any] = {"search": q, "per-page": max(1, min(limit, 200)), **self._mailto()}
        if country and country.isalpha():
            params["filter"] = f"country_code:{country.upper()[:2]}"
        data = self.request_json(f"{OPENALEX}/institutions", params=params) or {}
        recs = [self.parse_institution(d) for d in data.get("results") or [] if isinstance(d, dict) and d.get("id")]
        if city:
            recs = [r for r in recs if any(a.city.casefold() == city.casefold() for a in r.addresses)]
        return recs[:limit], (data.get("meta") or {}).get("count")

    def fetch_organisation(self, source_id: str, *, works: int = 25, **_: Any) -> OrgBundle:
        self.ensure_ready()
        ror = _ROR_ID_RE.match(clean(source_id).removeprefix("ror:"))
        if ror:          # ROR id → OpenAlex institution (documented external-id lookup)
            path = f"ror:{ror.group(1).lower()}"
        else:
            path = _short_oa(source_id).upper()
            if not _OA_INST_RE.match(path):
                raise ResearchInputError(f"invalid OpenAlex institution id or ROR id {source_id!r}")
        d = self.request_json(f"{OPENALEX}/institutions/{path}", params=self._mailto(), what=f"institution {path}") or {}
        if not d.get("id"):
            raise ResearchError("OpenAlex: unexpected institution response")
        org = self.parse_institution(d)
        iid = org.source_id
        bundle = OrgBundle(org)
        for a in d.get("associated_institutions") or []:
            if not isinstance(a, dict) or not a.get("id"):
                continue
            other = OrgRef(clean(a.get("display_name")), {"openalex_id": _short_oa(a["id"]),
                                                          **({"ror": a["ror"]} if a.get("ror") else {})},
                           self.name, _short_oa(a["id"]), country=clean(a.get("country_code")))
            rel = clean(a.get("relationship"))
            if rel == "parent":
                r = RelationshipRecord(other, org.ref(), "parent_organization", org.provenance, description="parent")
            elif rel == "child":
                r = RelationshipRecord(org.ref(), other, "parent_organization", org.provenance, description="child")
            else:
                r = RelationshipRecord(org.ref(), other, "associated", org.provenance, description=rel or "related")
            bundle.relationships.append(r)
        if works > 0:
            bundle.publications.extend(self.search_publications("", institution=iid, limit=works))
        return bundle

    def search_publications(self, query: str, *, institution: str | None = None, affiliation: str | None = None,
                            limit: int = 25) -> list[PublicationRecord]:
        self.ensure_ready()
        params: dict[str, Any] = {"per-page": max(1, min(limit, 200)), "sort": "publication_date:desc", **self._mailto()}
        if institution:
            iid = _short_oa(institution).upper()
            if not _OA_INST_RE.match(iid):
                raise ResearchInputError(f"invalid OpenAlex institution id {institution!r}")
            params["filter"] = f"authorships.institutions.id:{iid}"
        if clean(query):
            params["search"] = clean(query, 300)
        if affiliation and not institution and filter_value(affiliation):
            params["filter"] = f"raw_affiliation_strings.search:{filter_value(affiliation)}"
        if "filter" not in params and "search" not in params:
            raise ResearchInputError("a query, institution or affiliation is required")
        data = self.request_json(f"{OPENALEX}/works", params=params) or {}
        people = self.people_allowed()
        out = []
        for w in data.get("results") or []:
            if not isinstance(w, dict) or not w.get("id"):
                continue
            wid = _short_oa(w["id"])
            url = f"{OPENALEX}/works/{wid}"
            authors, orgs = [], {}
            for au in w.get("authorships") or []:
                a = au.get("author") or {}
                insts = au.get("institutions") or []
                for i in insts:
                    if i.get("id"):
                        orgs[_short_oa(i["id"])] = OrgRef(clean(i.get("display_name")), {"openalex_id": _short_oa(i["id"]),
                                                          **({"ror": i["ror"]} if i.get("ror") else {})}, self.name,
                                                          _short_oa(i["id"]), country=clean(i.get("country_code")))
                if people and a.get("display_name"):
                    authors.append(AuthorRef(clean(a["display_name"]), clean(a.get("orcid")).rsplit("/", 1)[-1],
                                             clean(au.get("author_position")),
                                             [clean(i.get("display_name")) for i in insts if i.get("display_name")]))
            src = ((w.get("primary_location") or {}).get("source") or {})
            payload = {k: w.get(k) for k in ("id", "doi", "display_name", "publication_year", "publication_date", "type",
                                             "cited_by_count")}
            out.append(PublicationRecord(clean(w.get("display_name") or w.get("title")) or wid, self.provenance(url),
                                         doi=clean(w.get("doi")).removeprefix("https://doi.org/"),
                                         year=w.get("publication_year"), date=iso_date(w.get("publication_date")),
                                         venue=clean(src.get("display_name")), pub_type=clean(w.get("type")),
                                         url=safe_http_url(w.get("doi")) or url, authors=authors,
                                         author_count=len(w.get("authorships") or []), organisations=list(orgs.values()),
                                         cited_by=w.get("cited_by_count"), source_id=wid, verification=self.verification,
                                         source_record=self.source_record(wid, url, payload, entity_type="publication")))
        return out


class CrossrefConnector(_Mailto, ResearchConnector):
    name = "crossref"
    label = "Crossref"
    category = "research"
    description = "Scholarly works metadata (DOI, title, venue, author affiliations) deposited by publishers."
    homepage = "https://www.crossref.org/"
    docs_url = "https://api.crossref.org/swagger-ui/index.html"
    terms_note = ("Free, no key. Set [connectors.crossref] mailto (or http.contact) for the polite pool; "
                  "metadata is free to reuse. Crossref Plus is only needed for guaranteed service levels.")
    rate_limit = 5.0
    cache_ttl = 24 * 3600
    data_types = ["publication"]
    reliability = 0.85
    capabilities = ("search_publications",)
    people_connector = "crossref_people"
    attribution = "Crossref metadata (https://www.crossref.org)"
    license = "Facts / CC0 1.0 (Crossref metadata; abstracts may carry publisher rights)"

    def search_publications(self, query: str, *, institution: str | None = None, affiliation: str | None = None,
                            limit: int = 25) -> list[PublicationRecord]:
        self.ensure_ready()
        params: dict[str, Any] = {"rows": max(1, min(limit, 100)), **self._mailto()}
        if clean(query):
            params["query.bibliographic"] = clean(query, 300)
        if affiliation:
            params["query.affiliation"] = clean(affiliation, 200)
        if len(params) <= 1 + len(self._mailto()):
            raise ResearchInputError("a query or affiliation is required")
        data = self.request_json(f"{CROSSREF}/works", params=params) or {}
        people = self.people_allowed()
        out = []
        for it in ((data.get("message") or {}).get("items") or []):
            if not isinstance(it, dict) or not it.get("DOI"):
                continue
            doi = clean(it["DOI"]).lower()
            url = f"https://doi.org/{doi}"
            authors = []
            affs: dict[str, OrgRef] = {}
            for au in it.get("author") or []:
                names = [a.get("name") for a in au.get("affiliation") or [] if isinstance(a, dict) and a.get("name")]
                for n in names:
                    affs.setdefault(clean(n).casefold(), OrgRef(clean(n), {}, self.name))
                nm = clean(f"{au.get('given', '')} {au.get('family', '')}") or clean(au.get("name"))
                if people and nm:
                    authors.append(AuthorRef(nm, clean(au.get("ORCID")).rsplit("/", 1)[-1], clean(au.get("sequence")),
                                             [clean(n) for n in names]))
            date = iso_date((it.get("published") or it.get("issued") or {}).get("date-parts"))
            payload = {k: it.get(k) for k in ("DOI", "title", "container-title", "publisher", "type", "issued", "URL",
                                              "is-referenced-by-count")}
            out.append(PublicationRecord(clean((it.get("title") or [""])[0]) or doi, self.provenance(url), doi=doi,
                                         year=int(date[:4]) if date else None, date=date,
                                         venue=clean((it.get("container-title") or [""])[0]), pub_type=clean(it.get("type")),
                                         url=url, authors=authors, author_count=len(it.get("author") or []),
                                         organisations=list(affs.values()), cited_by=it.get("is-referenced-by-count"),
                                         source_id=doi, verification=self.verification,
                                         source_record=self.source_record(doi, url, payload, entity_type="publication")))
        return out


class OrcidConnector(ResearchConnector):
    name = "orcid"
    label = "ORCID (by iD only)"
    category = "research"
    description = "Public employments and works of a researcher, looked up by exact ORCID iD only."
    homepage = "https://orcid.org/"
    docs_url = "https://info.orcid.org/documentation/features/public-api/"
    credential_fields = [CredentialField("access_token", "/read-public token (optional)", secret=True, required=False,
                                         help="Client-credentials token from a registered public API client")]
    terms_note = ("Public API free for non-commercial use; register a public API client for higher volume. Only "
                  "data the researcher set to 'public' is returned. Lookup by exact ORCID iD only.")
    rate_limit = 8.0
    cache_ttl = 24 * 3600
    data_types = ["role", "publication"]
    personal_data = True
    reliability = 0.75
    capabilities = ()
    attribution = "ORCID public data (CC0)"
    license = "CC0 1.0"

    def fetch_record(self, orcid: str, *, works: int = 50) -> OrgBundle:
        """Employments (as role records) and works for ``orcid``. No organisation is the subject, so
        ``bundle.organisation`` is ``None``; employers are in ``related_orgs``."""
        self.ensure_ready()
        oid = valid_orcid(orcid)
        url = f"{ORCID}/{oid}/record"
        tok = self.credential("access_token")
        data = self.request_json(url, headers={"Authorization": f"Bearer {tok}"} if tok else None,
                                 what=f"ORCID {oid}") or {}
        name_d = ((data.get("person") or {}).get("name") or {})
        credit = (name_d.get("credit-name") or {}).get("value") if isinstance(name_d.get("credit-name"), dict) else None
        given = ((name_d.get("given-names") or {}) or {}).get("value", "")
        family = ((name_d.get("family-name") or {}) or {}).get("value", "") if name_d.get("family-name") else ""
        person = clean(credit) or clean(f"{given} {family}") or oid
        bundle = OrgBundle(None)
        prov = self.provenance(url)
        acts = data.get("activities-summary") or {}
        for grp in ((acts.get("employments") or {}).get("affiliation-group") or []):
            for s in grp.get("summaries") or []:
                e = s.get("employment-summary") or {}
                o = e.get("organization") or {}
                if not o.get("name"):
                    continue
                dis = o.get("disambiguated-organization") or {}
                ids: dict[str, str] = {}
                if dis.get("disambiguation-source") == "ROR":
                    ids["ror"] = clean(dis.get("disambiguated-organization-identifier"))
                addr = o.get("address") or {}
                ref = OrgRef(clean(o["name"]), ids, self.name, ids.get("ror", ""), country=clean(addr.get("country")))
                employer = OrgRecord(self.name, ids.get("ror") or clean(o["name"]), clean(o["name"]), prov, identifiers=ids,
                                     country=clean(addr.get("country")), verification=self.verification)
                a = Address("business", [], city=clean(addr.get("city")), region=clean(addr.get("region")),
                            country=clean(addr.get("country")))
                if not a.is_empty():
                    employer.addresses.append(a)
                bundle.related_orgs.append(employer)
                payload = {"orcid": oid, "name": person, "role-title": e.get("role-title"),
                           "department-name": e.get("department-name"), "organization": o.get("name"),
                           "start-date": e.get("start-date"), "end-date": e.get("end-date"), "put-code": e.get("put-code")}
                bundle.roles.append(RoleRecord(person, clean(e.get("role-title")) or "Employee", "employment", ref, prov,
                                               appointed_on=iso_date(e.get("start-date")), resigned_on=iso_date(e.get("end-date")),
                                               person_ref=oid, details={"department": clean(e.get("department-name"))},
                                               verification=self.verification,
                                               source_record=self.source_record(f"{oid}:employment:{e.get('put-code')}",
                                                                                url, payload, entity_type="role",
                                                                                personal=True)))
        for grp in ((acts.get("works") or {}).get("group") or [])[:works]:
            ws = (grp.get("work-summary") or [{}])[0]
            title = clean((((ws.get("title") or {}).get("title")) or {}).get("value"))
            if not title:
                continue
            doi = ""
            for x in ((ws.get("external-ids") or {}).get("external-id") or []):
                if x.get("external-id-type") == "doi":
                    doi = clean(x.get("external-id-value")).lower()
            date = iso_date(ws.get("publication-date") or {})
            bundle.publications.append(PublicationRecord(
                title, prov, doi=doi, year=int(date[:4]) if date else None, date=date,
                venue=clean((ws.get("journal-title") or {}).get("value") if ws.get("journal-title") else ""),
                pub_type=clean(ws.get("type")), url=f"https://doi.org/{doi}" if doi else f"https://orcid.org/{oid}",
                authors=[AuthorRef(person, oid)], author_count=1, source_id=f"{oid}:{ws.get('put-code')}",
                verification=self.verification))
        return bundle


__all__ = ["OpenAlexConnector", "CrossrefConnector", "OrcidConnector", "valid_orcid", "EventRecord", "ResearchError"]

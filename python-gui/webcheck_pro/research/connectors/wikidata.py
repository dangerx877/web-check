"""Wikidata – organisations, ownership and headquarters via the Wikibase API + SPARQL endpoint.

* ``https://www.wikidata.org/w/api.php?action=wbsearchentities`` – name search (labels + aliases)
* ``https://www.wikidata.org/w/api.php?action=wbgetentities`` – labels, aliases, descriptions
* ``https://query.wikidata.org/sparql`` – organisation filter (instance of/subclass of Q43229
  "organization") and facts: parent organisation (P749), subsidiary (P355), owned by (P127, with
  proportion P1107 / start P580 / end P582 qualifiers), headquarters (P159, coordinates P625),
  industry (P452), website (P856), inception (P571), dissolved (P576), country (P17), ISIN (P946),
  LEI (P1278), SEC CIK (P5531), OpenCorporates ID (P1320), ROR (P6782), GitHub username (P2037),
  UK Companies House ID (P2622)

Identifier claims are crowd-sourced, so each value is validated (LEI check digits, ROR/QID syntax,
numeric CIK) before it is used: an invalid claim must not merge two different organisations.

No key. Wikimedia's User-Agent policy requires a descriptive UA with contact (set ``http.contact``).
Data CC0. Crowd-sourced → default reliability 0.6, ``unconfirmed``.
"""

from __future__ import annotations

import re
from typing import Any

from ..records import (Address, EventRecord, IndustryCode, OrgBundle, OrgRecord, OrgRef, RelationshipRecord, dedupe,
                       normalize_identifier)
from .._util import clean, iso_date, to_float, valid_coords
from .base import ResearchConnector, ResearchError, ResearchInputError
from .gleif import valid_lei

API = "https://www.wikidata.org/w/api.php"
SPARQL = "https://query.wikidata.org/sparql"
ENTITY = "http://www.wikidata.org/entity/"
_QID_RE = re.compile(r"^Q[1-9]\d{0,11}$")
_CH_RE = re.compile(r"^[A-Z0-9]{8}$")
_POINT_RE = re.compile(r"^Point\(\s*(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s*\)$")

ORG_FILTER = """SELECT DISTINCT ?item WHERE {{
  VALUES ?item {{ {values} }}
  ?item wdt:P31/wdt:P279* wd:Q43229 .
}}"""

DETAIL_QUERY = """SELECT ?p ?v ?vLabel ?pct ?start ?end ?coord ?vcoord ?vcountry WHERE {{
  VALUES ?item {{ wd:{qid} }}
  {{ ?item p:P127 ?st . ?st ps:P127 ?v . BIND("P127" AS ?p)
     OPTIONAL {{ ?st pq:P1107 ?pct }} OPTIONAL {{ ?st pq:P580 ?start }} OPTIONAL {{ ?st pq:P582 ?end }} }}
  UNION {{ ?item p:P749 ?st . ?st ps:P749 ?v . BIND("P749" AS ?p)
     OPTIONAL {{ ?st pq:P580 ?start }} OPTIONAL {{ ?st pq:P582 ?end }} }}
  UNION {{ ?item p:P355 ?st . ?st ps:P355 ?v . BIND("P355" AS ?p)
     OPTIONAL {{ ?st pq:P580 ?start }} OPTIONAL {{ ?st pq:P582 ?end }} }}
  UNION {{ ?item p:P159 ?st . ?st ps:P159 ?v . BIND("P159" AS ?p)
     OPTIONAL {{ ?st pq:P625 ?coord }} OPTIONAL {{ ?v wdt:P625 ?vcoord }} OPTIONAL {{ ?v wdt:P17 ?vcountry }} }}
  UNION {{ ?item wdt:P452 ?v . BIND("P452" AS ?p) }}
  UNION {{ ?item wdt:P856 ?v . BIND("P856" AS ?p) }}
  UNION {{ ?item wdt:P571 ?v . BIND("P571" AS ?p) }}
  UNION {{ ?item wdt:P576 ?v . BIND("P576" AS ?p) }}
  UNION {{ ?item wdt:P17 ?v . BIND("P17" AS ?p) }}
  UNION {{ ?item wdt:P946 ?v . BIND("P946" AS ?p) }}
  UNION {{ ?item wdt:P1278 ?v . BIND("P1278" AS ?p) }}
  UNION {{ ?item wdt:P5531 ?v . BIND("P5531" AS ?p) }}
  UNION {{ ?item wdt:P1320 ?v . BIND("P1320" AS ?p) }}
  UNION {{ ?item wdt:P6782 ?v . BIND("P6782" AS ?p) }}
  UNION {{ ?item wdt:P2037 ?v . BIND("P2037" AS ?p) }}
  UNION {{ ?item wdt:P2622 ?v . BIND("P2622" AS ?p) }}
  SERVICE wikibase:label {{ bd:serviceParam wikibase:language "{lang},en". }}
}} LIMIT 2000"""

COUNTRY_QUERY = "SELECT ?c ?code WHERE {{ VALUES ?c {{ {values} }} ?c wdt:P297 ?code . }}"


def qid_of(uri_or_id: str) -> str:
    s = clean(uri_or_id)
    if s.startswith(ENTITY):
        s = s[len(ENTITY):]
    return s if _QID_RE.match(s) else ""


def _b(row: dict, key: str) -> str:
    v = row.get(key)
    return clean(v.get("value")) if isinstance(v, dict) else ""


class WikidataConnector(ResearchConnector):
    name = "wikidata"
    label = "Wikidata"
    description = "Organisations with parent/subsidiary/ownership links, headquarters coordinates, industry and identifiers."
    homepage = "https://www.wikidata.org/"
    docs_url = "https://www.wikidata.org/wiki/Wikidata:Data_access"
    terms_note = ("Free, no key, CC0. Follow the Wikimedia User-Agent policy (set http.contact) and the query "
                  "service limits (60 s query time per minute, 5 parallel queries).")
    rate_limit = 1.0
    cache_ttl = 24 * 3600
    data_types = ["company", "ownership", "location"]
    reliability = 0.6
    capabilities = ("search_organisations", "fetch_organisation")
    attribution = "Wikidata (CC0)"
    license = "CC0 1.0"

    @property
    def language(self) -> str:
        lang = clean(self.options.get("language", "en"), 10)
        return lang if re.fullmatch(r"[a-z]{2,3}(?:-[a-z]{2,4})?", lang) else "en"

    def sparql(self, query: str) -> list[dict]:
        data = self.request_json(SPARQL, params={"query": query, "format": "json"},
                                 headers={"Accept": "application/sparql-results+json"}) or {}
        return ((data.get("results") or {}).get("bindings")) or []

    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        data = self.request_json(API, params={"action": "wbsearchentities", "search": q, "language": self.language,
                                              "uselang": self.language, "type": "item", "limit": min(50, limit * 2),
                                              "format": "json"}) or {}
        hits = [h for h in data.get("search") or [] if isinstance(h, dict) and _QID_RE.match(str(h.get("id", "")))]
        if not hits:
            return [], 0
        values = " ".join(f"wd:{h['id']}" for h in hits)
        orgs = {qid_of(_b(r, "item")) for r in self.sparql(ORG_FILTER.format(values=values))}
        recs = []
        for h in hits:
            if h["id"] not in orgs:
                continue
            url = f"https://www.wikidata.org/wiki/{h['id']}"
            org = OrgRecord(self.name, h["id"], clean(h.get("label")) or h["id"], self.provenance(url),
                            identifiers={"wikidata_qid": h["id"]}, description=clean(h.get("description")),
                            verification=self.verification,
                            source_record=self.source_record(h["id"], url, h, entity_type="listing"))
            if h.get("aliases"):
                org.aliases = dedupe(clean(a) for a in h["aliases"])
            recs.append(org)
        if country:
            # country filter needs details: fetch P17 for candidates in one query
            values = " ".join(f"wd:{r.source_id}" for r in recs)
            rows = self.sparql(f"SELECT ?item ?code WHERE {{ VALUES ?item {{ {values} }} ?item wdt:P17 ?c . "
                               f"?c wdt:P297 ?code . }}") if recs else []
            codes: dict[str, set[str]] = {}
            for r in rows:
                codes.setdefault(qid_of(_b(r, "item")), set()).add(_b(r, "code").upper())
            recs = [r for r in recs if country.upper()[:2] in codes.get(r.source_id, set())]
            for r in recs:
                r.country = country.upper()[:2]
        return recs[:limit], None

    def fetch_organisation(self, source_id: str, **_: Any) -> OrgBundle:
        self.ensure_ready()
        qid = qid_of(source_id)
        if not qid:
            raise ResearchInputError(f"invalid Wikidata QID {source_id!r}")
        url = f"https://www.wikidata.org/wiki/{qid}"
        ent = self.request_json(API, params={"action": "wbgetentities", "ids": qid, "props": "labels|aliases|descriptions",
                                             "languages": f"{self.language}|en", "format": "json"}) or {}
        e = (ent.get("entities") or {}).get(qid) or {}
        if not e or "missing" in e:
            raise ResearchError(f"Wikidata: {qid} not found")
        labels = e.get("labels") or {}
        label = clean((labels.get(self.language) or labels.get("en") or {}).get("value")) or qid
        aliases = [clean(a.get("value")) for lang in (self.language, "en") for a in (e.get("aliases") or {}).get(lang, [])]
        desc = (e.get("descriptions") or {})
        rows = self.sparql(DETAIL_QUERY.format(qid=qid, lang=self.language))
        return parse_wikidata(self, qid, label, aliases, clean((desc.get(self.language) or desc.get("en") or {})
                                                                .get("value")), rows, url, e)


def parse_wikidata(conn: ResearchConnector, qid: str, label: str, aliases: list[str], description: str,
                   rows: list[dict], url: str, entity: dict | None = None) -> OrgBundle:
    prov = conn.provenance(url)
    org = OrgRecord(conn.name, qid, label, prov, aliases=dedupe(a for a in aliases if a != label),
                    identifiers={"wikidata_qid": qid}, description=description, verification=conn.verification)
    bundle = OrgBundle(org)
    seen_rel: set[tuple] = set()
    countries: dict[str, str] = {}
    for r in rows:
        p, v, vlabel = _b(r, "p"), _b(r, "v"), _b(r, "vLabel")
        if p in ("P127", "P749", "P355"):
            other = qid_of(v)
            if not other:
                continue
            ref = OrgRef(vlabel or other, {"wikidata_qid": other}, conn.name, other)
            pct = to_float(_b(r, "pct"))
            if pct is not None and pct <= 1.0:
                pct *= 100.0            # P1107 proportion is a fraction
            start, end = iso_date(_b(r, "start")), iso_date(_b(r, "end"))
            if p == "P355":
                rel = RelationshipRecord(org.ref(), ref, "subsidiary", prov, start=start, end=end,
                                         description="subsidiary (P355)")
            else:
                rel = RelationshipRecord(ref, org.ref(), "owner" if p == "P127" else "parent_organization", prov,
                                         percentage=pct, start=start, end=end,
                                         description="owned by (P127)" if p == "P127" else "parent organization (P749)")
            key = (rel.parent.source_id, rel.child.source_id, rel.kind, rel.percentage, rel.start)
            if key not in seen_rel:
                seen_rel.add(key)
                rel.source_record = conn.source_record(f"{qid}:{p}:{other}", url, r, entity_type="relationship")
                bundle.relationships.append(rel)
        elif p == "P159":
            coord = _b(r, "coord") or _b(r, "vcoord")
            m = _POINT_RE.match(coord)
            lat = lon = None
            if m:
                c = valid_coords(m.group(2), m.group(1))     # WKT is "Point(lon lat)"
                if c:
                    lat, lon = c
            if not any(a.city == vlabel and a.type == "headquarters" for a in org.addresses):
                org.addresses.append(Address("headquarters", [], city=vlabel, lat=lat, lon=lon))
        elif p == "P452" and vlabel:
            if not any(i.description == vlabel for i in org.industry_codes):
                org.industry_codes.append(IndustryCode("wikidata", qid_of(v), vlabel))
        elif p == "P856" and v:
            if v not in org.websites:
                org.websites.append(v)
        elif p == "P571":
            org.founded = org.founded or iso_date(v)
        elif p == "P576":
            org.dissolved = org.dissolved or iso_date(v)
            org.status = "dissolved"
        elif p == "P17":
            countries[qid_of(v)] = vlabel
        elif p == "P946" and len(v) == 12 and v.isalnum():
            org.identifiers.setdefault("isin", v.upper())
        elif p == "P1278" and valid_lei(v):
            org.identifiers.setdefault("lei", v.upper())
        elif p == "P5531" and normalize_identifier("cik", v):
            org.identifiers.setdefault("cik", normalize_identifier("cik", v))
        elif p == "P1320" and normalize_identifier("opencorporates_url", v):
            org.identifiers.setdefault("opencorporates_url", normalize_identifier("opencorporates_url", v))
        elif p == "P6782" and normalize_identifier("ror", v):
            org.identifiers.setdefault("ror", normalize_identifier("ror", v))
        elif p == "P2622" and _CH_RE.match(v.upper()):
            org.identifiers.setdefault("uk_company_number", v.upper())
        elif p == "P2037" and v:
            org.identifiers.setdefault("github_login", v)
    if countries:
        org.extra["countries"] = sorted(c for c in countries.values() if c)
    org.org_type = "organization"
    if org.founded:
        bundle.events.append(EventRecord(org.founded, "Founded (inception)", "founded", prov, organisation=org.ref()))
    if org.dissolved:
        bundle.events.append(EventRecord(org.dissolved, "Dissolved", "dissolved", prov, organisation=org.ref()))
    org.source_record = conn.source_record(qid, url, {"entity": entity or {}, "facts": rows})
    return bundle

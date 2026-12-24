"""OpenSanctions – sanctions, debarment and company-registry data on organisations (via the yente API).

API (https://api.opensanctions.org, server source https://github.com/opensanctions/yente, MIT):

* ``GET /search/{dataset}?q=…&schema=Organization&countries=xx&limit=…&offset=…`` →
  ``{"limit", "offset", "total": {"value", "relation"}, "results": [entity…], "facets": {…}}``
* ``GET /entities/{id}?nested=true`` → one entity with adjacent entities nested in ``properties``
  (``sanctions`` → ``Sanction``, ``ownershipOwner`` / ``ownershipAsset`` → ``Ownership`` …); merged ids
  answer with a 308 redirect to the canonical id.

Entities are FollowTheMoney objects (``id``, ``caption``, ``schema``, ``properties``, ``datasets``,
``referents``, ``target``, ``first_seen``, ``last_seen``, ``last_change``).

**Organisations only.** Searches are restricted to ``schema=Organization`` (which covers ``Company`` and
``PublicBody``) and every result or nested entity whose schema is not an organisation schema – in particular
``Person`` (sanctioned individuals, PEPs), ``Directorship``, ``Family``, ``Associate`` – is dropped before
anything is returned. Ownership links are kept only when both ends are organisations.

The hosted API needs an API key (``Authorization: ApiKey …``): free for non-commercial users, a commercial
data licence otherwise. A self-hosted yente (``[connectors.opensanctions] base_url``) needs no key from us.
OpenSanctions data is licensed **CC BY-NC 4.0** – attribution required, commercial use needs a licence
(https://www.opensanctions.org/licensing/).
"""

from __future__ import annotations

import re
from typing import Any

from ...platform.connectors import CredentialField
from ..records import Address, EventRecord, OrgBundle, OrgRecord, OrgRef, RelationshipRecord, dedupe, normalize_identifier
from .._util import clean, iso_date, safe_http_url, to_float
from .base import ResearchConnector, ResearchError, ResearchInputError
from .gleif import valid_lei

DEFAULT_BASE = "https://api.opensanctions.org"
#: FollowTheMoney schemata that describe organisations (Organization and its descendants)
ORG_SCHEMATA = frozenset(("Organization", "Company", "PublicBody"))
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,199}$")
_DATASET_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_COUNTRY_RE = re.compile(r"^[a-z]{2}(?:-[a-z0-9]{1,8})?$")

#: topics that mark a risk listing (https://www.opensanctions.org/docs/topics/)
RISK_TOPICS = ("sanction", "sanction.linked", "sanction.counter", "debarment", "export.control",
               "export.risk", "crime", "crime.fraud", "crime.terror", "crime.fin", "crime.war", "crime.cyber",
               "wanted", "corp.disqual", "reg.action", "reg.warn", "role.oligarch", "poi")


def _props(e: dict) -> dict[str, list[Any]]:
    p = e.get("properties")
    return p if isinstance(p, dict) else {}


def _strs(e: dict, prop: str, limit: int = 50) -> list[str]:
    vals = _props(e).get(prop) or []
    return dedupe(clean(v, 500) for v in (vals if isinstance(vals, list) else [vals])[:limit] if isinstance(v, str))


def _nested(e: dict, prop: str) -> list[dict]:
    vals = _props(e).get(prop) or []
    return [v for v in (vals if isinstance(vals, list) else []) if isinstance(v, dict)]


def is_org_entity(e: Any) -> bool:
    return isinstance(e, dict) and e.get("schema") in ORG_SCHEMATA


class OpenSanctionsConnector(ResearchConnector):
    name = "opensanctions"
    label = "OpenSanctions"
    category = "business"
    description = ("Sanctions, debarment and other risk listings of companies and public bodies, with "
                   "identifiers (LEI, registration numbers, Wikidata) – organisation entities only.")
    homepage = "https://www.opensanctions.org/"
    docs_url = "https://www.opensanctions.org/docs/api/"
    credential_fields = [CredentialField("api_key", "API key", secret=True, required=False,
                                         help="Required for api.opensanctions.org (free for non-commercial use); "
                                              "not needed for a self-hosted yente set as base_url")]
    terms_note = ("Hosted API needs an API key (free for non-commercial users, otherwise a paid licence). Data "
                  "licensed CC BY-NC 4.0: attribute OpenSanctions; commercial use requires a data licence. "
                  "Only organisation entities are used – people (sanctioned individuals, PEPs) are never fetched.")
    rate_limit = 2.0
    cache_ttl = 12 * 3600
    data_types = ["company", "sanctions"]
    reliability = 0.8
    capabilities = ("search_organisations", "fetch_organisation")
    attribution = "OpenSanctions (https://www.opensanctions.org), CC BY-NC 4.0"
    license = "CC BY-NC 4.0"

    # --------------------------------------------------------------- config --
    @property
    def base_url(self) -> str:
        b = safe_http_url(self.options.get("base_url", "") or DEFAULT_BASE).rstrip("/")
        return b if b.startswith("https://") or self.options.get("allow_http") else DEFAULT_BASE

    @property
    def dataset(self) -> str:
        ds = clean(self.options.get("dataset", "default"), 64)
        return ds if _DATASET_RE.match(ds) else "default"

    def missing_configuration(self) -> list[str]:
        missing = super().missing_configuration()
        if self.base_url == DEFAULT_BASE and not self.platform.secrets.has(self.secret_name("api_key")):
            missing.append("api_key (required by api.opensanctions.org; or set base_url to a self-hosted yente)")
        return missing

    def _headers(self) -> dict[str, str]:
        key = self.credential("api_key")
        return {"Authorization": f"ApiKey {key}"} if key else {}

    # ---------------------------------------------------------------- parse --
    def parse_entity(self, e: dict) -> OrgRecord:
        if not is_org_entity(e):
            raise ResearchError("OpenSanctions: not an organisation entity")
        eid = clean(e.get("id"), 200)
        if not _ID_RE.match(eid):
            raise ResearchError("OpenSanctions: entity without a valid id")
        url = f"{self.base_url}/entities/{eid}"
        names = _strs(e, "name")
        name = clean(e.get("caption"), 500) or (names[0] if names else eid)
        org = OrgRecord(self.name, eid, name, self.provenance(url), identifiers={"opensanctions_id": eid},
                        verification=self.verification)
        org.aliases = dedupe(n for n in [*names, *_strs(e, "alias"), *_strs(e, "previousName"),
                                         *_strs(e, "weakAlias")] if n != name)[:50]
        for v in _strs(e, "leiCode"):
            if valid_lei(v):
                org.identifiers.setdefault("lei", v.upper())
        for v in _strs(e, "wikidataId"):
            q = normalize_identifier("wikidata_qid", v)
            if q:
                org.identifiers.setdefault("wikidata_qid", q)
        for v in _strs(e, "isinCode"):
            if len(v) == 12 and v.isalnum():
                org.identifiers.setdefault("isin", v.upper())
        for v in _strs(e, "swiftBic"):
            org.identifiers.setdefault("bic", v.upper())
        juris = _strs(e, "jurisdiction")
        countries = _strs(e, "country") or _strs(e, "mainCountry")
        org.jurisdiction = juris[0] if len(juris) == 1 else ""
        cc = (juris or countries or [""])[0]
        org.country = cc[:2].upper() if len(cc) >= 2 and cc[:2].isalpha() else ""
        regs = _strs(e, "registrationNumber")
        if len(regs) == 1 and org.jurisdiction:
            org.identifiers["company_number"] = regs[0]
        org.legal_form = (_strs(e, "legalForm") or [""])[0]
        org.status = (_strs(e, "status") or [""])[0].lower()
        org.founded = iso_date((_strs(e, "incorporationDate") or [""])[0])
        org.dissolved = iso_date((_strs(e, "dissolutionDate") or [""])[0])
        for a in _strs(e, "address", 10):
            org.addresses.append(Address("registered" if not org.addresses else "other", [a]))
        org.websites = [u for u in (safe_http_url(w) for w in _strs(e, "website", 10)) if u]
        org.org_type = "public_body" if e.get("schema") == "PublicBody" else "company" \
            if e.get("schema") == "Company" else "organization"
        topics = _strs(e, "topics")
        org.extra = {"schema": e.get("schema"), "topics": topics,
                     "risk_topics": [t for t in topics if t in RISK_TOPICS],
                     "target": bool(e.get("target")),
                     "datasets": [clean(d, 100) for d in (e.get("datasets") or [])[:100] if isinstance(d, str)],
                     "registration_numbers": regs, "countries": countries, "sectors": _strs(e, "sector"),
                     "first_seen": clean(e.get("first_seen")), "last_seen": clean(e.get("last_seen")),
                     "last_change": clean(e.get("last_change")),
                     "source_urls": [u for u in (safe_http_url(x) for x in _strs(e, "sourceUrl", 10)) if u],
                     "opensanctions_url": f"https://www.opensanctions.org/entities/{eid}/"}
        if org.extra["risk_topics"]:
            org.extra["warning"] = "listed by OpenSanctions with risk topics: " + ", ".join(org.extra["risk_topics"])
        payload = {k: e.get(k) for k in ("id", "caption", "schema", "datasets", "referents", "target", "first_seen",
                                         "last_seen", "last_change")}
        # only the entity's own literal properties – nested (possibly personal) entities are never stored
        payload["properties"] = {k: [v for v in vs if not isinstance(v, dict)] for k, vs in _props(e).items()
                                 if isinstance(vs, list)}
        org.source_record = self.source_record(eid, url, payload)
        return org

    # --------------------------------------------------------------- search --
    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        params: dict[str, Any] = {"q": q, "schema": "Organization", "limit": max(1, min(limit, 100)), "offset": 0,
                                  "simple": "true", "facets": "countries"}
        cc = clean(country or jurisdiction or "", 12).lower().replace("_", "-")
        if cc and _COUNTRY_RE.match(cc):
            params["countries"] = cc[:2]
        data = self.request_json(f"{self.base_url}/search/{self.dataset}", params=params, headers=self._headers()) or {}
        recs = []
        for e in data.get("results") or []:
            if not is_org_entity(e):          # defence in depth: never return people
                continue
            try:
                recs.append(self.parse_entity(e))
            except ResearchError:
                continue
        total = (data.get("total") or {}).get("value") if isinstance(data.get("total"), dict) else None
        if city:
            c = city.casefold()
            recs = [r for r in recs if any(c in a.one_line().casefold() for a in r.addresses)]
        return recs[:limit], total if isinstance(total, int) else None

    # ---------------------------------------------------------------- fetch --
    def fetch_organisation(self, source_id: str, **_: Any) -> OrgBundle:
        self.ensure_ready()
        eid = clean(source_id, 200)
        if not _ID_RE.match(eid):
            raise ResearchInputError(f"invalid OpenSanctions entity id {source_id!r}")
        url = f"{self.base_url}/entities/{eid}"
        e = self.request_json(url, params={"nested": "true"}, headers=self._headers(), what=f"entity {eid}") or {}
        if not is_org_entity(e):
            raise ResearchInputError(f"OpenSanctions entity {eid} is not an organisation – only organisations are "
                                     "supported")
        org = self.parse_entity(e)
        bundle = OrgBundle(org)
        prov = org.provenance
        sanctions = []
        for s in _nested(e, "sanctions"):
            if s.get("schema") != "Sanction":
                continue
            item = {"authority": (_strs(s, "authority") or [""])[0], "program": (_strs(s, "program") or [""])[0],
                    "program_id": (_strs(s, "programId") or [""])[0], "country": _strs(s, "country"),
                    "start": iso_date((_strs(s, "startDate") or _strs(s, "listingDate") or [""])[0]),
                    "end": iso_date((_strs(s, "endDate") or [""])[0]),
                    "provisions": _strs(s, "provisions", 10),
                    "source_url": (_strs(s, "sourceUrl") or [""])[0]}
            sanctions.append(item)
            if item["start"]:
                bundle.events.append(EventRecord(
                    item["start"], f"Sanctioned: {item['authority'] or 'listing'}"[:300], "other", prov,
                    description=item["program"], url=safe_http_url(item["source_url"]), organisation=org.ref()))
        if sanctions:
            org.extra["sanctions"] = sanctions
        # ownership between organisations (Ownership entities nested on both sides)
        for prop, self_is in (("ownershipAsset", "asset"), ("ownershipOwner", "owner")):
            for own in _nested(e, prop):
                if own.get("schema") != "Ownership":
                    continue
                other_prop = "owner" if self_is == "asset" else "asset"
                for other in _nested(own, other_prop):
                    if not is_org_entity(other):
                        continue                    # natural-person owners are never recorded
                    try:
                        other_org = self.parse_entity(other)
                    except ResearchError:
                        continue
                    pct = to_float((_strs(own, "percentage") or [""])[0].rstrip("%"))
                    parent, child = (other_org.ref(), org.ref()) if self_is == "asset" else (org.ref(), other_org.ref())
                    bundle.related_orgs.append(other_org)
                    bundle.relationships.append(RelationshipRecord(
                        parent, child, "owner", prov, percentage=pct if pct is not None and 0 <= pct <= 100 else None,
                        description=(_strs(own, "ownershipType") or ["ownership"])[0],
                        start=iso_date((_strs(own, "startDate") or [""])[0]),
                        end=iso_date((_strs(own, "endDate") or [""])[0]), verification=self.verification,
                        source_record=self.source_record(f"{eid}:{prop}:{other_org.source_id}", url,
                                                         {"ownership_id": own.get("id"), "parent": parent.source_id,
                                                          "child": child.source_id, "percentage": pct},
                                                         entity_type="relationship")))
        if org.extra.get("warning"):
            bundle.warnings.append(org.extra["warning"])
        return bundle


__all__ = ["OpenSanctionsConnector", "ORG_SCHEMATA", "is_org_entity"]

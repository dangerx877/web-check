"""GLEIF – Global Legal Entity Identifier Foundation (LEI) API.

Docs: https://www.gleif.org/en/lei-data/gleif-api (JSON:API, https://api.gleif.org/api/v1).

* ``GET /lei-records?filter[entity.legalName]=…`` / ``filter[fulltext]=…`` (+ ``filter[entity.legalAddress.country]``)
* ``GET /fuzzycompletions?field=entity.legalName&q=…`` – fuzzy name matching
* ``GET /lei-records/{lei}`` – entity, legal + headquarters addresses, status, registration
* ``GET /lei-records/{lei}/direct-parent`` / ``/ultimate-parent`` / ``/direct-children`` – Level 2
  "who owns whom" (accounting consolidation) relationship data
* ``GET /lei-records/{lei}/direct-parent-relationship`` – relationship record (periods, status)
* ``GET /lei-records/{lei}/direct-parent-reporting-exception`` – why no parent is reported
  (``NATURAL_PERSONS``, ``NON_CONSOLIDATING``, ``NO_KNOWN_PERSON``, ``NON_PUBLIC`` …). The record's
  ``relationships.direct-parent.links`` say whether a parent or an exception exists, so only that one is
  requested (GLEIF asks clients to stay below 60 requests per minute).

Cross-source identifiers carried by the LEI record: ``ocid`` (OpenCorporates ``jurisdiction/number``),
``bic``, ``mic``, ``spglobal`` and the registration authority id/number (``registeredAt``/``registeredAs``).

Free, no key, CC0 licence. Organisation data only.
"""

from __future__ import annotations

import re
from typing import Any

from ..records import Address, EventRecord, OrgBundle, OrgRecord, RelationshipRecord, dedupe, normalize_identifier
from .._util import clean, iso_date
from .base import ResearchConnector, ResearchError, ResearchInputError

BASE = "https://api.gleif.org/api/v1"
#: registration statuses after which the LEI data is no longer maintained / not the entity's current LEI
STALE_REGISTRATION = {"LAPSED": "LEI registration lapsed – data may be outdated",
                      "RETIRED": "LEI retired – the entity ceased to exist or no longer needs an LEI",
                      "MERGED": "LEI retired – the entity merged into another entity (see successor)",
                      "ANNULLED": "LEI annulled – registered in error, do not use",
                      "DUPLICATE": "LEI is a duplicate of another LEI for the same entity, do not use",
                      "PENDING_ARCHIVAL": "LEI is pending archival (transfer to another LOU or retirement)",
                      "PENDING_TRANSFER": "LEI is being transferred to another LEI issuer"}
_LEI_RE = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")


def valid_lei(lei: str) -> bool:
    """ISO 17442 check digits (ISO 7064 mod 97-10)."""
    lei = (lei or "").strip().upper()
    if not _LEI_RE.match(lei):
        return False
    num = "".join(str(int(c, 36)) for c in lei)
    return int(num) % 97 == 1


def _address(a: dict | None, typ: str) -> Address | None:
    if not isinstance(a, dict):
        return None
    lines = [clean(x) for x in a.get("addressLines") or []]
    if a.get("addressNumber"):
        lines = [f"{clean(a['addressNumber'])} {lines[0]}".strip()] + lines[1:] if lines else [clean(a["addressNumber"])]
    ad = Address(typ, lines, city=clean(a.get("city")), region=clean(a.get("region")),
                 postal_code=clean(a.get("postalCode")), country=clean(a.get("country")))
    return None if ad.is_empty() else ad


class GleifConnector(ResearchConnector):
    name = "gleif"
    label = "GLEIF LEI"
    description = "Legal Entity Identifiers worldwide: legal names, addresses, status and parent relationships."
    homepage = "https://search.gleif.org/"
    docs_url = "https://www.gleif.org/en/lei-data/gleif-api"
    terms_note = "Free, no registration. Data licensed CC0. Fair use: keep below ~60 requests/minute."
    rate_limit = 1.0
    cache_ttl = 24 * 3600
    data_types = ["company", "ownership"]
    reliability = 0.9
    authoritative = True
    capabilities = ("search_organisations", "fetch_organisation")
    attribution = "Global Legal Entity Identifier Foundation (GLEIF)"
    license = "CC0 1.0"

    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        if valid_lei(q):
            return [self.fetch_organisation(q.upper(), relationships=False).organisation], 1
        params: dict[str, Any] = {"filter[fulltext]": q, "page[size]": max(1, min(limit, 200)), "page[number]": 1}
        if country:
            params["filter[entity.legalAddress.country]"] = country.upper()[:2]
        if jurisdiction:
            params["filter[entity.jurisdiction]"] = jurisdiction.upper()
        if city:
            params["filter[entity.legalAddress.city]"] = city
        data = self.request_json(f"{BASE}/lei-records", params=params) or {}
        recs = [self._listed(item) for item in data.get("data") or [] if isinstance(item, dict)]
        total = ((data.get("meta") or {}).get("pagination") or {}).get("total")
        if not recs:   # fuzzy completions for misspellings
            fz = self.request_json(f"{BASE}/fuzzycompletions", params={"field": "entity.legalName", "q": q}) or {}
            leis = []
            for item in fz.get("data") or []:
                rel = (((item.get("relationships") or {}).get("lei-records") or {}).get("data") or {})
                if rel.get("id") and valid_lei(rel["id"]):
                    leis.append(rel["id"])
            if leis:
                data = self.request_json(f"{BASE}/lei-records", params={"filter[lei]": ",".join(leis[:limit]),
                                                                        "page[size]": min(limit, 200)}) or {}
                recs = [self._listed(item) for item in data.get("data") or [] if isinstance(item, dict)]
                total = len(recs)
        if state:
            recs = [r for r in recs if any(a.region.upper().endswith(state.upper()) for a in r.addresses)]
        return recs[:limit], total

    def _listed(self, item: dict) -> OrgRecord:
        org = self.parse_record(item)
        org.extra.pop("_links", None)
        return org

    def _reporting_exception(self, org: OrgRecord, rel_name: str, xurl: str) -> None:
        """Record why no parent is reported (organisation-level fact; no person is named by GLEIF)."""
        data = self.request_json(xurl, allow_404=True) or {}
        attrs = (data.get("data") or {}).get("attributes") if isinstance(data.get("data"), dict) else None
        if not isinstance(attrs, dict) or not clean(attrs.get("reason")):
            return
        org.extra.setdefault("parent_reporting_exceptions", {})[rel_name] = {
            "reason": clean(attrs.get("reason")), "category": clean(attrs.get("category")),
            "reference": clean(attrs.get("reference")), "url": xurl}

    def parse_record(self, item: dict, url: str | None = None) -> OrgRecord:
        attrs = item.get("attributes") or {}
        lei = clean(attrs.get("lei") or item.get("id")).upper()
        if not lei:
            raise ResearchError("GLEIF: record without LEI")
        ent = attrs.get("entity") or {}
        reg = attrs.get("registration") or {}
        url = url or f"{BASE}/lei-records/{lei}"
        org = OrgRecord(self.name, lei, clean((ent.get("legalName") or {}).get("name")) or lei, self.provenance(url),
                        verification=self.verification)
        org.identifiers["lei"] = lei
        org.aliases = dedupe([clean(n.get("name")) for n in (ent.get("otherNames") or []) + (
            ent.get("transliteratedOtherNames") or []) if isinstance(n, dict)])
        org.jurisdiction = clean(ent.get("jurisdiction"))
        legal = _address(ent.get("legalAddress"), "registered")
        hq = _address(ent.get("headquartersAddress"), "headquarters")
        for a in (legal, hq):
            if a and not any(a.key() == b.key() and a.type == b.type for b in org.addresses):
                org.addresses.append(a)
        org.country = (legal.country if legal else "") or (org.jurisdiction[:2] if org.jurisdiction else "")
        if ent.get("registeredAs"):
            org.identifiers["company_number"] = clean(ent["registeredAs"])
        lf = ent.get("legalForm") or {}
        org.legal_form = clean(lf.get("other") or lf.get("id"))
        org.status = clean(ent.get("status")).lower()
        org.founded = iso_date(ent.get("creationDate"))
        exp = ent.get("expiration") or {}
        if exp.get("date"):
            org.dissolved = iso_date(exp.get("date"))
        org.extra = {"registration_status": reg.get("status"), "corroboration_level": reg.get("corroborationLevel"),
                     "initial_registration": iso_date(reg.get("initialRegistrationDate")),
                     "last_update": iso_date(reg.get("lastUpdateDate")),
                     "next_renewal": iso_date(reg.get("nextRenewalDate")),
                     "category": ent.get("category"), "registered_at": (ent.get("registeredAt") or {}).get("id"),
                     "bic": attrs.get("bic") or []}
        org.org_type = "company" if ent.get("category") in (None, "GENERAL") else clean(ent.get("category")).lower()
        stale = STALE_REGISTRATION.get(clean(reg.get("status")).upper())
        if stale:
            org.extra["warning"] = stale
        if ent.get("category") == "SOLE_PROPRIETOR":
            # the legal name of a sole proprietorship is usually the owner's own name
            org.extra["natural_person_business"] = True
        ocid = normalize_identifier("opencorporates_url", attrs.get("ocid"))
        if ocid:
            org.identifiers["opencorporates_url"] = ocid
        for k in ("mic", "spglobal", "conformityFlag"):
            if attrs.get(k):
                org.extra[k] = attrs[k]
        for k, key in (("successorEntity", "successor"), ("associatedEntity", "associated_entity")):
            other = ent.get(k) or {}
            if isinstance(other, dict) and (other.get("lei") or other.get("name")):
                org.extra[key] = {"lei": clean(other.get("lei")).upper(), "name": clean(other.get("name"))}
        rels = item.get("relationships")
        if isinstance(rels, dict):
            org.extra["_links"] = {k: sorted((v.get("links") or {}).keys()) for k, v in rels.items()
                                   if k in ("direct-parent", "ultimate-parent") and isinstance(v, dict)}
        org.source_record = self.source_record(lei, url, item)
        return org

    def fetch_organisation(self, source_id: str, *, relationships: bool = True, max_children: int = 50,
                           **_: Any) -> OrgBundle:
        self.ensure_ready()
        lei = clean(source_id).upper()
        if not valid_lei(lei):
            raise ResearchInputError(f"invalid LEI {source_id!r}")
        url = f"{BASE}/lei-records/{lei}"
        data = self.request_json(url, what=f"LEI {lei}") or {}
        item = data.get("data")
        if not isinstance(item, dict):
            raise ResearchError("GLEIF: unexpected response")
        org = self.parse_record(item, url)
        bundle = OrgBundle(org)
        if org.founded:
            bundle.events.append(EventRecord(org.founded, "Entity created", "founded", org.provenance,
                                             organisation=org.ref()))
        if org.extra.get("initial_registration"):
            bundle.events.append(EventRecord(org.extra["initial_registration"], "LEI issued", "registration",
                                             org.provenance, organisation=org.ref()))
        links = org.extra.pop("_links", None) or {}
        if not relationships:
            return bundle
        for rel_name, kind in (("direct-parent", "direct_parent"), ("ultimate-parent", "ultimate_parent")):
            purl = f"{url}/{rel_name}"
            have = links.get(rel_name)
            if have is not None and "reporting-exception" in have and "lei-record" not in have:
                self._reporting_exception(org, rel_name, f"{url}/{rel_name}-reporting-exception")
                continue
            pdata = self.request_json(purl, allow_404=True)
            if not pdata or not isinstance(pdata.get("data"), dict):
                continue
            parent = self._listed(pdata["data"])
            rr = self.request_json(f"{url}/{rel_name}-relationship", allow_404=True) or {}
            rel_attrs = ((rr.get("data") or {}).get("attributes") or {}).get("relationship") or {}
            start = end = ""
            for period in rel_attrs.get("periods") or []:
                if period.get("type") == "RELATIONSHIP_PERIOD":
                    start, end = iso_date(period.get("startDate")), iso_date(period.get("endDate"))
            bundle.related_orgs.append(parent)
            rel = RelationshipRecord(parent.ref(), org.ref(), kind, self.provenance(purl),
                                     description=clean(rel_attrs.get("type")) or rel_name, start=start, end=end,
                                     verification=self.verification,
                                     source_record=self.source_record(f"{lei}:{rel_name}", purl,
                                                                      {"parent": parent.source_id, "relationship": rr},
                                                                      entity_type="relationship"))
            bundle.relationships.append(rel)
        curl = f"{url}/direct-children"
        cdata = self.request_json(curl, params={"page[size]": max(1, min(max_children, 200))}, allow_404=True) or {}
        for item in (cdata.get("data") or [])[:max_children]:
            if not isinstance(item, dict):
                continue
            child = self._listed(item)
            bundle.related_orgs.append(child)
            bundle.relationships.append(RelationshipRecord(
                org.ref(), child.ref(), "direct_parent", self.provenance(curl), description="IS_DIRECTLY_CONSOLIDATED_BY",
                verification=self.verification,
                source_record=self.source_record(f"{child.source_id}:direct-parent", curl,
                                                 {"parent": lei, "child": child.source_id}, entity_type="relationship")))
        total_children = ((cdata.get("meta") or {}).get("pagination") or {}).get("total")
        if total_children and total_children > max_children:
            bundle.warnings.append(f"{total_children} direct children – only the first {max_children} loaded")
        return bundle

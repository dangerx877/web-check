"""NPPES NPI Registry (U.S. CMS) – healthcare provider identifiers.

API: https://npiregistry.cms.hhs.gov/api-page  (``https://npiregistry.cms.hhs.gov/api/?version=2.1``)

* Organisations (NPI-2): search by ``organization_name`` (+ ``state``, ``city``, ``taxonomy_description``).
* Individuals (NPI-1): **licence verification only** – by exact NPI number, or by first name + last name
  + state together (no partial/wildcard names). Results are personal data (``nppes_people`` approval)
  and only the *practice location* address/phone (business data published under 45 CFR 162.410) is kept;
  mailing addresses, gender and other fields are dropped.

Free, no key. CMS asks for reasonable request rates.
"""

from __future__ import annotations

import re
from typing import Any

from ..records import Address, EventRecord, IndustryCode, OrgBundle, OrgRecord, OrgRef, RoleRecord, dedupe
from .._util import clean, iso_date
from .base import ResearchConnector, ResearchError, ResearchInputError

API = "https://npiregistry.cms.hhs.gov/api/"
_NPI_RE = re.compile(r"^\d{10}$")
_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z' .\-]{0,49}$")
_STATE_RE = re.compile(r"^[A-Z]{2}$")


def valid_npi(npi: str) -> bool:
    """Luhn check with the 80840 prefix (CMS NPI check digit)."""
    s = clean(npi)
    if not _NPI_RE.match(s):
        return False
    digits = "80840" + s
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _practice_addresses(r: dict) -> list[Address]:
    out = []
    for a in [*(r.get("addresses") or []), *(r.get("practiceLocations") or [])]:
        if not isinstance(a, dict) or clean(a.get("address_purpose")).upper() not in ("LOCATION", ""):
            continue          # MAILING addresses may be residential: never stored
        ad = Address("practice_location", [a.get("address_1") or "", a.get("address_2") or ""], city=clean(a.get("city")),
                     region=clean(a.get("state")), postal_code=clean(a.get("postal_code")),
                     country=clean(a.get("country_code")))
        if not ad.is_empty() and not any(ad.key() == o.key() for o in out):
            out.append(ad)
    return out


def _practice_phones(r: dict) -> list[str]:
    return dedupe(clean(a.get("telephone_number")) for a in [*(r.get("addresses") or []), *(r.get("practiceLocations") or [])]
                  if isinstance(a, dict) and clean(a.get("address_purpose")).upper() == "LOCATION"
                  and a.get("telephone_number"))


class NppesConnector(ResearchConnector):
    name = "nppes"
    label = "NPPES NPI Registry"
    description = "U.S. healthcare organisations (NPI-2) and licence verification of individual providers (NPI-1)."
    homepage = "https://npiregistry.cms.hhs.gov/"
    docs_url = "https://npiregistry.cms.hhs.gov/api-page"
    terms_note = "Free public API, no key. Data published by CMS under the HIPAA administrative simplification rule."
    rate_limit = 2.0
    cache_ttl = 24 * 3600
    data_types = ["healthcare_provider"]
    reliability = 0.9
    authoritative = True
    capabilities = ("search_organisations", "fetch_organisation")
    people_connector = "nppes_people"
    attribution = "CMS National Plan and Provider Enumeration System (NPPES)"
    license = "U.S. government work (public domain)"
    jurisdictions = ("us",)

    def _query(self, params: dict[str, Any]) -> dict:
        data = self.request_json(API, params={"version": "2.1", **params}) or {}
        errs = data.get("Errors")
        if errs:
            msg = "; ".join(clean(e.get("description")) for e in errs if isinstance(e, dict))
            raise ResearchInputError(f"NPPES: {msg or 'request rejected'}")
        return data

    def parse_org(self, r: dict) -> OrgRecord:
        npi = clean(r.get("number"))
        b = r.get("basic") or {}
        url = f"{API}?version=2.1&number={npi}"
        org = OrgRecord(self.name, npi, clean(b.get("organization_name")) or npi, self.provenance(url),
                        identifiers={"npi": npi}, country="US", verification=self.verification)
        org.aliases = dedupe(clean(o.get("organization_name")) for o in r.get("other_names") or [] if isinstance(o, dict))
        org.status = {"A": "active", "D": "deactivated"}.get(clean(b.get("status")), clean(b.get("status")).lower())
        org.founded = ""
        org.addresses = _practice_addresses(r)
        org.phones = _practice_phones(r)
        for t in r.get("taxonomies") or []:
            if isinstance(t, dict) and t.get("code"):
                org.industry_codes.append(IndustryCode("nucc_taxonomy", clean(t["code"]), clean(t.get("desc"))))
        org.org_type = "healthcare_provider"
        org.extra = {"enumeration_date": iso_date(b.get("enumeration_date")), "last_updated": iso_date(b.get("last_updated")),
                     "organizational_subpart": b.get("organizational_subpart")}
        payload = {k: r.get(k) for k in ("number", "enumeration_type", "taxonomies", "other_names", "identifiers")}
        payload["basic"] = {k: v for k, v in b.items() if not k.startswith("authorized_official")}
        payload["addresses"] = [a.__dict__ for a in org.addresses]
        org.source_record = self.source_record(npi, url, payload)
        return org

    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None, taxonomy: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 100)
        if country and country.upper()[:2] != "US":
            return [], 0
        if valid_npi(q):
            params: dict[str, Any] = {"number": q, "enumeration_type": "NPI-2"}
        else:
            if len(q) < 2:
                raise ResearchInputError("organisation name needs at least 2 characters")
            params = {"organization_name": q + ("*" if len(q) >= 2 and not q.endswith("*") else ""),
                      "enumeration_type": "NPI-2", "limit": max(1, min(limit, 200))}
        if state:
            params["state"] = state.upper()[:2]
        if city:
            params["city"] = city
        if taxonomy:
            params["taxonomy_description"] = taxonomy
        data = self._query(params)
        recs = [self.parse_org(r) for r in data.get("results") or []
                if isinstance(r, dict) and r.get("enumeration_type") == "NPI-2"]
        return recs[:limit], data.get("result_count")

    def fetch_organisation(self, source_id: str, **_: Any) -> OrgBundle:
        self.ensure_ready()
        npi = clean(source_id)
        if not valid_npi(npi):
            raise ResearchInputError(f"invalid NPI {source_id!r}")
        data = self._query({"number": npi})
        res = [r for r in data.get("results") or [] if isinstance(r, dict)]
        if not res:
            raise ResearchError(f"NPPES: NPI {npi} not found")
        r = res[0]
        if r.get("enumeration_type") != "NPI-2":
            raise ResearchInputError(f"NPI {npi} is an individual provider – use verify_provider()")
        org = self.parse_org(r)
        bundle = OrgBundle(org)
        if org.extra.get("enumeration_date"):
            bundle.events.append(EventRecord(org.extra["enumeration_date"], "NPI enumerated", "registration",
                                             org.provenance, organisation=org.ref()))
        b = r.get("basic") or {}
        official = clean(f"{b.get('authorized_official_first_name', '')} {b.get('authorized_official_last_name', '')}")
        if official:
            if self.people_allowed():
                bundle.roles.append(RoleRecord(official, clean(b.get("authorized_official_title_or_position"))
                                               or "Authorized official", "authorized_official", org.ref(), org.provenance,
                                               person_ref="", verification=self.verification,
                                               source_record=self.source_record(f"{npi}:official", org.provenance.url,
                                                                                {"name": official,
                                                                                 "title": b.get("authorized_official_title_or_position")},
                                                                                entity_type="role", personal=True)))
            else:
                bundle.warnings.append("authorized official skipped: connector 'nppes_people' is not approved")
        return bundle

    def verify_provider(self, *, npi: str | None = None, first_name: str | None = None, last_name: str | None = None,
                        state: str | None = None, limit: int = 10) -> list[RoleRecord]:
        """Licence verification of individual providers (NPI-1).

        Requires either an exact, check-digit-valid ``npi`` **or** ``first_name`` + ``last_name`` + ``state``
        (exact names, no wildcards). Returns role records with practice-location data only."""
        self.ensure_ready()
        if not self.people_allowed():
            raise ResearchError("individual provider lookup requires approval of connector 'nppes_people'")
        if npi:
            if not valid_npi(npi):
                raise ResearchInputError(f"invalid NPI {npi!r}")
            params: dict[str, Any] = {"number": clean(npi), "enumeration_type": "NPI-1"}
        else:
            fn, ln, st = clean(first_name), clean(last_name), clean(state).upper()
            if not (fn and ln and st):
                raise ResearchInputError("provider verification needs an NPI, or first name + last name + state")
            if not (_NAME_RE.match(fn) and _NAME_RE.match(ln)) or "*" in fn + ln:
                raise ResearchInputError("names must be exact (letters, spaces, apostrophes, hyphens; no wildcards)")
            if not _STATE_RE.match(st):
                raise ResearchInputError("state must be a 2-letter U.S. state code")
            params = {"first_name": fn, "last_name": ln, "state": st, "enumeration_type": "NPI-1",
                      "limit": max(1, min(limit, 50))}
        data = self._query(params)
        out = []
        for r in data.get("results") or []:
            if not isinstance(r, dict) or r.get("enumeration_type") != "NPI-1":
                continue
            out.append(self.parse_individual(r))
        return out

    def parse_individual(self, r: dict) -> RoleRecord:
        num = clean(r.get("number"))
        b = r.get("basic") or {}
        name = clean(" ".join(x for x in (b.get("name_prefix") if b.get("name_prefix") not in ("--", None) else "",
                                          b.get("first_name"), b.get("middle_name"), b.get("last_name")) if x))
        url = f"{API}?version=2.1&number={num}"
        primary = next((t for t in r.get("taxonomies") or [] if t.get("primary")), (r.get("taxonomies") or [{}])[0])
        addrs = _practice_addresses(r)
        details = {"npi": num, "credential": clean(b.get("credential")),
                   "status": {"A": "active", "D": "deactivated"}.get(clean(b.get("status")), clean(b.get("status"))),
                   "taxonomies": [{"code": clean(t.get("code")), "desc": clean(t.get("desc")), "state": clean(t.get("state")),
                                   "license": clean(t.get("license")), "primary": bool(t.get("primary"))}
                                  for t in r.get("taxonomies") or [] if isinstance(t, dict)],
                   "practice_locations": [a.__dict__ for a in addrs], "practice_phones": _practice_phones(r),
                   "enumeration_date": iso_date(b.get("enumeration_date")),
                   "sole_proprietor": b.get("sole_proprietor")}
        org_ref = OrgRef(f"Practice: {addrs[0].one_line()}" if addrs else "Independent practice", {}, self.name)
        return RoleRecord(name or num, clean(primary.get("desc")) or "Licensed provider", "licensed_provider", org_ref,
                          self.provenance(url), appointed_on=details["enumeration_date"], person_ref=num, details=details,
                          verification=self.verification,
                          source_record=self.source_record(f"npi1:{num}", url, {"number": num, "name": name, **details},
                                                           entity_type="role", personal=True))

"""UK Companies House Public Data API.

Docs: https://developer-specs.company-information.service.gov.uk/companies-house-public-data-api/reference
Base URL ``https://api.company-information.service.gov.uk``; HTTP Basic auth with the API key as the user
name and an empty password. Free key from https://developer.company-information.service.gov.uk/
(600 requests per 5 minutes).

* ``GET /search/companies?q=…&items_per_page=…&start_index=…``
* ``GET /company/{number}`` – profile (status, SIC codes, registered office, previous names)
* ``GET /company/{number}/officers`` – directors/secretaries (→ ``companies_house_people``)
* ``GET /company/{number}/persons-with-significant-control`` – PSCs with ownership bands; corporate PSCs
  become organisation→organisation *owner* relationships, individual PSCs are role records
* ``GET /company/{number}/filing-history``

Officer/PSC dates of birth, nationality, country of residence and (service) addresses are **dropped** –
only name, role, appointment/resignation dates, occupation and the Companies House officer id are kept.
"""

from __future__ import annotations

import base64
import re
from typing import Any

from ...platform.connectors import CredentialField
from ..records import Address, EventRecord, IndustryCode, OrgBundle, OrgRecord, OrgRef, RelationshipRecord, RoleRecord
from .._util import clean, iso_date
from .base import ResearchConnector, ResearchInputError

BASE = "https://api.company-information.service.gov.uk"
WEB = "https://find-and-update.company-information.service.gov.uk"
_NUM_RE = re.compile(r"^[A-Z0-9]{8}$")
_BAND_RE = re.compile(r"(\d+)-to-(\d+)-percent")

OFFICER_ROLE_KIND = {"director": "director", "corporate-director": "director", "secretary": "secretary",
                     "corporate-secretary": "secretary", "llp-member": "officer", "llp-designated-member": "officer",
                     "nominee-director": "director", "judicial-factor": "officer", "member": "officer"}


def norm_company_number(n: str) -> str:
    s = clean(n).upper().replace(" ", "")
    if s.isdigit() and len(s) < 8:
        s = s.zfill(8)
    if not _NUM_RE.match(s):
        raise ResearchInputError(f"invalid Companies House company number {n!r}")
    return s


def ownership_band(natures: list[str]) -> tuple[float | None, float | None, str]:
    """Return (min, max, label) from natures_of_control like 'ownership-of-shares-25-to-50-percent'."""
    lo = hi = None
    label = ""
    for n in natures or []:
        if n.startswith("ownership-of-shares"):
            m = _BAND_RE.search(n)
            if m:
                lo, hi = float(m.group(1)), float(m.group(2))
                label = f"{m.group(1)}-{m.group(2)}% of shares"
            elif "more-than-25-percent" in n:
                lo, hi, label = 25.0, 100.0, ">25% of shares"
    return lo, hi, label


class CompaniesHouseConnector(ResearchConnector):
    name = "companies_house"
    label = "UK Companies House"
    description = "UK company register: profiles, SIC codes, filings, officers and persons with significant control."
    homepage = WEB
    docs_url = "https://developer.company-information.service.gov.uk/"
    credential_fields = [CredentialField("api_key", "REST API key", secret=True, required=True,
                                         help="Free key: register an application on the Companies House developer hub")]
    terms_note = ("Free API key required (developer hub). 600 requests per 5 minutes per key. Data is Crown "
                  "copyright, re-usable under the Open Government Licence v3.0.")
    rate_limit = 1.8
    cache_ttl = 24 * 3600
    data_types = ["company", "filing", "ownership"]
    reliability = 0.95
    authoritative = True
    capabilities = ("search_organisations", "fetch_organisation")
    people_connector = "companies_house_people"
    attribution = "Contains public sector information licensed under the Open Government Licence v3.0 (Companies House)"
    license = "OGL-UK-3.0"
    jurisdictions = ("gb", "uk")

    def _headers(self) -> dict[str, str]:
        key = self.credential("api_key") or ""
        token = base64.b64encode(f"{key}:".encode()).decode()
        return {"Authorization": f"Basic {token}"}

    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        recs: list[OrgRecord] = []
        total = None
        start = 0
        while len(recs) < limit:
            per = min(100, limit - len(recs))
            data = self.request_json(f"{BASE}/search/companies", params={"q": q, "items_per_page": per,
                                                                       "start_index": start},
                                     headers=self._headers()) or {}
            items = data.get("items") or []
            total = data.get("total_results", total)
            for it in items:
                if isinstance(it, dict) and it.get("company_number"):
                    recs.append(self._search_item(it))
            start += len(items)
            if not items or (total is not None and start >= int(total)) or start >= 1000:
                break
        if city:
            c = city.casefold()
            recs = [r for r in recs if any(c in a.city.casefold() for a in r.addresses)]
        return recs[:limit], total

    def _search_item(self, it: dict) -> OrgRecord:
        num = clean(it.get("company_number")).upper()
        url = f"{BASE}/company/{num}"
        org = OrgRecord(self.name, num, clean(it.get("title")) or num, self.provenance(url), jurisdiction="GB",
                        country="GB", verification=self.verification)
        org.identifiers.update({"uk_company_number": num, "company_number": num})
        org.status = clean(it.get("company_status")).lower()
        org.legal_form = clean(it.get("company_type"))
        org.founded = iso_date(it.get("date_of_creation"))
        org.dissolved = iso_date(it.get("date_of_cessation"))
        a = _ch_address(it.get("address"), "registered")
        if a:
            org.addresses.append(a)
        org.description = clean(it.get("description"))
        org.org_type = "company"
        org.extra["web_url"] = f"{WEB}/company/{num}"
        org.source_record = self.source_record(num, url, it, entity_type="listing")
        return org

    def fetch_organisation(self, source_id: str, *, officers: bool = True, filings: int = 25, **_: Any) -> OrgBundle:
        self.ensure_ready()
        num = norm_company_number(source_id)
        hdr = self._headers()
        url = f"{BASE}/company/{num}"
        prof = self.request_json(url, headers=hdr, what=f"company {num}") or {}
        org = parse_profile(self, prof, url)
        bundle = OrgBundle(org)
        if org.founded:
            bundle.events.append(EventRecord(org.founded, "Incorporated", "founded", org.provenance, organisation=org.ref()))
        if org.dissolved:
            bundle.events.append(EventRecord(org.dissolved, "Dissolved", "dissolved", org.provenance, organisation=org.ref()))
        for pn in prof.get("previous_company_names") or []:
            if isinstance(pn, dict) and iso_date(pn.get("ceased_on")):
                bundle.events.append(EventRecord(iso_date(pn["ceased_on"]), f"Renamed from {clean(pn.get('name'))}",
                                                 "name_change", org.provenance, organisation=org.ref()))
        people = self.people_allowed()
        # persons with significant control: corporate → relationships; individuals → roles (if approved)
        purl = f"{url}/persons-with-significant-control"
        psc = self.request_json(purl, params={"items_per_page": 100}, headers=hdr, allow_404=True) or {}
        for it in psc.get("items") or []:
            if not isinstance(it, dict):
                continue
            kind = clean(it.get("kind"))
            natures = [clean(n) for n in it.get("natures_of_control") or []]
            lo, hi, band = ownership_band(natures)
            if "corporate-entity" in kind or "legal-person" in kind:
                ident = it.get("identification") or {}
                ids: dict[str, str] = {}
                reg_no = clean(ident.get("registration_number"))
                place = clean(ident.get("country_registered") or ident.get("place_registered"))
                if reg_no:
                    ids["company_number"] = reg_no
                    if place.casefold() in ("england", "wales", "england and wales", "scotland", "northern ireland",
                                            "united kingdom", "uk") and _NUM_RE.match(reg_no.zfill(8)):
                        ids["uk_company_number"] = reg_no.zfill(8)
                owner = OrgRef(clean(it.get("name")), ids, self.name, ids.get("uk_company_number", ""),
                               jurisdiction=place, country="")
                payload = {k: it.get(k) for k in ("kind", "name", "natures_of_control", "notified_on", "ceased_on",
                                                  "identification", "links")}
                bundle.relationships.append(RelationshipRecord(
                    owner, org.ref(), "owner", self.provenance(purl), percentage_min=lo, percentage_max=hi,
                    description="; ".join(natures), start=iso_date(it.get("notified_on")),
                    end=iso_date(it.get("ceased_on")), verification=self.verification,
                    source_record=self.source_record(f"{num}:psc:{(it.get('links') or {}).get('self', owner.name)}",
                                                     purl, payload, entity_type="relationship")))
            elif "individual" in kind and people:
                payload = {k: it.get(k) for k in ("kind", "name", "natures_of_control", "notified_on", "ceased_on")}
                ref = clean((it.get("links") or {}).get("self"))
                bundle.roles.append(RoleRecord(
                    clean(it.get("name")), "Person with significant control" + (f" ({band})" if band else ""), "psc",
                    org.ref(), self.provenance(purl), appointed_on=iso_date(it.get("notified_on")),
                    resigned_on=iso_date(it.get("ceased_on")), person_ref=ref,
                    details={"natures_of_control": natures, "ownership_min": lo, "ownership_max": hi},
                    verification=self.verification,
                    source_record=self.source_record(f"{num}:psc:{ref}", purl, payload, entity_type="role",
                                                     personal=True)))
        if officers:
            if people:
                self._officers(bundle, num, hdr)
            else:
                bundle.warnings.append("officers and individual PSCs skipped: connector 'companies_house_people' "
                                       "is not approved")
        if filings > 0:
            furl = f"{url}/filing-history"
            fh = self.request_json(furl, params={"items_per_page": min(100, filings)}, headers=hdr, allow_404=True) or {}
            for it in (fh.get("items") or [])[:filings]:
                if not isinstance(it, dict) or not iso_date(it.get("date")):
                    continue
                desc = clean(it.get("description")).replace("-", " ")
                doc = ((it.get("links") or {}).get("self") or "")
                bundle.events.append(EventRecord(iso_date(it["date"]), f"{clean(it.get('type'))} – {desc}".strip(" –"),
                                                 "filing", self.provenance(furl), description=clean(it.get("category")),
                                                 url=f"{WEB}{doc}" if doc.startswith("/") else "",
                                                 organisation=org.ref()))
        return bundle

    def _officers(self, bundle: OrgBundle, num: str, hdr: dict) -> None:
        ourl = f"{BASE}/company/{num}/officers"
        start = 0
        org = bundle.organisation
        while True:
            data = self.request_json(ourl, params={"items_per_page": 100, "start_index": start}, headers=hdr,
                                     allow_404=True) or {}
            items = data.get("items") or []
            for it in items:
                if not isinstance(it, dict) or not clean(it.get("name")):
                    continue
                role = clean(it.get("officer_role"))
                appts = clean(((it.get("links") or {}).get("officer") or {}).get("appointments"))
                officer_id = appts.split("/")[2] if appts.count("/") >= 3 else ""
                payload = {k: it.get(k) for k in ("name", "officer_role", "appointed_on", "resigned_on", "occupation")}
                payload["officer_id"] = officer_id
                rec = RoleRecord(clean(it["name"]), role.replace("-", " ").title() or "Officer",
                                 OFFICER_ROLE_KIND.get(role, "officer"), org.ref(), self.provenance(ourl),
                                 appointed_on=iso_date(it.get("appointed_on")), resigned_on=iso_date(it.get("resigned_on")),
                                 person_ref=officer_id,
                                 details={"occupation": clean(it.get("occupation"))} if it.get("occupation") else {},
                                 verification=self.verification,
                                 source_record=self.source_record(f"{num}:officer:{officer_id or it['name']}", ourl,
                                                                  payload, entity_type="role", personal=True))
                bundle.roles.append(rec)
                if rec.appointed_on:
                    bundle.events.append(EventRecord(rec.appointed_on, f"{rec.person_name} appointed {rec.role_title}",
                                                     "officer_appointed", rec.provenance, organisation=org.ref(),
                                                     personal_data=True))
                if rec.resigned_on:
                    bundle.events.append(EventRecord(rec.resigned_on, f"{rec.person_name} resigned as {rec.role_title}",
                                                     "officer_resigned", rec.provenance, organisation=org.ref(),
                                                     personal_data=True))
            start += len(items)
            total = int(data.get("total_results") or 0)
            if not items or start >= total or start >= 1000:
                break


def _ch_address(a: Any, typ: str) -> Address | None:
    if not isinstance(a, dict):
        return None
    lines = [clean(a.get("premises")) + (" " if a.get("premises") else "") + clean(a.get("address_line_1")),
             clean(a.get("address_line_2"))]
    ad = Address(typ, [x.strip() for x in lines], city=clean(a.get("locality")), region=clean(a.get("region")),
                 postal_code=clean(a.get("postal_code")), country=clean(a.get("country")))
    return None if ad.is_empty() else ad


def parse_profile(conn: ResearchConnector, prof: dict, url: str) -> OrgRecord:
    num = clean(prof.get("company_number")).upper()
    if not num:
        raise ResearchInputError("Companies House: unexpected company profile response")
    org = OrgRecord(conn.name, num, clean(prof.get("company_name")) or num, conn.provenance(url),
                    jurisdiction="GB", country="GB", verification=conn.verification)
    org.identifiers.update({"uk_company_number": num, "company_number": num})
    org.extra["registry_jurisdiction"] = clean(prof.get("jurisdiction"))
    org.status = clean(prof.get("company_status")).lower()
    org.legal_form = clean(prof.get("type"))
    org.founded = iso_date(prof.get("date_of_creation"))
    org.dissolved = iso_date(prof.get("date_of_cessation"))
    org.aliases = [clean(p.get("name")) for p in prof.get("previous_company_names") or [] if isinstance(p, dict)
                   and p.get("name")]
    for code in prof.get("sic_codes") or []:
        org.industry_codes.append(IndustryCode("uk_sic", clean(code)))
    a = _ch_address(prof.get("registered_office_address"), "registered")
    if a:
        org.addresses.append(a)
    org.org_type = "company"
    org.extra.update({"web_url": f"{WEB}/company/{num}", "has_charges": prof.get("has_charges"),
                      "has_insolvency_history": prof.get("has_insolvency_history"),
                      "accounts_next_due": (prof.get("accounts") or {}).get("next_due"),
                      "confirmation_statement_next_due": (prof.get("confirmation_statement") or {}).get("next_due")})
    org.source_record = conn.source_record(num, url, prof)
    return org

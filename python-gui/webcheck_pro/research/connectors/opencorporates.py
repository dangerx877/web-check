"""OpenCorporates API v0.4 – companies from 140+ official company registers.

Docs: https://api.opencorporates.com/documentation/API-Reference

* ``GET /v0.4/companies/search?q=…&jurisdiction_code=…&page=…&per_page=…``
* ``GET /v0.4/companies/{jurisdiction_code}/{company_number}`` (includes officers when published)

An API token is required (free for qualifying public-benefit/journalistic use, paid plans otherwise):
https://opencorporates.com/api_accounts/new. Data is ODbL licensed – attribution "from OpenCorporates"
with a link is mandatory; share-alike applies to derived databases.
"""

from __future__ import annotations

import re
from typing import Any

from ...platform.connectors import CredentialField
from ..records import Address, EventRecord, IndustryCode, OrgBundle, OrgRecord, RoleRecord, dedupe
from .._util import clean, iso_date
from .base import ResearchConnector, ResearchInputError

BASE = "https://api.opencorporates.com/v0.4"
_JUR_RE = re.compile(r"^[a-z]{2}(?:_[a-z]{2})?$")
_NUM_RE = re.compile(r"^[A-Za-z0-9._\- ]{1,40}$")

POSITION_KIND = {"director": "director", "secretary": "secretary", "agent": "officer", "president": "officer",
                 "ceo": "officer", "treasurer": "officer"}


class OpenCorporatesConnector(ResearchConnector):
    name = "opencorporates"
    label = "OpenCorporates"
    description = "Aggregated company register data (140+ jurisdictions): status, addresses, industry codes, officers."
    homepage = "https://opencorporates.com/"
    docs_url = "https://api.opencorporates.com/documentation/API-Reference"
    credential_fields = [CredentialField("api_token", "API token", secret=True, required=True,
                                         help="Request an API account at opencorporates.com/api_accounts/new")]
    terms_note = ("API token required (free for public-benefit use, otherwise paid). Data licensed ODbL: "
                  "attribute 'from OpenCorporates' with a link; share-alike for derived databases.")
    rate_limit = 1.0
    cache_ttl = 24 * 3600
    data_types = ["company", "officer"]
    reliability = 0.8
    capabilities = ("search_organisations", "fetch_organisation")
    people_connector = "opencorporates_people"
    attribution = "from OpenCorporates (https://opencorporates.com)"
    license = "ODbL-1.0"

    def _params(self, **kw: Any) -> dict[str, Any]:
        return {**kw, "api_token": self.credential("api_token") or ""}

    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        jur = (jurisdiction or "").lower().replace("-", "_")
        if not jur and country:
            jur = country.lower()[:2]
            if state:
                jur = f"{jur}_{state.lower()[:2]}"
        if jur and not _JUR_RE.match(jur):
            raise ResearchInputError(f"invalid OpenCorporates jurisdiction code {jurisdiction!r} (e.g. 'gb', 'us_de')")
        recs: list[OrgRecord] = []
        total = None
        page = 1
        while len(recs) < limit and page <= 10:
            per = min(100, max(1, limit))
            data = self.request_json(f"{BASE}/companies/search", params=self._params(
                q=q, jurisdiction_code=jur or None, per_page=per, page=page,
                registered_address=city or None)) or {}
            res = data.get("results") or {}
            total = res.get("total_count", total)
            items = res.get("companies") or []
            for it in items:
                c = (it or {}).get("company") if isinstance(it, dict) else None
                if isinstance(c, dict):
                    recs.append(self.parse_company(c, f"{BASE}/companies/search"))
            if page >= int(res.get("total_pages") or 1) or not items:
                break
            page += 1
        return recs[:limit], total

    def parse_company(self, c: dict, url: str) -> OrgRecord:
        jur = clean(c.get("jurisdiction_code")).lower()
        num = clean(c.get("company_number"))
        sid = f"{jur}/{num}"
        rec_url = f"{BASE}/companies/{sid}"
        org = OrgRecord(self.name, sid, clean(c.get("name")) or sid, self.provenance(rec_url),
                        jurisdiction=jur, country=jur[:2].upper(), verification=self.verification)
        org.identifiers["company_number"] = num
        if c.get("opencorporates_url"):
            org.identifiers["opencorporates_url"] = clean(c["opencorporates_url"])
        if jur == "gb" and num:
            org.identifiers["uk_company_number"] = num.zfill(8) if num.isdigit() else num
        org.founded = iso_date(c.get("incorporation_date"))
        org.dissolved = iso_date(c.get("dissolution_date"))
        org.status = clean(c.get("current_status")).lower() or ("inactive" if c.get("inactive") else "")
        org.legal_form = clean(c.get("company_type"))
        org.aliases = dedupe(clean((p or {}).get("company_name")) for p in c.get("previous_names") or []
                             if isinstance(p, dict))
        ra = c.get("registered_address")
        if isinstance(ra, dict):
            a = Address("registered", [clean(ra.get("street_address"))], city=clean(ra.get("locality")),
                        region=clean(ra.get("region")), postal_code=clean(ra.get("postal_code")),
                        country=clean(ra.get("country")))
            if not a.is_empty():
                org.addresses.append(a)
        elif c.get("registered_address_in_full"):
            org.addresses.append(Address("registered", [clean(c["registered_address_in_full"])]))
        for ic in c.get("industry_codes") or []:
            code = (ic or {}).get("industry_code") if isinstance(ic, dict) else None
            if isinstance(code, dict):
                scheme = clean(code.get("code_scheme_id")) or "industry"
                scheme = "nace" if "nace" in scheme else "naics" if "naics" in scheme else "sic" if "sic" in scheme else scheme
                org.industry_codes.append(IndustryCode(scheme, clean(code.get("code")), clean(code.get("description"))))
        org.org_type = "company"
        org.extra = {k: c.get(k) for k in ("registry_url", "branch", "branch_status", "retrieved_at", "source")
                     if c.get(k)}
        payload = {k: v for k, v in c.items() if k != "officers"}
        org.source_record = self.source_record(sid, rec_url, payload)
        return org

    def fetch_organisation(self, source_id: str, **_: Any) -> OrgBundle:
        self.ensure_ready()
        jur, _, num = clean(source_id).partition("/")
        jur = jur.lower()
        if not _JUR_RE.match(jur) or not _NUM_RE.match(num):
            raise ResearchInputError("OpenCorporates id must be '<jurisdiction_code>/<company_number>'")
        url = f"{BASE}/companies/{jur}/{num}"
        data = self.request_json(url, params=self._params(), what=f"company {jur}/{num}") or {}
        c = ((data.get("results") or {}).get("company")) or {}
        org = self.parse_company(c, url)
        bundle = OrgBundle(org)
        if org.founded:
            bundle.events.append(EventRecord(org.founded, "Incorporated", "founded", org.provenance, organisation=org.ref()))
        if org.dissolved:
            bundle.events.append(EventRecord(org.dissolved, "Dissolved", "dissolved", org.provenance, organisation=org.ref()))
        officers = c.get("officers") or []
        if officers and not self.people_allowed():
            bundle.warnings.append("officers skipped: connector 'opencorporates_people' is not approved")
            return bundle
        for it in officers:
            o = (it or {}).get("officer") if isinstance(it, dict) else None
            if not isinstance(o, dict) or not clean(o.get("name")):
                continue
            pos = clean(o.get("position"))
            payload = {k: o.get(k) for k in ("id", "name", "position", "start_date", "end_date", "occupation",
                                             "opencorporates_url", "inactive")}
            bundle.roles.append(RoleRecord(
                clean(o["name"]), pos.title() or "Officer", POSITION_KIND.get(pos.lower(), "officer"), org.ref(),
                self.provenance(url), appointed_on=iso_date(o.get("start_date")), resigned_on=iso_date(o.get("end_date")),
                person_ref=str(o.get("id") or ""), details={"occupation": clean(o.get("occupation"))}
                if o.get("occupation") else {}, verification=self.verification,
                source_record=self.source_record(f"{jur}/{num}:officer:{o.get('id') or o['name']}", url, payload,
                                                 entity_type="role", personal=True)))
        return bundle

"""SEC EDGAR (U.S. Securities and Exchange Commission) – public company filings.

Endpoints (https://www.sec.gov/search-filings/edgar-application-programming-interfaces):

* ``https://www.sec.gov/files/company_tickers.json`` – CIK / ticker / name of listed companies
* ``https://efts.sec.gov/LATEST/search-index?q=…`` – EDGAR full-text search (filings since 2001)
* ``https://data.sec.gov/submissions/CIK##########.json`` – entity metadata + filing index
* ``https://data.sec.gov/api/xbrl/companyfacts/CIK##########.json`` – XBRL financial facts (optional)
* ``https://www.sec.gov/Archives/edgar/data/<cik>/<accession>/<doc>.xml`` – Form 3/4/5 ownership XML
  (reporting owners = officers, directors, 10 % owners: people in published roles → ``sec_edgar_people``)

The SEC's fair-access policy requires a descriptive ``User-Agent`` with contact details
(e.g. ``"Acme Research ops@acme.example"``) and at most 10 requests/second. This connector refuses to
run until ``[connectors.sec_edgar] user_agent`` is configured.
"""

from __future__ import annotations

import datetime as _dt
import re
from typing import Any

from ...platform.connectors import ConnectorNotReady
from ..records import (Address, EventRecord, IndustryCode, OrgBundle, OrgRecord, OrgRef, RoleRecord, dedupe)
from .._util import clean, iso_date, norm_name, safe_xml, xml_text
from .base import ResearchConnector, ResearchError, ResearchInputError

TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
FTS_URL = "https://efts.sec.gov/LATEST/search-index"
SUBMISSIONS_URL = "https://data.sec.gov/submissions/CIK{cik}.json"
FACTS_URL = "https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json"
ARCHIVE_URL = "https://www.sec.gov/Archives/edgar/data/{cik}/{acc}/{doc}"
FILING_INDEX_URL = "https://www.sec.gov/cgi-bin/browse-edgar?action=getcompany&CIK={cik}"

_UA_RE = re.compile(r"\S+@\S+\.\S+|https?://\S+")
_CIK_RE = re.compile(r"^\d{1,10}$")
_DISPLAY_RE = re.compile(r"^(?P<name>.*?)\s*(?:\((?P<tickers>[A-Z0-9.,\- ]+)\))?\s*\(CIK (?P<cik>\d{1,10})\)\s*$")

FINANCIAL_CONCEPTS = (("us-gaap", "Revenues"), ("us-gaap", "RevenueFromContractWithCustomerExcludingAssessedTax"),
                      ("us-gaap", "NetIncomeLoss"), ("us-gaap", "Assets"), ("us-gaap", "Liabilities"),
                      ("dei", "EntityCommonStockSharesOutstanding"), ("dei", "EntityPublicFloat"))


def pad_cik(cik: Any) -> str:
    s = str(cik or "").strip().upper().removeprefix("CIK")
    if not _CIK_RE.match(s):
        raise ResearchInputError(f"invalid SEC CIK {cik!r}")
    return s.zfill(10)


class SecEdgarConnector(ResearchConnector):
    name = "sec_edgar"
    label = "SEC EDGAR"
    description = "U.S. public company registrations, filings, SIC industry, business addresses and insiders."
    homepage = "https://www.sec.gov/edgar/search/"
    docs_url = "https://www.sec.gov/search-filings/edgar-application-programming-interfaces"
    terms_note = ("Free, no key. SEC fair-access policy: declare a User-Agent with company name and contact "
                  "e-mail ([connectors.sec_edgar] user_agent) and stay below 10 requests/second.")
    rate_limit = 5.0
    cache_ttl = 6 * 3600
    data_types = ["company", "filing", "financials"]
    reliability = 0.95
    authoritative = True
    capabilities = ("search_organisations", "fetch_organisation")
    people_connector = "sec_edgar_people"
    attribution = "U.S. Securities and Exchange Commission (EDGAR)"
    license = "U.S. government work (public domain)"
    jurisdictions = ("us", "*")

    # -------------------------------------------------------------- config --
    @property
    def user_agent(self) -> str:
        return clean(self.options.get("user_agent", ""), 300)

    def missing_configuration(self) -> list[str]:
        missing = super().missing_configuration()
        if not _UA_RE.search(self.user_agent):
            missing.append("user_agent (company name + contact e-mail, required by the SEC)")
        return missing

    def _headers(self) -> dict[str, str]:
        ua = self.user_agent
        if not _UA_RE.search(ua):     # belt and braces – ensure_ready() already refuses
            raise ResearchError("SEC EDGAR: configure [connectors.sec_edgar] user_agent with contact details")
        return {"User-Agent": ua}

    # -------------------------------------------------------------- search --
    def search_organisations(self, query: str, *, jurisdiction: str | None = None, country: str | None = None,
                             state: str | None = None, city: str | None = None,
                             limit: int = 20) -> tuple[list[OrgRecord], int | None]:
        self.ensure_ready()
        q = clean(query, 200)
        if not q:
            raise ResearchInputError("query is required")
        hdr = self._headers()
        results: dict[str, OrgRecord] = {}
        if _CIK_RE.match(q):
            cik = pad_cik(q)
            results[cik] = self._summary_record(cik, q, url=SUBMISSIONS_URL.format(cik=cik), payload={"cik": cik})
        # 1) listed companies by name / ticker
        tickers = self.request_json(TICKERS_URL, headers=hdr) or {}
        nq = norm_name(q)
        tokens = nq.split()
        for row in (tickers.values() if isinstance(tickers, dict) else tickers):
            if not isinstance(row, dict):
                continue
            title = clean(row.get("title"))
            ticker = clean(row.get("ticker")).upper()
            nt = norm_name(title)
            try:
                row_cik = pad_cik(row.get("cik_str"))
            except ResearchInputError:
                continue
            if row_cik in results and results[row_cik].name == q:     # CIK query: use the registered name
                results[row_cik].name = title or results[row_cik].name
                results[row_cik].identifiers["ticker"] = ticker
                continue
            if ticker == q.upper() or (tokens and all(t in nt.split() for t in tokens)) or nq == nt:
                cik = row_cik
                if cik not in results:
                    rec = self._summary_record(cik, title, url=SUBMISSIONS_URL.format(cik=cik), payload=row)
                    rec.identifiers["ticker"] = ticker
                    results[cik] = rec
            if len(results) >= limit:
                break
        # 2) EDGAR full-text search for entities (covers unlisted filers) – filtered by state if given
        if len(results) < limit:
            params: dict[str, Any] = {"q": f'"{q}"' if " " in q else q}
            if state:
                params["locationCodes"] = state.upper()
            data = self.request_json(FTS_URL, params=params, headers=hdr) or {}
            for hit in ((data.get("hits") or {}).get("hits") or [])[:200]:
                src = hit.get("_source") or {}
                names = src.get("display_names") or []
                ciks = src.get("ciks") or []
                locs = src.get("biz_locations") or []
                for i, cik_raw in enumerate(ciks):
                    try:
                        cik = pad_cik(cik_raw)
                    except ResearchInputError:
                        continue
                    if cik in results:
                        continue
                    disp = names[i] if i < len(names) else ""
                    m = _DISPLAY_RE.match(disp or "")
                    nm = clean(m.group("name")) if m else clean(disp)
                    if not nm or (tokens and not all(t in norm_name(nm).split() for t in tokens)):
                        continue
                    rec = self._summary_record(cik, nm, url=SUBMISSIONS_URL.format(cik=cik),
                                               payload={"cik": cik, "display_name": disp,
                                                        "biz_location": locs[i] if i < len(locs) else ""})
                    if m and m.group("tickers"):
                        rec.identifiers["ticker"] = m.group("tickers").split(",")[0].strip()
                    loc = locs[i] if i < len(locs) else ""
                    if loc:
                        c, _, s = loc.rpartition(",")
                        rec.addresses.append(Address("business", [], city=clean(c), region=clean(s), country="US"))
                    results[cik] = rec
                    if len(results) >= limit:
                        break
                if len(results) >= limit:
                    break
        recs = list(results.values())
        if state:
            recs = [r for r in recs if not r.addresses or any(a.region.upper() == state.upper() for a in r.addresses)]
        if city:
            recs = [r for r in recs if not r.addresses or any(norm_name(a.city) == norm_name(city) for a in r.addresses)]
        return recs[:limit], None

    def _summary_record(self, cik: str, name: str, *, url: str, payload: Any) -> OrgRecord:
        return OrgRecord(self.name, cik, clean(name) or f"CIK {cik}", self.provenance(url),
                         identifiers={"cik": cik}, country="US", verification=self.verification,
                         source_record=self.source_record(cik, url, payload, entity_type="listing"))

    # --------------------------------------------------------------- fetch --
    def fetch_organisation(self, source_id: str, *, include_financials: bool = False, insider_filings: int | None = None,
                           **_: Any) -> OrgBundle:
        self.ensure_ready()
        cik = pad_cik(source_id)
        hdr = self._headers()
        url = SUBMISSIONS_URL.format(cik=cik)
        data = self.request_json(url, headers=hdr, what=f"CIK {cik}")
        bundle = parse_submissions(self, data, url)
        if include_financials:
            furl = FACTS_URL.format(cik=cik)
            facts = self.request_json(furl, headers=hdr, allow_404=True)
            if facts:
                bundle.organisation.extra["financials"] = summarize_company_facts(facts)
        n_ins = int(insider_filings if insider_filings is not None else self.options.get("insider_filings", 10))
        if n_ins > 0:
            if self.people_allowed():
                self._insiders(bundle, data, cik, hdr, n_ins)
            else:
                bundle.warnings.append("insider (Form 3/4/5 reporting owner) roles skipped: connector "
                                       "'sec_edgar_people' is not approved")
        return bundle

    def _insiders(self, bundle: OrgBundle, data: dict, cik: str, hdr: dict, limit: int) -> None:
        recent = ((data.get("filings") or {}).get("recent") or {})
        forms = recent.get("form") or []
        seen: set[str] = set()
        count = 0
        for i, form in enumerate(forms):
            if form not in ("3", "4", "5", "3/A", "4/A", "5/A"):
                continue
            if count >= limit:
                break
            acc = (recent.get("accessionNumber") or [""])[i] if i < len(recent.get("accessionNumber") or []) else ""
            doc = (recent.get("primaryDocument") or [""])[i] if i < len(recent.get("primaryDocument") or []) else ""
            if not acc or not doc:
                continue
            doc = doc.rsplit("/", 1)[-1]          # "xslF345X05/wf-form4.xml" → raw XML document
            if not doc.lower().endswith(".xml"):
                continue
            count += 1
            xurl = ARCHIVE_URL.format(cik=int(cik), acc=acc.replace("-", ""), doc=doc)
            try:
                resp = self.get_raw(xurl, headers=hdr, allow_404=True)
            except ResearchError as e:
                bundle.warnings.append(f"Form {form} {acc}: {e}")
                continue
            if resp is None:
                continue
            for role in parse_ownership_xml(self, resp.content, xurl, bundle.organisation):
                key = f"{role.person_ref}|{role.role_title}"
                if key in seen:
                    continue
                seen.add(key)
                bundle.roles.append(role)


def parse_submissions(conn: ResearchConnector, data: dict, url: str) -> OrgBundle:
    if not isinstance(data, dict) or not data.get("cik"):
        raise ResearchError("SEC EDGAR: unexpected submissions response")
    cik = pad_cik(data["cik"])
    prov = conn.provenance(url)
    org = OrgRecord(conn.name, cik, clean(data.get("name")) or f"CIK {cik}", prov, country="US",
                    verification=conn.verification)
    org.identifiers["cik"] = cik
    tickers = [clean(t) for t in data.get("tickers") or [] if t]
    if tickers:
        org.identifiers["ticker"] = tickers[0]
    if clean(data.get("ein")) and clean(data.get("ein")) not in ("000000000",):
        org.identifiers["ein"] = clean(data["ein"])
    org.aliases = dedupe(clean(fn.get("name")) for fn in data.get("formerNames") or [] if isinstance(fn, dict))
    inc = clean(data.get("stateOfIncorporation"))
    if inc:
        org.jurisdiction = f"US-{inc}" if len(inc) == 2 else inc
    org.legal_form = clean(data.get("entityType"))
    if clean(data.get("sic")):
        org.industry_codes.append(IndustryCode("sic", clean(data["sic"]), clean(data.get("sicDescription"))))
    addrs = data.get("addresses") or {}
    for key, typ in (("business", "business"), ("mailing", "mailing")):
        a = addrs.get(key) or {}
        if not isinstance(a, dict):
            continue
        ad = Address(typ, [a.get("street1") or "", a.get("street2") or ""], city=clean(a.get("city")),
                     region=clean(a.get("stateOrCountry")), postal_code=clean(a.get("zipCode")),
                     country="US" if a.get("isForeignLocation") in (0, None, False) else clean(
                         a.get("stateOrCountryDescription")))
        if not ad.is_empty():
            org.addresses.append(ad)
    if clean(data.get("phone")):
        org.phones.append(clean(data["phone"]))       # company's business phone from its filings
    if clean(data.get("website")):
        org.websites.append(clean(data["website"]))
    org.extra.update({k: data.get(k) for k in ("exchanges", "fiscalYearEnd", "category") if data.get(k)})
    org.description = clean(data.get("sicDescription"))
    org.org_type = "company"
    payload = {k: v for k, v in data.items() if k != "filings"}
    payload["filings_recent_count"] = len(((data.get("filings") or {}).get("recent") or {}).get("form") or [])
    org.source_record = conn.source_record(cik, url, payload)
    bundle = OrgBundle(org)
    # former names → events
    for fn in data.get("formerNames") or []:
        if isinstance(fn, dict) and iso_date(fn.get("to")):
            bundle.events.append(EventRecord(iso_date(fn.get("to")), f"Renamed from {clean(fn.get('name'))}",
                                             "name_change", prov, organisation=org.ref()))
    recent = ((data.get("filings") or {}).get("recent") or {})
    forms = recent.get("form") or []
    for i, form in enumerate(forms[:200]):
        def col(name: str) -> str:
            vals = recent.get(name) or []
            return clean(vals[i]) if i < len(vals) else ""
        date = iso_date(col("filingDate"))
        if not date:
            continue
        acc = col("accessionNumber")
        doc = col("primaryDocument")
        furl = ARCHIVE_URL.format(cik=int(cik), acc=acc.replace("-", ""), doc=doc) if acc and doc else ""
        bundle.events.append(EventRecord(date, f"Form {form} filed", "filing", prov,
                                         description=col("primaryDocDescription") or form, url=furl,
                                         organisation=org.ref()))
    return bundle


def parse_ownership_xml(conn: ResearchConnector, content: bytes, url: str, org: OrgRecord | None) -> list[RoleRecord]:
    """Reporting owners of a Form 3/4/5 – name + relationship only (owner addresses are dropped)."""
    try:
        root = safe_xml(content)
    except Exception:  # noqa: BLE001 - malformed/hostile XML
        return []
    if root.tag != "ownershipDocument":
        return []
    period = iso_date(xml_text(root, "periodOfReport"))
    issuer = root.find("issuer")
    issuer_ref = OrgRef(xml_text(issuer, "issuerName") or (org.name if org else ""),
                        {"cik": pad_cik(xml_text(issuer, "issuerCik"))} if xml_text(issuer, "issuerCik") else {},
                        conn.name)
    out: list[RoleRecord] = []
    for ro in root.findall("reportingOwner"):
        name = xml_text(ro, "reportingOwnerId/rptOwnerName")
        ocik = xml_text(ro, "reportingOwnerId/rptOwnerCik")
        rel = ro.find("reportingOwnerRelationship")
        if not name or rel is None:
            continue

        def flag(tag: str) -> bool:
            return xml_text(rel, tag).lower() in ("1", "true")
        titles = []
        if flag("isDirector"):
            titles.append(("director", "Director"))
        if flag("isOfficer"):
            titles.append(("officer", xml_text(rel, "officerTitle") or "Officer"))
        if flag("isTenPercentOwner"):
            titles.append(("reporting_owner", "10% owner"))
        if flag("isOther"):
            titles.append(("reporting_owner", xml_text(rel, "otherText") or "Other reporting person"))
        payload = {"form": xml_text(root, "documentType"), "periodOfReport": period,
                   "rptOwnerName": name, "rptOwnerCik": ocik,
                   "relationship": {c.tag: (c.text or "").strip() for c in rel}}
        sr = conn.source_record(f"{ocik or name}@{url.rsplit('/', 2)[-2]}", url, payload, entity_type="role",
                                personal=True)
        for kind, title in titles:
            out.append(RoleRecord(name, title, kind, issuer_ref, conn.provenance(url), person_ref=ocik,
                                  details={"form": payload["form"], "period_of_report": period},
                                  appointed_on="", verification=conn.verification, source_record=sr))
    return out


ANNUAL_FORMS = frozenset(("10-K", "10-K/A", "10-KT", "10-KT/A", "20-F", "20-F/A", "40-F", "40-F/A"))


def _days(start: str, end: str) -> int | None:
    try:
        return (_dt.date.fromisoformat(end[:10]) - _dt.date.fromisoformat(start[:10])).days
    except (TypeError, ValueError):
        return None


def summarize_company_facts(facts: dict) -> dict[str, Any]:
    """Latest *annual* value per selected XBRL concept (``companyfacts`` API).

    A 10-K reports the current and the prior fiscal years, and quarterly (10-Q) values cover 3 or 9 months, so
    "the latest value" is only meaningful with filters: us-gaap facts must come from an annual form, and
    duration facts (income statement: ``start`` present) must span a fiscal year (~52/53 weeks). The most
    recent period end wins, then the most recent filing (restatements). ``dei`` cover-page facts (shares
    outstanding, public float) are point-in-time values and are taken from any form.
    """
    out: dict[str, Any] = {}
    allf = facts.get("facts") if isinstance(facts, dict) else None
    if not isinstance(allf, dict):
        return out
    for ns, concept in FINANCIAL_CONCEPTS:
        c = (allf.get(ns) or {}).get(concept) if isinstance(allf.get(ns), dict) else None
        if not isinstance(c, dict) or not isinstance(c.get("units"), dict):
            continue
        for unit, vals in c["units"].items():
            best = None
            for v in vals if isinstance(vals, list) else []:
                if not isinstance(v, dict) or "val" not in v or not isinstance(v.get("end"), str):
                    continue
                if ns != "dei":
                    if v.get("form") not in ANNUAL_FORMS:
                        continue
                    if v.get("start"):
                        d = _days(str(v["start"]), v["end"])
                        if d is None or not 350 <= d <= 380:
                            continue      # quarter / nine months / transition period
                key = (v["end"], str(v.get("filed", "")))
                if best is None or key > (best["end"], str(best.get("filed", ""))):
                    best = v
            if best:
                out[concept] = {"value": best["val"], "unit": unit, "start": best.get("start"), "end": best.get("end"),
                                "form": best.get("form"), "filed": best.get("filed"), "fy": best.get("fy"),
                                "fp": best.get("fp"), "accession": best.get("accn"),
                                "label": c.get("label") or concept}
                break
    return out


__all__ = ["SecEdgarConnector", "parse_submissions", "parse_ownership_xml", "summarize_company_facts", "pad_cik",
           "ConnectorNotReady"]

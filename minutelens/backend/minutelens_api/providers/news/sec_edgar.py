"""SEC EDGAR filings adapter (no API key; free).

Sources (official, see docs/providers-news.md):
* Company submissions JSON: https://data.sec.gov/submissions/CIK##########.json  (symbol mode)
* Ticker -> CIK map:        https://www.sec.gov/files/company_tickers.json
* Latest filings Atom feed: https://www.sec.gov/cgi-bin/browse-edgar?action=getcurrent&output=atom  (feed mode)

SEC fair-access policy: declare a User-Agent with a company/app name and a contact e-mail, and stay under 10 requests
per second. The User-Agent comes from env MINUTELENS_SEC_USER_AGENT (e.g. "MinuteLens ops@example.org"); the adapter
is not configured without it. We self-limit to 5 req/s.

Time: `acceptanceDateTime` in the submissions JSON is true UTC ("...Z"). This was verified live on 2026-12-28 against
the filing index page, which shows the same instant in US Eastern. Index-page-style times without an offset are
treated as America/New_York. The Atom feed's <updated> carries an explicit offset and is used as given.
"""
from __future__ import annotations

import datetime as dt
import os
import re
import xml.etree.ElementTree as ET

import defusedxml.ElementTree as DET
from defusedxml import DefusedXmlException

import httpx

from ..base import NewsKind, ProviderError, RawStory, Stamp
from . import _http
from .common import EASTERN, UTC, parse_stamp
from .text import clean_headline, clean_summary, validate_url

ENV_USER_AGENT = "MINUTELENS_SEC_USER_AGENT"
_UA_OK = re.compile(r"^[\x20-\x7e]{3,200}$")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

# 8-K item codes (Form 8-K General Instructions). 2.02 = Results of Operations and Financial Condition.
_8K_ITEMS = {
    "1.01": "Material Definitive Agreement", "1.02": "Termination of a Material Agreement", "1.03": "Bankruptcy",
    "1.05": "Cybersecurity Incident", "2.01": "Acquisition or Disposition of Assets",
    "2.02": "Results of Operations", "2.05": "Exit or Disposal Costs", "2.06": "Material Impairments",
    "3.01": "Delisting Notice", "4.02": "Non-Reliance on Prior Financials", "5.02": "Officer/Director Change",
    "5.07": "Shareholder Vote Results", "7.01": "Regulation FD Disclosure", "8.01": "Other Events",
    "9.01": "Financial Statements and Exhibits",
}
_FORM_KIND: dict[str, NewsKind] = {"10-Q": "filing", "10-K": "filing", "20-F": "filing", "6-K": "filing"}
_DEFAULT_FORMS = frozenset({"8-K", "8-K/A", "10-Q", "10-Q/A", "10-K", "10-K/A", "6-K", "20-F", "S-1", "S-4",
                            "SC 13D", "SC 13G", "SC TO-T", "DEF 14A", "424B4", "SCHEDULE 13D", "SCHEDULE 13G"})


def parse_acceptance(value: object) -> Stamp | None:
    """EDGAR acceptance time -> UTC Stamp.

    The submissions JSON writes acceptanceDateTime as true UTC with a trailing 'Z'. This was verified live on
    2026-12-28: MSFT accession 0001193125-26-492053 has "2026-12-09T21:11:18.000Z" in the JSON, and its filing index
    page shows "Accepted 2026-12-09 16:11:18", which is US Eastern (EST, UTC-5).
    Values without an offset (index-page style "2026-12-09 16:11:18") are Eastern wall time.
    EDGAR always writes ".000", so the true precision is seconds.
    """
    if not isinstance(value, str):
        return None
    s = parse_stamp(value.strip(), naive_zone=EASTERN)
    if s and s.precision == "millisecond" and s.utc.microsecond == 0:
        s = Stamp(s.utc, "second")
    return s


def _cik10(cik: object) -> str | None:
    s = str(cik).strip() if cik is not None else ""
    return s.zfill(10) if s.isdigit() and 0 < len(s) <= 10 else None


def _kind_for(form: str, items: str) -> NewsKind:
    if form.startswith("8-K") and "2.02" in items.split(","):
        return "earnings"
    return _FORM_KIND.get(form, "filing")


class SecEdgarNews(_http.DropCounter):
    name = "sec_edgar"
    hosts = ("data.sec.gov", "www.sec.gov")
    kinds: tuple[NewsKind, ...] = ("filing", "earnings")
    searchable = False            # symbol/CIK mode or the latest-filings feed; no keyword search in this adapter
    search_mode = "symbol"          # symbol/CIK; falls back to the latest-filings feed with no symbols

    TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
    SUBMISSIONS_URL = "https://data.sec.gov/submissions/CIK{cik}.json"
    CURRENT_URL = "https://www.sec.gov/cgi-bin/browse-edgar"

    def __init__(self, env: dict[str, str] | None = None, forms: frozenset[str] = _DEFAULT_FORMS) -> None:
        self._env = env if env is not None else os.environ
        self.forms = forms
        self._gate = _http.RateGate(0.2)
        self._ticker_map: dict[str, tuple[str, str]] | None = None   # TICKER -> (cik10, title)
        self._ticker_map_at: dt.datetime | None = None

    # --- configuration ------------------------------------------------------------------------------------------
    def user_agent(self) -> str | None:
        ua = (self._env.get(ENV_USER_AGENT) or "").strip()
        return ua if _UA_OK.match(ua) and _EMAIL.search(ua) else None

    def configured(self) -> bool:
        return self.user_agent() is not None

    def _headers(self) -> dict[str, str]:
        ua = self.user_agent()
        if ua is None:
            raise ProviderError("provider_not_configured",
                                f"set {ENV_USER_AGENT} to '<app name> <contact e-mail>' (SEC fair-access policy)",
                                provider=self.name)
        return {"User-Agent": ua, "Accept-Encoding": "gzip, deflate"}

    async def _get_json(self, client: httpx.AsyncClient, url: str, params=None):
        await self._gate.wait()
        return await _http.get_json(client, url, provider=self.name, allowed_hosts=self.hosts, params=params,
                                    headers=self._headers())

    # --- ticker map -----------------------------------------------------------------------------------------------
    async def ticker_map(self, client: httpx.AsyncClient) -> dict[str, tuple[str, str]]:
        now = dt.datetime.now(UTC)
        if self._ticker_map is None or self._ticker_map_at is None or now - self._ticker_map_at > dt.timedelta(hours=12):
            data = await self._get_json(client, self.TICKERS_URL)
            if not isinstance(data, dict):
                raise ProviderError("provider_unavailable", "unexpected company_tickers.json shape", provider=self.name)
            m: dict[str, tuple[str, str]] = {}
            for row in data.values():
                if not isinstance(row, dict):
                    continue
                t, c = str(row.get("ticker", "")).upper().strip(), _cik10(row.get("cik_str"))
                if t and c and t not in m:
                    m[t] = (c, clean_headline(row.get("title", "")))
            self._ticker_map, self._ticker_map_at = m, now
        return self._ticker_map

    # --- fetch ------------------------------------------------------------------------------------------------------
    async def fetch(self, client: httpx.AsyncClient, *, q: str | None, symbols: list[str], start: dt.datetime,
                    end: dt.datetime, limit: int) -> list[RawStory]:
        self._reset_drops()
        self._headers()   # raises provider_not_configured early
        limit = max(1, min(int(limit), 500))
        if not symbols:
            return await self.fetch_current(client, start=start, end=end, limit=limit)
        tmap = await self.ticker_map(client)
        out: list[RawStory] = []
        for sym in symbols[:25]:
            key = sym.split(":")[-1].upper().replace("-", ".")
            hit = tmap.get(key) or tmap.get(key.replace(".", "-"))
            if not hit:
                continue                       # not an SEC registrant we can map; not an error
            out.extend(await self.fetch_cik(client, hit[0], start=start, end=end, limit=limit))
        out.sort(key=lambda s: s.published_at.utc, reverse=True)
        return out[:limit]

    async def fetch_cik(self, client: httpx.AsyncClient, cik10: str, *, start: dt.datetime, end: dt.datetime,
                        limit: int) -> list[RawStory]:
        data = await self._get_json(client, self.SUBMISSIONS_URL.format(cik=cik10))
        return self.parse_submissions(data, start=start, end=end, limit=limit)

    def parse_submissions(self, data: object, *, start: dt.datetime, end: dt.datetime, limit: int) -> list[RawStory]:
        if not isinstance(data, dict):
            raise ProviderError("provider_unavailable", "unexpected submissions shape", provider=self.name)
        cik10 = _cik10(data.get("cik"))
        company = clean_headline(data.get("name") or "")
        tickers = [str(t).upper() for t in (data.get("tickers") or []) if isinstance(t, str)][:10]
        recent = ((data.get("filings") or {}).get("recent")) or {}
        cols = ("accessionNumber", "form", "acceptanceDateTime", "filingDate", "items", "primaryDocument",
                "primaryDocDescription")
        arrays = {c: recent.get(c) or [] for c in cols}
        n = len(arrays["accessionNumber"])
        out: list[RawStory] = []
        for i in range(n):
            row = {c: (arrays[c][i] if i < len(arrays[c]) else None) for c in cols}
            form = str(row["form"] or "").strip().upper()
            if self.forms and form not in self.forms:
                continue
            acc = str(row["accessionNumber"] or "")
            if not re.fullmatch(r"\d{10}-\d{2}-\d{6}", acc) or not cik10:
                self._drop("invalid_accession")
                continue
            stamp = parse_acceptance(row["acceptanceDateTime"]) or parse_stamp(row["filingDate"])
            if stamp is None:
                self._drop("invalid_time")
                continue
            if not (start <= stamp.utc < end or
                                     (stamp.precision == "day" and start.date() <= stamp.utc.date() <= end.date())):
                continue
            items = str(row["items"] or "")
            doc = str(row["primaryDocument"] or "")
            folder = f"https://www.sec.gov/Archives/edgar/data/{int(cik10)}/{acc.replace('-', '')}/"
            url = validate_url(folder + doc) if re.fullmatch(r"[A-Za-z0-9._-]{1,200}", doc) else None
            url = url or validate_url(folder + acc + "-index.htm")
            if not url:
                self._drop("invalid_url")
                continue
            out.append(self._story(company, form, items, acc, cik10, tickers, stamp, url,
                                   desc=row["primaryDocDescription"]))
        out.sort(key=lambda s: s.published_at.utc, reverse=True)
        return out[:limit]

    def _story(self, company: str, form: str, items: str, acc: str, cik10: str, tickers: list[str], stamp: Stamp,
               url: str, desc: object = None) -> RawStory:
        item_names = [f"Item {c} {_8K_ITEMS[c]}" for c in items.split(",") if c in _8K_ITEMS]
        headline = clean_headline(f"{company or 'CIK ' + cik10} files Form {form}" +
                                  (f": {'; '.join(item_names[:3])}" if item_names else ""))
        summary = clean_summary(" ".join(x for x in (f"Accession {acc}.", str(desc or "")) if x))
        return RawStory(provider=self.name, provider_story_id=acc, headline=headline, publisher="SEC EDGAR",
                        url=url, published_at=stamp, kind=_kind_for(form, items), summary=summary,
                        provider_symbols=tickers, cik=cik10, relevance=None)

    # --- latest filings feed ------------------------------------------------------------------------------------
    async def fetch_current(self, client: httpx.AsyncClient, *, start: dt.datetime, end: dt.datetime,
                            limit: int, form: str = "8-K") -> list[RawStory]:
        await self._gate.wait()
        body = await _http.get_bytes(client, self.CURRENT_URL, provider=self.name, allowed_hosts=self.hosts,
                                     headers=self._headers(),
                                     params={"action": "getcurrent", "type": form, "company": "", "dateb": "",
                                             "owner": "include", "start": "0", "count": "100", "output": "atom"})
        return self.parse_current_atom(body, start=start, end=end, limit=limit)

    def parse_current_atom(self, body: bytes, *, start: dt.datetime, end: dt.datetime, limit: int) -> list[RawStory]:
        root = parse_xml_safely(body, provider=self.name)
        ns = {"a": "http://www.w3.org/2005/Atom"}
        out: list[RawStory] = []
        title_re = re.compile(r"^\s*(?P<form>\S+(?: \S+)?)\s+-\s+(?P<name>.+?)\s+\((?P<cik>\d{1,10})\)\s*\((?P<role>[^)]*)\)\s*$")
        for e in root.findall("a:entry", ns):
            title = e.findtext("a:title", default="", namespaces=ns)
            m = title_re.match(title or "")
            if not m:
                self._drop("unparseable_title")
                continue
            if "filer" not in m["role"].lower() and "subject" not in m["role"].lower():
                continue
            link = e.find("a:link", ns)
            url = validate_url(link.get("href") if link is not None else None)
            stamp = parse_stamp(e.findtext("a:updated", default="", namespaces=ns))
            ident = e.findtext("a:id", default="", namespaces=ns) or ""
            acc_m = re.search(r"\d{10}-\d{2}-\d{6}", ident)
            if not (url and stamp and acc_m):
                self._drop("invalid_url" if not url else "invalid_time" if not stamp else "invalid_accession")
                continue
            if not (start <= stamp.utc < end):
                continue
            form = m["form"].strip().upper()
            summary_html = e.findtext("a:summary", default="", namespaces=ns)
            items = ",".join(re.findall(r"Item (\d\.\d\d)", summary_html or ""))
            st = self._story(clean_headline(m["name"]), form, items, acc_m.group(0), m["cik"].zfill(10), [], stamp,
                             url)
            out.append(st)
        # one filing can appear once per role (filer / subject); keep one per accession
        seen: set[str] = set()
        uniq = [s for s in out if not (s.provider_story_id in seen or seen.add(s.provider_story_id))]
        return uniq[:limit]


def parse_xml_safely(body: bytes, *, provider: str) -> ET.Element:
    """Parse provider XML with defusedxml (contract §12 SR-15): DTDs, entity declarations and external references are
    refused outright, so entity-expansion and XXE payloads fail closed."""
    try:
        return DET.fromstring(body, forbid_dtd=True, forbid_entities=True, forbid_external=True)
    except DefusedXmlException as e:
        raise ProviderError("provider_unavailable", f"{provider} XML contains a DTD/entity; refused",
                            provider=provider) from e
    except ET.ParseError as e:
        raise ProviderError("provider_unavailable", f"{provider} returned malformed XML", provider=provider,
                            retryable=True) from e

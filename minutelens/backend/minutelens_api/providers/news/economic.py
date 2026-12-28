"""Official US economic-release sources (no key).

* BlsReleaseCalendar: the BLS release calendar in iCalendar form, https://www.bls.gov/schedule/news_release/bls.ics
  ("All times on calendar are Eastern Time"). A scheduled entry becomes a story only once its release time has
  passed, so a schedule is never presented as news that has not happened. The story says a release was *scheduled*
  at that time; it does not contain the figures.
* FedPressReleases: Federal Reserve Board press-release RSS feed for monetary policy (FOMC statements, minutes),
  https://www.federalreserve.gov/feeds/press_monetary.xml

We send a descriptive User-Agent from MINUTELENS_CONTACT_USER_AGENT (falls back to MINUTELENS_SEC_USER_AGENT). BLS
refuses anonymous automated clients, so the BLS adapter is not configured without one.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
from email.utils import parsedate_to_datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx

from ..base import NewsKind, ProviderError, RawStory, Stamp
from . import _http
from .common import EASTERN, UTC
from .sec_edgar import parse_xml_safely
from .text import clean_headline, clean_summary, validate_url

ENV_CONTACT_UA = "MINUTELENS_CONTACT_USER_AGENT"
_EASTERN_ALIASES = {"us-eastern", "us/eastern", "eastern standard time", "eastern time", "est5edt", "america/new_york"}


def contact_user_agent(env) -> str | None:
    ua = (env.get(ENV_CONTACT_UA) or env.get("MINUTELENS_SEC_USER_AGENT") or "").strip()
    return ua if re.fullmatch(r"[\x20-\x7e]{3,200}", ua) and "@" in ua else None


# --- iCalendar (RFC 5545) minimal reader -------------------------------------------------------------------------
def _unfold(text: str) -> list[str]:
    lines: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw[:1] in (" ", "\t") and lines:
            lines[-1] += raw[1:]
        else:
            lines.append(raw)
    return lines


def _unescape_ics(v: str) -> str:
    return re.sub(r"\\([nN,;\\])", lambda m: " " if m.group(1) in "nN" else m.group(1), v)


def parse_ics_events(text: str, max_events: int = 5000) -> list[dict[str, tuple[dict[str, str], str]]]:
    events: list[dict[str, tuple[dict[str, str], str]]] = []
    cur: dict[str, tuple[dict[str, str], str]] | None = None
    for line in _unfold(text):
        if line == "BEGIN:VEVENT":
            cur = {}
        elif line == "END:VEVENT":
            if cur is not None:
                events.append(cur)
                if len(events) >= max_events:
                    break
            cur = None
        elif cur is not None and ":" in line:
            head, value = line.split(":", 1)
            name, *params = head.split(";")
            pdict = {}
            for p in params:
                if "=" in p:
                    k, v = p.split("=", 1)
                    pdict[k.upper()] = v.strip('"')
            cur.setdefault(name.upper(), (pdict, value))
    return events


def ics_stamp(params: dict[str, str], value: str, default_zone: dt.tzinfo = EASTERN) -> Stamp | None:
    """DTSTART -> Stamp. VALUE=DATE -> precision day; 'Z' -> UTC; TZID -> that zone (Eastern aliases understood);
    floating time -> default_zone (BLS documents its calendar as Eastern Time). Unknown TZID -> None (never guess)."""
    v = value.strip()
    try:
        if params.get("VALUE", "").upper() == "DATE" or re.fullmatch(r"\d{8}", v):
            d = dt.datetime.strptime(v[:8], "%Y%m%d")
            return Stamp(d.replace(tzinfo=UTC), "day")
        m = re.fullmatch(r"(\d{8})T(\d{4})(\d{2})?(Z?)", v)
        if not m:
            return None
        naive = dt.datetime.strptime(m[1] + m[2] + (m[3] or "00"), "%Y%m%d%H%M%S")
        # RFC 5545 forces a seconds field; ":00" seconds carry no information, so the honest precision is minute.
        precision = "second" if m[3] and m[3] != "00" else "minute"
        if m[4]:
            return Stamp(naive.replace(tzinfo=UTC), precision)
        tzid = params.get("TZID")
        if tzid:
            if tzid.lower() in _EASTERN_ALIASES:
                zone: dt.tzinfo = EASTERN
            else:
                try:
                    zone = ZoneInfo(tzid)
                except (ZoneInfoNotFoundError, ValueError):
                    return None
        else:
            zone = default_zone
        return Stamp(naive.replace(tzinfo=zone, fold=0).astimezone(UTC), precision)  # type: ignore[arg-type]
    except ValueError:
        return None


_BLS_PAGES = [  # (pattern in SUMMARY, official release page)
    (r"consumer price index", "https://www.bls.gov/news.release/cpi.nr0.htm"),
    (r"employment situation", "https://www.bls.gov/news.release/empsit.nr0.htm"),
    (r"producer price index", "https://www.bls.gov/news.release/ppi.nr0.htm"),
    (r"job openings and labor turnover", "https://www.bls.gov/news.release/jolts.nr0.htm"),
    (r"real earnings", "https://www.bls.gov/news.release/realer.nr0.htm"),
    (r"employment cost index", "https://www.bls.gov/news.release/eci.nr0.htm"),
    (r"import and export price", "https://www.bls.gov/news.release/ximpim.nr0.htm"),
    (r"productivity and costs", "https://www.bls.gov/news.release/prod2.nr0.htm"),
]
BLS_SCHEDULE_PAGE = "https://www.bls.gov/schedule/news_release/"


class BlsReleaseCalendar(_http.DropCounter):
    name = "bls_calendar"
    hosts = ("www.bls.gov",)
    kinds: tuple[NewsKind, ...] = ("economic_release",)
    searchable = False
    search_mode = "feed"
    URL = "https://www.bls.gov/schedule/news_release/bls.ics"

    def __init__(self, env=None, now=None) -> None:
        self._env = env if env is not None else os.environ
        self._now = now or (lambda: dt.datetime.now(UTC))

    def configured(self) -> bool:
        return contact_user_agent(self._env) is not None

    async def fetch(self, client: httpx.AsyncClient, *, q: str | None, symbols: list[str], start: dt.datetime,
                    end: dt.datetime, limit: int) -> list[RawStory]:
        self._reset_drops()
        text = await self._fetch_text(client)
        return self.parse(text, start=start, end=end, limit=limit)

    async def upcoming(self, client: httpx.AsyncClient, *, start: dt.datetime, end: dt.datetime,
                       limit: int = 200) -> list[RawStory]:
        """Future scheduled releases in [start, end) for a calendar view. These are NOT news stories (nothing has
        been released yet); the core must not ingest them into the news store or the live count."""
        text = await self._fetch_text(client)
        return self.parse(text, start=start, end=end, limit=limit, future=True)

    async def _fetch_text(self, client: httpx.AsyncClient) -> str:
        ua = contact_user_agent(self._env)
        if ua is None:
            raise ProviderError("provider_not_configured", f"set {ENV_CONTACT_UA}", provider=self.name)
        body = await _http.get_bytes(client, self.URL, provider=self.name, allowed_hosts=self.hosts,
                                     headers={"User-Agent": ua, "Accept": "text/calendar"})
        text = body.decode("utf-8", errors="replace")
        if "BEGIN:VCALENDAR" not in text[:2000]:
            raise ProviderError("provider_unavailable", "BLS did not return an iCalendar file", provider=self.name,
                                retryable=True)
        return text

    def parse(self, text: str, *, start: dt.datetime, end: dt.datetime, limit: int,
              future: bool = False) -> list[RawStory]:
        """Released entries only (scheduled time <= now) unless future=True, which returns only not-yet-released
        entries. VTIMEZONE blocks are skipped: only VEVENT properties are read, and TZIDs are resolved via tzdata."""
        now = self._now()
        out: list[RawStory] = []
        for ev in parse_ics_events(text):
            if "DTSTART" not in ev or "SUMMARY" not in ev:
                self._drop("missing_fields")
                continue
            stamp = ics_stamp(*ev["DTSTART"])
            if stamp is None:
                self._drop("invalid_time")
                continue
            title = clean_headline(_unescape_ics(ev["SUMMARY"][1]))
            if not title:
                self._drop("missing_headline")
                continue
            day = stamp.precision == "day"
            in_range = (start.date() <= stamp.utc.date() <= end.date()) if day else (start <= stamp.utc < end)
            released = (stamp.utc.date() <= now.date()) if day else (stamp.utc <= now)
            if not in_range or released == future:
                continue
            url_prop = validate_url(ev.get("URL", ({}, ""))[1].strip())
            url = url_prop if url_prop and url_prop.startswith("https://www.bls.gov/") else next(
                (u for p, u in _BLS_PAGES if re.search(p, title, re.I)), BLS_SCHEDULE_PAGE)
            uid = ev.get("UID", ({}, ""))[1] or (title + stamp.utc.isoformat())
            out.append(RawStory(
                provider=self.name, provider_story_id=hashlib.sha256(uid.encode()).hexdigest()[:32],
                headline=clean_headline(f"BLS release: {title}"), publisher="U.S. Bureau of Labor Statistics",
                url=url, published_at=stamp, kind="economic_release",
                summary="Scheduled release time from the official BLS release calendar (Eastern Time). "
                        "The figures themselves are on the linked BLS page.",
                time_basis="scheduled"))
        out.sort(key=lambda s: s.published_at.utc, reverse=True)
        return out[: max(1, limit)]


class FedPressReleases(_http.DropCounter):
    name = "fed_press"
    hosts = ("www.federalreserve.gov",)
    kinds: tuple[NewsKind, ...] = ("economic_release",)
    searchable = False
    search_mode = "feed"
    URL = "https://www.federalreserve.gov/feeds/press_monetary.xml"

    def __init__(self, env=None) -> None:
        self._env = env if env is not None else os.environ

    def configured(self) -> bool:
        return True

    async def fetch(self, client: httpx.AsyncClient, *, q: str | None, symbols: list[str], start: dt.datetime,
                    end: dt.datetime, limit: int) -> list[RawStory]:
        self._reset_drops()
        headers = {"Accept": "application/rss+xml, application/xml"}
        ua = contact_user_agent(self._env)
        if ua:
            headers["User-Agent"] = ua
        body = await _http.get_bytes(client, self.URL, provider=self.name, allowed_hosts=self.hosts, headers=headers)
        return self.parse(body, start=start, end=end, limit=limit)

    def parse(self, body: bytes, *, start: dt.datetime, end: dt.datetime, limit: int) -> list[RawStory]:
        root = parse_xml_safely(body, provider=self.name)
        out: list[RawStory] = []
        for item in root.iter("item"):
            title = clean_headline(item.findtext("title"))
            url = validate_url((item.findtext("link") or "").strip())
            if url and not url.startswith("https://www.federalreserve.gov/"):
                url = None
            stamp = rss_date(item.findtext("pubDate"))
            if not title or not url or stamp is None:
                self._drop("missing_headline" if not title else "invalid_url" if not url else "invalid_time")
                continue
            if not (start <= stamp.utc < end):
                continue
            guid = (item.findtext("guid") or url).strip()
            out.append(RawStory(provider=self.name, provider_story_id=hashlib.sha256(guid.encode()).hexdigest()[:32],
                                headline=title, publisher="Federal Reserve Board", url=url, published_at=stamp,
                                kind="economic_release", summary=clean_summary(item.findtext("description"))))
        out.sort(key=lambda s: s.published_at.utc, reverse=True)
        return out[: max(1, limit)]


def rss_date(v: str | None) -> Stamp | None:
    """RFC 822 pubDate -> Stamp. A pubDate without a zone is rejected (we do not guess)."""
    if not v:
        return None
    try:
        d = parsedate_to_datetime(v.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if d.tzinfo is None:
        return None
    has_seconds = re.search(r"\d{1,2}:\d{2}:\d{2}", v) is not None
    return Stamp(d.astimezone(UTC), "second" if has_seconds else "minute")

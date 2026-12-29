"""GDELT DOC 2.0 API adapter (no key; keyword-searchable world/general news).

Endpoint: GET https://api.gdeltproject.org/api/v2/doc/doc?query=..&mode=artlist&format=json&maxrecords=<=250
          &startdatetime=YYYYMMDDHHMMSS&enddatetime=YYYYMMDDHHMMSS&sort=datedesc
Items: {url, url_mobile, title, seendate:"YYYYMMDDTHHMMSSZ", socialimage, domain, language, sourcecountry}.

Time caveat: GDELT gives `seendate`, the time GDELT's crawler first saw the article (15-minute update cycle), not the
publisher's own timestamp. We store it as published_at with precision "second" (the precision of the digits);
docs/providers-news.md and the report flag that it is an *observed* time (an upper bound on publication). GDELT asks clients to keep to about one request every 5 seconds; it answers 429 or a plain-text notice
otherwise. Searches cover roughly the last 3 months.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import re
import time

import httpx

from ..base import NewsKind, ProviderError, RawStory, Stamp
from . import _http
from .common import UTC, classify_kind
from .text import clean_headline, validate_url

DEFAULT_QUERY = '(economy OR markets OR "stock market" OR "federal reserve" OR inflation) sourcelang:english'
_SEEN = re.compile(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$")
_Q_ALLOWED = re.compile(r"[^A-Za-z0-9 \"'&.\-]")


def sanitize_query(q: str) -> str:
    """User keywords -> a conservative GDELT query: letters/digits/quotes only, no operators, words >= 3 chars."""
    q = _Q_ALLOWED.sub(" ", q)[:200]
    if q.count('"') % 2:
        q = q.replace('"', " ")
    words = [w for w in re.findall(r'"[^"]+"|\S+', q) if len(w.strip('"')) >= 3 and w.upper() not in ("OR", "AND", "NOT")]
    if not words:
        raise ProviderError("invalid_input", "query needs at least one word of 3+ letters", provider="gdelt")
    return " ".join(words[:8]) + " sourcelang:english"


def parse_seendate(v: object) -> Stamp | None:
    m = _SEEN.match(v.strip()) if isinstance(v, str) else None
    if not m:
        return None
    try:
        return Stamp(dt.datetime(*map(int, m.groups()), tzinfo=UTC), "second")
    except ValueError:
        return None


class GdeltNews(_http.DropCounter):
    name = "gdelt"
    hosts = ("api.gdeltproject.org",)
    kinds: tuple[NewsKind, ...] = ("world_event", "general", "economic_release", "company_announcement", "earnings")
    searchable = True
    search_mode = "keyword"
    URL = "https://api.gdeltproject.org/api/v2/doc/doc"

    MIN_INTERVAL_S = 5.0            # GDELT: "Please limit requests to one every 5 seconds"
    MAX_RETRY_WAIT_S = 30.0
    # GDELT can take 10-20 s to answer (even a 429). Background polls allow 30 s per read so a slow answer is not
    # called a timeout; the connect phase (TCP + TLS, through the egress proxy) gets 10 s.
    # On-demand searches pass `budget_s` (the core's per-provider share of the request budget, QA-01): connect, read
    # and the polite 429 retry are all fitted inside it, so the adapter answers or fails before the core gives up.
    TIMEOUT = httpx.Timeout(30.0, connect=10.0)
    MIN_ATTEMPT_S = 1.0

    def __init__(self, enabled: bool = True, sleep=None) -> None:
        self.enabled = enabled
        self._gate = _http.RateGate(self.MIN_INTERVAL_S)
        self._sleep = sleep or asyncio.sleep

    def configured(self) -> bool:
        return self.enabled

    async def fetch(self, client: httpx.AsyncClient, *, q: str | None, symbols: list[str], start: dt.datetime,
                    end: dt.datetime, limit: int, budget_s: float | None = None) -> list[RawStory]:
        self._reset_drops()
        deadline = (time.monotonic() + budget_s) if budget_s is not None else None

        def remaining() -> float | None:
            return None if deadline is None else deadline - time.monotonic()

        def out_of_time() -> ProviderError:
            return ProviderError("provider_unavailable", "GDELT did not answer within the search time budget",
                                 provider=self.name, retryable=True)
        query = sanitize_query(q) if q else DEFAULT_QUERY
        fmt = "%Y%m%d%H%M%S"
        params = {"query": query, "mode": "artlist", "format": "json", "sort": "datedesc",
                  "maxrecords": str(max(1, min(int(limit), 250))),
                  "startdatetime": start.astimezone(UTC).strftime(fmt),
                  "enddatetime": end.astimezone(UTC).strftime(fmt)}
        for attempt in (1, 2):
            left = remaining()
            if left is not None and left < self.MIN_ATTEMPT_S:
                raise out_of_time()
            await self._gate.wait()
            left = remaining()
            if left is None:
                timeout = self.TIMEOUT
            elif left < self.MIN_ATTEMPT_S:
                raise out_of_time()
            else:
                # httpx timeouts are per phase: split what is left between connect and read.
                timeout = httpx.Timeout(min(30.0, left / 2), connect=min(10.0, left / 2))
            try:
                body = await _http.get_bytes(client, self.URL, provider=self.name, allowed_hosts=self.hosts,
                                             params=params, timeout=timeout)
                return self.parse(body, start=start, end=end)
            except ProviderError as e:
                if e.code != "rate_limited":
                    raise
                if e.retry_after_s is None:
                    e.retry_after_s = self.MIN_INTERVAL_S
                wait = max(e.retry_after_s, self.MIN_INTERVAL_S) + 1.0
                left = remaining()
                if attempt == 2 or e.retry_after_s > self.MAX_RETRY_WAIT_S or \
                        (left is not None and left < wait + self.MIN_ATTEMPT_S):
                    raise
                # One polite retry after GDELT's requested spacing (plus a margin), only if it fits the budget.
                await self._sleep(wait)
        raise AssertionError("unreachable")  # pragma: no cover

    def parse(self, body: bytes, *, start: dt.datetime, end: dt.datetime) -> list[RawStory]:
        text = body.decode("utf-8", errors="replace").strip()
        if not text:
            return []                          # GDELT returns an empty body for zero matches
        if not text.startswith("{"):
            if "limit requests" in text.lower():
                raise ProviderError("rate_limited", "GDELT asked to slow down (1 request / 5 s)", provider=self.name,
                                    retryable=True, retry_after_s=self.MIN_INTERVAL_S)
            raise ProviderError("invalid_input", "GDELT rejected the query", provider=self.name)
        try:
            data = json.loads(text)
        except ValueError as e:
            raise ProviderError("provider_unavailable", "GDELT returned malformed JSON", provider=self.name,
                                retryable=True) from e
        arts = data.get("articles") if isinstance(data, dict) else None
        if arts is None:
            return []
        if not isinstance(arts, list):
            raise ProviderError("provider_unavailable", "unexpected GDELT shape", provider=self.name)
        out: list[RawStory] = []
        for a in arts:
            if not isinstance(a, dict):
                self._drop("not_an_object")
                continue
            headline, url, stamp = clean_headline(a.get("title")), validate_url(a.get("url")), \
                parse_seendate(a.get("seendate"))
            if not headline or not url or stamp is None:
                self._drop("missing_headline" if not headline else "invalid_url" if not url else "invalid_time")
                continue
            if not (start <= stamp.utc < end):
                continue
            domain = clean_headline(a.get("domain") or "")[:120] or (url.split("/")[2])
            out.append(RawStory(provider=self.name, provider_story_id=hashlib.sha256(url.encode()).hexdigest()[:32],
                                headline=headline, publisher=domain, url=url, published_at=stamp,
                                kind=classify_kind(headline, None, default="general"),
                                time_basis="observed"))
        return out

"""Finnhub company/market news adapter. Keyed; symbol (company-news) or category feed (market news).

Endpoints: GET https://finnhub.io/api/v1/company-news?symbol=&from=YYYY-MM-DD&to=YYYY-MM-DD
           GET https://finnhub.io/api/v1/news?category=general
Auth: header X-Finnhub-Token (env FINNHUB_API_KEY). Items: {category, datetime (unix s), headline, id, image,
related, source, summary, url}.
"""
from __future__ import annotations

import datetime as dt
import os
import re

import httpx

from ..base import NewsKind, ProviderError, RawStory
from . import _http
from .common import classify_kind, stamp_from_unix
from .text import clean_headline, clean_summary, validate_url

ENV_KEY = "FINNHUB_API_KEY"


class FinnhubNews(_http.DropCounter):
    name = "finnhub_news"
    hosts = ("finnhub.io",)
    kinds: tuple[NewsKind, ...] = ("company_announcement", "earnings", "general", "world_event")
    searchable = False
    search_mode = "symbol"
    BASE = "https://finnhub.io/api/v1"

    def __init__(self, env: dict[str, str] | None = None) -> None:
        self._env = env if env is not None else os.environ
        self._gate = _http.RateGate(1.0)   # free tier is 60 calls/min

    def _key(self) -> str | None:
        return (self._env.get(ENV_KEY) or "").strip() or None

    def configured(self) -> bool:
        return self._key() is not None

    async def fetch(self, client: httpx.AsyncClient, *, q: str | None, symbols: list[str], start: dt.datetime,
                    end: dt.datetime, limit: int) -> list[RawStory]:
        self._reset_drops()
        key = self._key()
        if key is None:
            raise ProviderError("provider_not_configured", f"set {ENV_KEY}", provider=self.name)
        headers = {"X-Finnhub-Token": key}
        limit = max(1, min(int(limit), 500))
        out: list[RawStory] = []
        syms = [t for t in (s.split(":")[-1].upper() for s in symbols if s)
                if re.fullmatch(r"[A-Z0-9.\-]{1,12}", t)][:10]
        if syms:
            for sym in syms:
                await self._gate.wait()
                data = await _http.get_json(client, f"{self.BASE}/company-news", provider=self.name,
                                            allowed_hosts=self.hosts, headers=headers,
                                            params={"symbol": sym, "from": start.date().isoformat(),
                                                    "to": end.date().isoformat()})
                out.extend(self._parse_list(data, related_default=sym))
        else:
            await self._gate.wait()
            data = await _http.get_json(client, f"{self.BASE}/news", provider=self.name, allowed_hosts=self.hosts,
                                        headers=headers, params={"category": "general"})
            out.extend(self._parse_list(data))
        out = [s for s in out if start <= s.published_at.utc < end]
        out.sort(key=lambda s: s.published_at.utc, reverse=True)
        return out[:limit]

    def _parse_list(self, data: object, related_default: str | None = None) -> list[RawStory]:
        if not isinstance(data, list):
            raise ProviderError("provider_unavailable", "unexpected Finnhub news shape", provider=self.name)
        return [s for s in (self.parse_item(it, related_default) for it in data) if s]

    def parse_item(self, it: object, related_default: str | None = None) -> RawStory | None:
        if not isinstance(it, dict):
            self._drop("not_an_object")
            return None
        headline, url, stamp = clean_headline(it.get("headline")), validate_url(it.get("url")), \
            stamp_from_unix(it.get("datetime"))
        for bad, reason in ((it.get("id") is None, "missing_id"), (not headline, "missing_headline"),
                            (not url, "invalid_url"), (stamp is None, "invalid_time")):
            if bad:
                self._drop(reason)
                return None
        summary = clean_summary(it.get("summary"))
        related = [r.strip().upper() for r in str(it.get("related") or "").split(",") if 0 < len(r.strip()) <= 12]
        # company-news returns items for the requested symbol; `related` is Finnhub's own tag for it.
        if not related and related_default:
            related = [related_default]
        category = str(it.get("category") or "").lower()
        default: NewsKind = "company_announcement" if category == "company" or related else "general"
        return RawStory(provider=self.name, provider_story_id=str(it["id"])[:64], headline=headline,
                        publisher=clean_headline(it.get("source") or "Finnhub")[:80] or "Finnhub", url=url,
                        published_at=stamp, kind=classify_kind(headline, summary, default=default), summary=summary,
                        provider_symbols=related[:20])

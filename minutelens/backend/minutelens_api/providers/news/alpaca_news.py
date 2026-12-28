"""Alpaca News API adapter (Benzinga content). Keyed; symbol filter, no keyword search.

Endpoint: GET https://data.alpaca.markets/v1beta1/news  (headers APCA-API-KEY-ID / APCA-API-SECRET-KEY)
Params used: symbols (comma list), start, end (RFC 3339), limit (<= 50), sort=desc, include_content=false,
page_token. Response: {"news":[{id, headline, author, created_at, updated_at, summary, content, url, images,
symbols, source}], "next_page_token"}.
Keys: env ALPACA_API_KEY_ID and ALPACA_API_SECRET_KEY (backend only). We never request full content: headline,
summary and link are what MinuteLens displays.
"""
from __future__ import annotations

import datetime as dt
import os
import re

import httpx

from ..base import NewsKind, ProviderError, RawStory
from . import _http
from .common import classify_kind, parse_stamp, to_utc
from .text import clean_headline, clean_summary, validate_url

ENV_KEY_ID = "ALPACA_API_KEY_ID"
ENV_SECRET = "ALPACA_API_SECRET_KEY"
_SYM = re.compile(r"[A-Z0-9.\-]{1,12}")


def _rfc3339(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AlpacaNews(_http.DropCounter):
    name = "alpaca_news"
    hosts = ("data.alpaca.markets",)
    kinds: tuple[NewsKind, ...] = ("company_announcement", "earnings", "economic_release", "general")
    searchable = False            # symbol + time-range filter only
    search_mode = "symbol"
    URL = "https://data.alpaca.markets/v1beta1/news"
    MAX_PAGES = 5

    def __init__(self, env: dict[str, str] | None = None) -> None:
        self._env = env if env is not None else os.environ

    def _keys(self) -> tuple[str, str] | None:
        k, s = (self._env.get(ENV_KEY_ID) or "").strip(), (self._env.get(ENV_SECRET) or "").strip()
        return (k, s) if k and s else None

    def configured(self) -> bool:
        return self._keys() is not None

    async def fetch(self, client: httpx.AsyncClient, *, q: str | None, symbols: list[str], start: dt.datetime,
                    end: dt.datetime, limit: int) -> list[RawStory]:
        self._reset_drops()
        keys = self._keys()
        if keys is None:
            raise ProviderError("provider_not_configured", f"set {ENV_KEY_ID} and {ENV_SECRET}", provider=self.name)
        limit = max(1, min(int(limit), 250))
        params: dict[str, str] = {"start": _rfc3339(start), "end": _rfc3339(end), "sort": "desc",
                                  "limit": str(min(50, limit)), "include_content": "false",
                                  "exclude_contentless": "false"}
        syms = [t for t in (s.split(":")[-1].upper() for s in symbols if s) if _SYM.fullmatch(t)][:50]
        if syms:
            params["symbols"] = ",".join(syms)
        headers = {"APCA-API-KEY-ID": keys[0], "APCA-API-SECRET-KEY": keys[1], "Accept": "application/json"}
        out: list[RawStory] = []
        for _ in range(self.MAX_PAGES):
            data = await _http.get_json(client, self.URL, provider=self.name, allowed_hosts=self.hosts,
                                        params=params, headers=headers)
            if not isinstance(data, dict) or not isinstance(data.get("news"), list):
                raise ProviderError("provider_unavailable", "unexpected Alpaca news shape", provider=self.name)
            out.extend(s for s in (self.parse_item(it) for it in data["news"]) if s)
            token = data.get("next_page_token")
            if not token or len(out) >= limit:
                break
            params["page_token"] = str(token)
        return out[:limit]

    def parse_item(self, it: object) -> RawStory | None:
        if not isinstance(it, dict):
            self._drop("not_an_object")
            return None
        headline = clean_headline(it.get("headline"))
        url = validate_url(it.get("url"))
        stamp = parse_stamp(it.get("created_at"))
        if it.get("id") is None or isinstance(it.get("id"), (dict, list)):
            self._drop("missing_id")
            return None
        if not headline:
            self._drop("missing_headline")
            return None
        if not url:
            self._drop("invalid_url")
            return None
        if stamp is None:
            self._drop("invalid_time")
            return None
        summary = clean_summary(it.get("summary"))
        updated: list[dt.datetime] = []
        u = to_utc(it.get("updated_at"))
        if u and u > stamp.utc + dt.timedelta(seconds=1):     # Alpaca sets updated_at ≈ created_at on first write
            updated.append(u)
        source = clean_headline(it.get("source") or "benzinga")[:60] or "benzinga"
        symbols = [str(s).upper() for s in (it.get("symbols") or []) if isinstance(s, str) and 0 < len(s) <= 12][:50]
        return RawStory(provider=self.name, provider_story_id=str(it["id"])[:64], headline=headline,
                        publisher=source.capitalize() if source.islower() else source, url=url,
                        published_at=stamp, kind=classify_kind(headline, summary,
                                                               default="company_announcement" if symbols else "general"),
                        summary=summary, updated_at=updated, provider_symbols=symbols)

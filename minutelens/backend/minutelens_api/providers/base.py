"""Provider interfaces shared by the backend core (service-api) and the feed adapters (price-feed, news-feed).

Owned by the lead engineer. Field names follow contract/CONTRACT.md. All datetimes are timezone-aware UTC.
Adapters never invent data: a missing bar is absent, a failed call raises ProviderError.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import AsyncIterator, Literal, Protocol

import httpx

Session = Literal["pre", "regular", "post", "closed"]
FeedMode = Literal["realtime", "delayed", "stale", "closed"]   # offline/demo are phone-only
Precision = Literal["millisecond", "second", "minute", "day"]
MatchKind = Literal["direct", "context", "ambiguous"]
NewsKind = Literal["company_announcement", "filing", "earnings", "economic_release", "world_event", "general"]


class ProviderError(Exception):
    """code is a contract §7 code: provider_unavailable | provider_not_configured | rate_limited | invalid_input."""

    def __init__(self, code: str, message: str, *, provider: str, retryable: bool = False,
                 retry_after_s: float | None = None):
        super().__init__(message)
        self.code, self.provider, self.retryable, self.retry_after_s = code, provider, retryable, retry_after_s


@dataclass(frozen=True)
class Instrument:
    instrument_id: str            # "XNAS:AAPL"
    symbol: str
    mic: str
    exchange_name: str
    name: str
    asset_type: Literal["stock", "etf", "unknown"]   # unknown: provider gives no ETF flag
    country: str = "US"
    currency: str = "USD"
    sector: str | None = None
    industry: str | None = None
    aliases: tuple[str, ...] = ()
    cik: str | None = None
    figi: str | None = None
    active: bool = True


@dataclass(frozen=True)
class Feed:
    provider: str
    mode: FeedMode
    as_of: dt.datetime | None
    received_at: dt.datetime
    delay_seconds: int
    coverage_note: str


@dataclass(frozen=True)
class Bar:
    instrument_id: str
    start: dt.datetime            # [start, end), end = start + 60 s
    end: dt.datetime
    open: float
    high: float
    low: float
    close: float
    volume: int
    session: Session
    status: Literal["final", "partial", "corrected"]
    source: str
    revision: int = 0
    trade_count: int | None = None
    vwap: float | None = None


@dataclass(frozen=True)
class Quote:
    instrument_id: str
    last_price: float | None
    last_trade_at: dt.datetime | None
    prev_regular_close: float | None
    day_volume: int | None
    session: Session
    source: str


@dataclass(frozen=True)
class Stamp:
    utc: dt.datetime
    precision: Precision


@dataclass(frozen=True)
class Link:
    instrument_id: str
    match: MatchKind
    reason: str
    confidence: float


@dataclass
class RawStory:
    """What a news adapter returns. The backend assigns first_received_at, story_id and cluster_id, and does the
    final company matching (news-feed owns matching.py, called by the core)."""
    provider: str
    provider_story_id: str
    headline: str                 # already plain text, length-limited by the adapter
    publisher: str
    url: str                      # https only; the adapter drops others
    published_at: Stamp
    kind: NewsKind
    summary: str | None = None
    updated_at: list[dt.datetime] = field(default_factory=list)
    provider_symbols: list[str] = field(default_factory=list)   # tickers the provider itself tagged
    cik: str | None = None
    relevance: float | None = None
    # what published_at means: the publisher's own time, when a crawler first saw it (GDELT), or a scheduled
    # release time (economic calendars). The phone labels non-"published" times accordingly.
    time_basis: Literal["published", "observed", "scheduled"] = "published"


class PriceProvider(Protocol):
    name: str
    hosts: tuple[str, ...]        # outbound hosts this adapter needs (egress allow-list)

    def configured(self) -> bool: ...
    async def search(self, client: httpx.AsyncClient, q: str, limit: int) -> list[Instrument]: ...
    async def quotes(self, client: httpx.AsyncClient, ids: list[str]) -> tuple[list[Quote], Feed]: ...
    async def bars(self, client: httpx.AsyncClient, instrument_id: str, start: dt.datetime, end: dt.datetime,
                   adjustment: Literal["raw", "split"]) -> tuple[list[Bar], Feed]: ...
    def stream(self, ids: list[str], client: httpx.AsyncClient | None = None) -> AsyncIterator[Quote | Bar]: ...   # may raise ProviderError("provider_unavailable") if unsupported


class NewsProvider(Protocol):
    name: str
    hosts: tuple[str, ...]
    kinds: tuple[NewsKind, ...]
    searchable: bool              # True if it supports keyword search; False = poll/feed only
    search_mode: Literal["keyword", "symbol", "feed"]
    last_dropped: int             # invalid records dropped in the last fetch (shown in /v1/status)

    def configured(self) -> bool: ...
    async def fetch(self, client: httpx.AsyncClient, *, q: str | None, symbols: list[str],
                    start: dt.datetime, end: dt.datetime, limit: int) -> list[RawStory]: ...

"""Pydantic wire models. Field names follow contract/CONTRACT.md exactly; only contract fields are serialized
(provider JSON is never passed through). Times are RFC 3339 UTC strings produced by timeutil.fmt."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Session = Literal["pre", "regular", "post", "closed"]
Mode = Literal["realtime", "delayed", "stale", "closed"]   # offline/demo are phone-only, never sent by the server


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---- requests ---------------------------------------------------------------------------------------------------
class EnrollRequest(Strict):
    enrollment_code: str = Field(min_length=1, max_length=64)
    device_name: str = Field(min_length=1, max_length=64)


class RefreshRequest(Strict):
    refresh_token: str = Field(min_length=1, max_length=100)


# ---- responses --------------------------------------------------------------------------------------------------
class TokenResponse(BaseModel):
    access_token: str
    access_expires_at: str
    refresh_token: str
    refresh_expires_at: str
    device_id: str


class Outage(BaseModel):
    since: str
    message: str
    provider: str


class FeedModel(BaseModel):
    provider: str
    mode: Mode
    as_of: str | None
    received_at: str
    delay_seconds: int
    coverage_note: str
    outage: Outage | None = None


class InstrumentModel(BaseModel):
    instrument_id: str
    symbol: str
    mic: str
    exchange_name: str
    country: str
    currency: str
    asset_type: Literal["stock", "etf"]
    name: str
    sector: str | None = None
    industry: str | None = None
    aliases: list[str] = []
    cik: str | None = None
    figi: str | None = None
    active: bool = True


class InstrumentsResponse(BaseModel):
    instruments: list[InstrumentModel]
    provider: str


class QuoteModel(BaseModel):
    instrument_id: str
    last_price: float | None
    last_trade_at: str | None
    prev_regular_close: float | None
    change: float | None
    change_pct: float | None
    day_volume: int | None
    session: Session
    source: str
    feed: FeedModel


class QuotesResponse(BaseModel):
    quotes: list[QuoteModel]
    feed: FeedModel


class BarModel(BaseModel):
    instrument_id: str
    start: str
    end: str
    open: float
    high: float
    low: float
    close: float
    volume: int
    trade_count: int | None = None
    vwap: float | None = None
    session: Session
    status: Literal["final", "partial", "corrected"]
    revision: int
    source: str
    feed: FeedModel


class BarsResponse(BaseModel):
    instrument_id: str
    adjustment: Literal["raw", "split"]
    sessions: list[str]
    bars: list[BarModel]
    feed: FeedModel
    recorded_since: str | None = None


class StampModel(BaseModel):
    utc: str
    precision: Literal["millisecond", "second", "minute", "day"]


class LinkModel(BaseModel):
    instrument_id: str
    match: Literal["direct", "context", "ambiguous"]
    reason: str
    confidence: float


class SyndicatedModel(BaseModel):
    publisher: str
    provider: str
    url: str | None
    published_at: StampModel


class StoryModel(BaseModel):
    story_id: str
    cluster_id: str
    headline: str
    summary: str | None = None
    publisher: str
    provider: str
    url: str | None
    published_at: StampModel
    first_received_at: str
    updated_at: list[str]
    kind: Literal["company_announcement", "filing", "earnings", "economic_release", "world_event", "general"]
    time_basis: Literal["published", "observed", "scheduled"] = "published"
    links: list[LinkModel]
    syndicated: list[SyndicatedModel]
    relevance: float


class GapModel(BaseModel):
    start: str
    end: str
    reason: str


class CoverageModel(BaseModel):
    provider: str
    kind: Literal["news", "prices"]
    status: Literal["covered", "partial", "outage", "not_covered"]
    gaps: list[GapModel]
    # `from` is a Python keyword
    from_: str = Field(serialization_alias="from")
    to: str


class CoverageResponse(BaseModel):
    coverage: list[CoverageModel]


class NewsSearchResponse(BaseModel):
    stories: list[StoryModel]
    next_cursor: str | None
    feeds: list[FeedModel]
    coverage: list[CoverageModel]


class StoryResponse(BaseModel):
    story: StoryModel
    cluster: list[StoryModel]


class CalendarDayModel(BaseModel):
    date: str
    status: Literal["open", "holiday", "early_close", "weekend"]
    regular_open_utc: str | None
    regular_close_utc: str | None
    pre_open_utc: str | None
    post_close_utc: str | None


class CalendarResponse(BaseModel):
    days: list[CalendarDayModel]
    calendar: str


class ProviderStatus(BaseModel):
    name: str
    kind: Literal["prices", "news"]
    configured: bool
    healthy: bool
    primary: bool = False
    mode: Mode | None
    as_of: str | None
    quota_left: int | None
    circuit: Literal["closed", "open", "half_open"]
    searchable: bool | None = None
    search_mode: str | None = None
    last_dropped: int | None = None
    stream_connected: bool | None = None
    history: str | None = None
    last_update: str | None = None
    coverage_note: str | None = None
    outage: Outage | None = None


class StatusResponse(BaseModel):
    server_time: str
    providers: list[ProviderStatus]
    egress_blocked: int
    retention_days: dict[str, int]
    device_id: str
    provider_budget: dict[str, int]
    watched_ids: int = 0
    watched_ids_dropped: int = 0
    # QA-03: {instruments, sec_tickers, sec_directory_as_of, unlinked_unknown_exchange}
    instrument_universe: dict[str, int | str | None] | None = None

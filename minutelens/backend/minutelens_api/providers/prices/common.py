"""Shared helpers for price adapters: identity, time parsing, HTTP error mapping, bar status, freshness, redaction.

Nothing here invents data. Helpers either convert what a provider sent or raise ProviderError.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import math
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterable, Literal

import httpx

from ... import calendar as mcal
from ..base import Bar, FeedMode, ProviderError, Quote

UTC = dt.timezone.utc
log = logging.getLogger("minutelens.prices")

Clock = Callable[[], dt.datetime]


def utcnow() -> dt.datetime:
    return dt.datetime.now(UTC)


# ---------------------------------------------------------------------------------------------- identity

INSTRUMENT_ID_RE = re.compile(r"^([A-Z]{4}):([A-Z0-9.\-]{1,12})$")   # contract §12 SR-10

# ISO 10383 operating MICs of US primary listing venues and display names.
MIC_NAMES: dict[str, str] = {
    "XNAS": "Nasdaq",
    "XNYS": "New York Stock Exchange",
    "ARCX": "NYSE Arca",
    "BATS": "Cboe BZX",
    "XASE": "NYSE American",
    "IEXG": "IEX",
}


def parse_instrument_id(instrument_id: str, provider: str) -> tuple[str, str]:
    """'XNAS:AAPL' → ('XNAS', 'AAPL'). Raises ProviderError(invalid_input) on anything else."""
    m = INSTRUMENT_ID_RE.match(instrument_id or "")
    if not m:
        raise ProviderError("invalid_input", "instrument_id must look like 'XNAS:AAPL'", provider=provider)
    return m.group(1), m.group(2)


# ---------------------------------------------------------------------------------------------- time

_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$")


def parse_rfc3339(s: str) -> dt.datetime:
    """Parse RFC 3339 with up to nanosecond fractions (Python keeps microseconds; extra digits are truncated, not
    rounded, so a timestamp never moves into the next minute)."""
    m = _TS_RE.match(s)
    if not m:
        raise ValueError(f"bad timestamp {s!r}")
    date, time, frac, tz = m.groups()
    frac = (frac or "").ljust(6, "0")[:6]
    tz = "+00:00" if tz == "Z" else tz
    return dt.datetime.fromisoformat(f"{date}T{time}.{frac}{tz}").astimezone(UTC)


def from_epoch_ms(ms: int | float) -> dt.datetime:
    return dt.datetime.fromtimestamp(int(ms) / 1000, UTC).replace(microsecond=(int(ms) % 1000) * 1000)


def from_epoch_ns(ns: int) -> dt.datetime:
    ns = int(ns)
    return dt.datetime.fromtimestamp(ns // 1_000_000_000, UTC).replace(microsecond=(ns % 1_000_000_000) // 1000)


def to_rfc3339(t: dt.datetime) -> str:
    t = t.astimezone(UTC)
    if t.microsecond:
        return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def floor_minute(t: dt.datetime) -> dt.datetime:
    return t.astimezone(UTC).replace(second=0, microsecond=0)


def require_utc(t: dt.datetime, provider: str, what: str) -> dt.datetime:
    if t.tzinfo is None:
        raise ProviderError("invalid_input", f"{what} must be timezone-aware", provider=provider)
    return t.astimezone(UTC)


# ---------------------------------------------------------------------------------------------- validation (SR-16)

def finite_positive(x: Any) -> float | None:
    """A provider price as float if it is a finite number > 0, else None. bool is rejected."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return None
    f = float(x)
    return f if math.isfinite(f) and f > 0 else None


def nonneg_int(x: Any) -> int | None:
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return None
    if not math.isfinite(float(x)) or x < 0 or float(x) != int(x):
        return None
    return int(x)


def valid_ohlcv(o: Any, h: Any, low: Any, c: Any, v: Any) -> tuple[float, float, float, float, int] | None:
    """Strict check of one bar record: finite positive prices, low ≤ open/close ≤ high, integer volume ≥ 0.
    Returns the converted values, or None when the record must be dropped. Never repairs."""
    fo, fh, fl, fc, iv = finite_positive(o), finite_positive(h), finite_positive(low), finite_positive(c), nonneg_int(v)
    if None in (fo, fh, fl, fc) or iv is None:
        return None
    assert fo is not None and fh is not None and fl is not None and fc is not None
    if not (fl <= fo <= fh and fl <= fc <= fh):
        return None
    return fo, fh, fl, fc, iv


def optional_nonneg_int(x: Any) -> int | None:
    return None if x is None else nonneg_int(x)


def optional_positive(x: Any) -> float | None:
    return None if x is None else finite_positive(x)


class InvalidRecords:
    """Counts dropped provider records by kind (SR-16). The core can read `.counts` for /v1/status."""

    def __init__(self, provider: str) -> None:
        self.provider = provider
        self.counts: dict[str, int] = {}      # cumulative, by record kind
        self.last = 0                         # dropped during the most recent call (adapter.last_dropped)

    def reset(self) -> None:
        """Called at the start of each REST call (and each stream connection)."""
        self.last = 0

    def drop(self, kind: str, n: int = 1) -> None:
        self.last += n
        self.counts[kind] = self.counts.get(kind, 0) + n
        log.warning("price provider %s dropped %d invalid %s record(s) (total %d)", self.provider, n, kind,
                    self.counts[kind])


def parse_time_or_none(s: Any) -> dt.datetime | None:
    if not isinstance(s, str):
        return None
    try:
        return parse_rfc3339(s)
    except ValueError:
        return None


# ---------------------------------------------------------------------------------------------- bars

ONE_MIN = dt.timedelta(minutes=1)


def make_bar(instrument_id: str, start: dt.datetime, o: float, h: float, low: float, c: float, v: int | float,
             *, source: str, now: dt.datetime, trade_count: int | None = None, vwap: float | None = None,
             status: Literal["final", "partial", "corrected"] | None = None, revision: int = 0) -> Bar:
    """Build a normalized [start, start+60s) bar. The in-progress minute (end > now) is always 'partial',
    whatever status the caller asked for."""
    start = start.astimezone(UTC)
    if start.second or start.microsecond:
        raise ValueError(f"bar start {start} is not on a minute boundary")
    end = start + ONE_MIN
    st: Literal["final", "partial", "corrected"] = status or "final"
    if end > now:
        st = "partial"
    return Bar(instrument_id=instrument_id, start=start, end=end, open=float(o), high=float(h), low=float(low),
               close=float(c), volume=int(v), session=mcal.session_at(start), status=st, source=source,
               revision=revision, trade_count=None if trade_count is None else int(trade_count),
               vwap=None if vwap is None else float(vwap))


def dedupe_sorted(bars: Iterable[Bar]) -> list[Bar]:
    """Sort by start and keep the last copy of a duplicated minute (later pages win). Never adds bars."""
    by_start: dict[dt.datetime, Bar] = {}
    for b in bars:
        by_start[b.start] = b
    return [by_start[k] for k in sorted(by_start)]


class RevisionTracker:
    """Counts corrections per (instrument, minute) so a corrected bar carries revision = previous + 1."""

    def __init__(self) -> None:
        self._rev: dict[tuple[str, dt.datetime], int] = {}

    def seen(self, bar: Bar) -> None:
        self._rev.setdefault((bar.instrument_id, bar.start), bar.revision)

    def correct(self, bar: Bar) -> Bar:
        key = (bar.instrument_id, bar.start)
        rev = self._rev.get(key, 0) + 1
        self._rev[key] = rev
        return replace(bar, status="corrected" if bar.status != "partial" else "partial", revision=rev)

    def prune(self, before: dt.datetime) -> None:
        for k in [k for k in self._rev if k[1] < before]:
            del self._rev[k]


@dataclass
class MinuteAggregator:
    """Builds the in-progress (partial) minute bar from streamed trades. Partial bars are a preview only:
    the provider's own minute bar (which applies trade-condition rules) replaces them when the minute closes."""
    instrument_id: str
    source: str
    start: dt.datetime | None = None
    o: float = 0.0
    h: float = 0.0
    low: float = 0.0
    c: float = 0.0
    v: int = 0
    n: int = 0

    def add(self, price: float, size: int, at: dt.datetime) -> None:
        s = floor_minute(at)
        if self.start is None or s > self.start:
            self.start, self.o, self.h, self.low, self.c, self.v, self.n = s, price, price, price, price, 0, 0
        elif s < self.start:
            return  # late trade for a closed minute: the provider's updated bar handles it
        self.h, self.low, self.c = max(self.h, price), min(self.low, price), price
        self.v += int(size)
        self.n += 1

    def partial(self, now: dt.datetime) -> Bar | None:
        if self.start is None or self.start + ONE_MIN <= now:
            return None
        return make_bar(self.instrument_id, self.start, self.o, self.h, self.low, self.c, self.v, source=self.source,
                        now=now, trade_count=self.n, status="partial")


# ---------------------------------------------------------------------------------------------- freshness

def feed_mode(now: dt.datetime, as_of: dt.datetime | None, *, base: FeedMode, delay_seconds: int = 0,
              expected_interval_s: float = 60.0, stale_sessions: tuple[str, ...] = ("regular",)) -> FeedMode:
    """Contract §5. 'closed' outside all sessions; 'stale' when the market is open (regular session by default) and
    nothing newer than 2 × the expected interval has arrived (allowing for a delayed feed's delay); else `base`."""
    sess = mcal.session_at(now)
    if sess == "closed":
        return "closed"
    if sess in stale_sessions:
        effective_now = now - dt.timedelta(seconds=delay_seconds)
        if as_of is None or (effective_now - as_of).total_seconds() > 2 * expected_interval_s:
            return "stale"
    return base


@dataclass
class FreshnessMonitor:
    """Tracks the last update a stream delivered. `mode()` is what the core reports on /v1/status and SSE `status`."""
    base: FeedMode
    delay_seconds: int = 0
    expected_interval_s: float = 60.0
    last_update: dt.datetime | None = None
    last_data_time: dt.datetime | None = None
    connected: bool = False
    errors: list[str] = field(default_factory=list)

    def touch(self, received_at: dt.datetime, data_time: dt.datetime | None = None) -> None:
        self.last_update = received_at
        if data_time is not None and (self.last_data_time is None or data_time > self.last_data_time):
            self.last_data_time = data_time

    def mode(self, now: dt.datetime) -> FeedMode:
        # Stale is measured on receipt time (the stream's heartbeat), shifted by no delay: a delayed feed still
        # delivers continuously.
        return feed_mode(now, self.last_update, base=self.base, delay_seconds=0,
                         expected_interval_s=self.expected_interval_s)


# ---------------------------------------------------------------------------------------------- HTTP

SENSITIVE_HEADERS = {"authorization", "apca-api-key-id", "apca-api-secret-key", "x-api-key", "x-polygon-api-key"}
_SENSITIVE_QUERY = re.compile(r"(?i)((?:apikey|api_key|token|key|secret)=)[^&\s]+")


def redact_headers(headers: dict[str, str] | httpx.Headers) -> dict[str, str]:
    return {k: ("[REDACTED]" if k.lower() in SENSITIVE_HEADERS else v) for k, v in dict(headers).items()}


def redact_url(url: str | httpx.URL) -> str:
    return _SENSITIVE_QUERY.sub(r"\1[REDACTED]", str(url))


def _retry_after(resp: httpx.Response, now: dt.datetime) -> float | None:
    ra = resp.headers.get("retry-after")
    if ra:
        try:
            return max(0.0, float(ra))
        except ValueError:
            pass
    reset = resp.headers.get("x-ratelimit-reset")       # Alpaca: epoch seconds when the window resets
    if reset:
        try:
            return max(0.0, float(reset) - now.timestamp())
        except ValueError:
            pass
    return None


def _provider_message(resp: httpx.Response) -> str:
    try:
        body = resp.json()
    except (json.JSONDecodeError, ValueError):
        return ""
    if isinstance(body, dict):
        for k in ("message", "error", "msg"):
            if isinstance(body.get(k), str):
                return body[k][:200]
    return ""


def check_response(resp: httpx.Response, provider: str, now: dt.datetime) -> Any:
    """Map provider HTTP status to ProviderError (contract §7) or return parsed JSON."""
    code = resp.status_code
    if 200 <= code < 300:
        try:
            return resp.json()
        except (json.JSONDecodeError, ValueError) as e:
            raise ProviderError("provider_unavailable", "provider returned malformed JSON", provider=provider,
                                retryable=True) from e
    detail = _provider_message(resp)
    suffix = f": {detail}" if detail else ""
    log.warning("price provider %s HTTP %s for %s", provider, code, redact_url(resp.request.url))
    if code == 429:
        # Contract §13.6: an upstream quota exhaustion is provider_unavailable with retry_after_s; rate_limited is
        # reserved for MinuteLens's own limits.
        ra = _retry_after(resp, now)
        raise ProviderError("provider_unavailable", f"provider quota or rate limit reached{suffix}", provider=provider,
                            retryable=True, retry_after_s=60.0 if ra is None else ra)
    if code == 401:
        raise ProviderError("provider_not_configured", f"provider rejected the credentials{suffix}",
                            provider=provider)
    if code == 403:
        raise ProviderError("forbidden", f"provider plan does not permit this request{suffix}", provider=provider)
    if code == 404:
        raise ProviderError("not_found", f"not found at provider{suffix}", provider=provider)
    if code in (400, 422):
        raise ProviderError("invalid_input", f"provider rejected the request{suffix}", provider=provider)
    if code >= 500:
        raise ProviderError("provider_unavailable", f"provider error HTTP {code}", provider=provider, retryable=True)
    raise ProviderError("provider_unavailable", f"unexpected HTTP {code}{suffix}", provider=provider)


async def get_json(client: httpx.AsyncClient, url: str, *, provider: str, now: dt.datetime,
                   params: dict[str, Any] | None = None, headers: dict[str, str] | None = None,
                   allowed_hosts: tuple[str, ...]) -> Any:
    u = httpx.URL(url)
    host = u.host
    if u.scheme != "https" or u.query or host not in allowed_hosts:
        raise ProviderError("provider_unavailable", f"refusing request to non-allow-listed host {host}",
                            provider=provider)
    try:
        resp = await client.get(url, params=params, headers=headers)
    except httpx.TimeoutException as e:
        raise ProviderError("provider_unavailable", "provider timed out", provider=provider, retryable=True) from e
    except httpx.TransportError as e:
        raise ProviderError("provider_unavailable", f"cannot reach provider ({type(e).__name__})",
                            provider=provider, retryable=True) from e
    return check_response(resp, provider, now)


# ---------------------------------------------------------------------------------------------- quotes

def prev_close_for(now: dt.datetime, daily: list[tuple[dt.date, float, int | None]]) -> tuple[float | None,
                                                                                              int | None]:
    """Given provider daily bars [(exchange_date, close, volume)], return (previous regular close, current day volume)
    for the trading day current at `now`. Returns None where the matching day is absent; never guesses."""
    current = mcal.latest_trading_date(now)
    previous = mcal.previous_trading_date(current)
    by_date = {d: (c, v) for d, c, v in daily}
    prev_close = by_date[previous][0] if previous in by_date else None
    day_volume = by_date[current][1] if current in by_date else None
    return prev_close, day_volume


def quote_change(q: Quote) -> tuple[float | None, float | None]:
    """(change, change_pct) vs prev_regular_close, for the core's wire format."""
    if q.last_price is None or not q.prev_regular_close:
        return None, None
    ch = q.last_price - q.prev_regular_close
    return ch, 100.0 * ch / q.prev_regular_close


# ---------------------------------------------------------------------------------------------- recorded bars (§14)

@dataclass
class _Agg:
    start: dt.datetime
    o: float
    h: float
    low: float
    c: float
    v: int = 0
    n: int = 0
    final: bool = False
    revision: int = 0
    first_t: dt.datetime | None = None
    last_t: dt.datetime | None = None


class RecordedBarBuilder:
    """Builds [start, end) 1-minute bars from one instrument's streamed trades (contract §14).

    - A minute is grouped by the trade's own timestamp (ms precision) → floor to the minute.
    - OHLC from trade prices, volume = sum of trade sizes, trade_count = number of trades.
    - The forming minute is 'partial' until end + grace has passed (tick()), then 'final'.
    - A trade arriving later for a finalized minute re-emits the bar as 'corrected' with revision + 1.
    - Minutes with no trades get no bar.
    - A minute that started before the current connection was established, or that was still open when the
      connection dropped, is incomplete: it may be shown as partial but is never finalized (its trades were not all
      seen). Such minutes are counted in `incomplete`.
    - Late trades older than `retention` cannot be applied and are counted in `late_unapplied`.
    """

    def __init__(self, instrument_id: str, source: str, *, grace_s: float = 2.0,
                 retention: dt.timedelta = dt.timedelta(hours=24)) -> None:
        self.instrument_id, self.source = instrument_id, source
        self.grace = dt.timedelta(seconds=grace_s)
        self.retention = retention
        self.connected_at: dt.datetime | None = None
        self._aggs: dict[dt.datetime, _Agg] = {}
        self._incomplete: set[dt.datetime] = set()
        self.incomplete = 0
        self.late_unapplied = 0

    def connected(self, at: dt.datetime) -> None:
        self.connected_at = at

    def disconnected(self) -> None:
        """Open minutes lose trades while disconnected: drop them (never finalize)."""
        for start in [s for s, a in self._aggs.items() if not a.final]:
            del self._aggs[start]
            self._mark_incomplete(start)
        self.connected_at = None

    def _mark_incomplete(self, start: dt.datetime) -> None:
        if start not in self._incomplete:
            self._incomplete.add(start)
            self.incomplete += 1

    def _bar(self, a: _Agg, now: dt.datetime, status: Literal["final", "partial", "corrected"]) -> Bar:
        return make_bar(self.instrument_id, a.start, a.o, a.h, a.low, a.c, a.v, source=self.source, now=now,
                        trade_count=a.n, status=status, revision=a.revision)

    def add_trade(self, price: float, size: int, at: dt.datetime, now: dt.datetime) -> Bar | None:
        """Apply one validated trade. Returns the bar to emit (partial or corrected), or None."""
        start = floor_minute(at)
        if now - start > self.retention:
            self.late_unapplied += 1
            return None
        a = self._aggs.get(start)
        if a is None:
            if start in self._incomplete:
                return None
            if self.connected_at is None or start < floor_minute(self.connected_at):
                # Trade for a minute we did not observe from its start: the full bar is unknowable, never built.
                self._mark_incomplete(start)
                return None
            closed = start + ONE_MIN + self.grace <= now
            if closed and start < self.connected_at:
                self._mark_incomplete(start)
                return None
            # A late first trade for a minute we watched in full but had no bar for: the bar appears as a
            # correction (absent → present), revision 1.
            a = self._aggs[start] = _Agg(start, price, price, price, price, final=closed)
        a.h, a.low = max(a.h, price), min(a.low, price)
        # Open/close follow trade timestamps, so out-of-order delivery inside a minute cannot reorder them.
        if a.first_t is None or at < a.first_t:
            a.o, a.first_t = price, at
        if a.last_t is None or at >= a.last_t:
            a.c, a.last_t = price, at
        a.v += int(size)
        a.n += 1
        if a.final:
            a.revision += 1
            return self._bar(a, now, "corrected")
        return self._bar(a, now, "partial")

    def partial(self, now: dt.datetime) -> Bar | None:
        open_ = [a for a in self._aggs.values() if not a.final]
        if not open_:
            return None
        return self._bar(max(open_, key=lambda a: a.start), now, "partial")

    def tick(self, now: dt.datetime) -> list[Bar]:
        """Finalize every open minute whose end + grace has passed. Incomplete minutes are dropped instead."""
        out: list[Bar] = []
        for start in sorted(self._aggs):
            a = self._aggs[start]
            if a.final or start + ONE_MIN + self.grace > now:
                continue
            if self.connected_at is None or start < self.connected_at:
                del self._aggs[start]
                self._mark_incomplete(start)
                continue
            a.final = True
            out.append(self._bar(a, now, "final"))
        cutoff = now - self.retention
        for start in [s for s in self._aggs if s < cutoff]:
            del self._aggs[start]
        self._incomplete = {s for s in self._incomplete if s >= cutoff}
        return out

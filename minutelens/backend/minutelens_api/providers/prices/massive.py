"""Massive (formerly Polygon.io) adapter — alternate price provider.

Docs (checked 2026-12-28; direct fetch was blocked from the build sandbox, see docs/providers-prices.md):
- Custom bars:   https://massive.com/docs/rest/stocks/aggregates/custom-bars
- Snapshots:     https://massive.com/docs/rest/stocks/snapshots/full-market-snapshot
- Tickers:       https://massive.com/docs/rest/stocks/tickers/all-tickers
- WebSocket:     https://massive.com/docs/websocket/quickstart,
                 https://massive.com/docs/websocket/stocks/aggregates-per-minute
- Pricing:       https://massive.com/pricing

Plans (env MASSIVE_FEED):
- "delayed" (default; Stocks Starter/Developer): consolidated, 15-minute delayed, REST + delayed websocket.
- "realtime" (Stocks Advanced): consolidated real-time REST + websocket.
Stocks Basic (free) has 5 calls/min, no websocket and no snapshot access; this adapter will then surface the
provider's 403 as ProviderError("forbidden").

The key comes only from MASSIVE_API_KEY and is sent as `Authorization: Bearer` (never as an apiKey query parameter),
so it never appears in a URL or log line.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
import re
from typing import Any, AsyncIterator, Callable, Literal
from urllib.parse import quote as urlquote

import httpx

from ... import calendar as mcal
from ..base import Bar, Feed, FeedMode, Instrument, ProviderError, Quote
from . import common as c

log = logging.getLogger("minutelens.prices.massive")

API_HOST = "api.massive.com"
WS_HOSTS = {"realtime": "socket.massive.com", "delayed": "delayed.massive.com"}
FEEDS: dict[str, tuple[FeedMode, int, str]] = {
    "realtime": ("realtime", 0, "consolidated (SIP) real-time, all US exchanges plus FINRA TRF (Massive Advanced)"),
    "delayed": ("delayed", 900, "consolidated (SIP), 15-min delayed (Massive Starter/Developer)"),
}
TYPE_TO_ASSET = {"CS": "stock", "ADRC": "stock", "ETF": "etf"}
MAX_PAGES = 30
MAX_RANGE = dt.timedelta(days=31)
_NEXT_PATH = re.compile(r"^/v2/aggs/ticker/([A-Z0-9.\-]{1,12})/range/1/minute/[0-9\-]{1,20}/[0-9\-]{1,20}$")


def _default_connect(url: str):
    import websockets

    return websockets.connect(url, open_timeout=15, ping_interval=20, ping_timeout=20, max_size=2 ** 22)


class _Disconnected(Exception):
    pass


class MassivePriceProvider:
    name = "massive"

    def __init__(self, *, env: dict[str, str] | None = None, clock: c.Clock = c.utcnow,
                 connect: Callable[[str], Any] | None = None, sleep: Callable[[float], Any] = asyncio.sleep,
                 max_reconnects: int = 8) -> None:
        e = os.environ if env is None else env
        self._key = (e.get("MASSIVE_API_KEY") or "").strip()
        feed = (e.get("MASSIVE_FEED") or "delayed").strip().lower()
        if feed not in FEEDS:
            raise ValueError(f"MASSIVE_FEED must be one of {sorted(FEEDS)}")
        self.feed_name = feed
        self.hosts: tuple[str, ...] = (API_HOST, WS_HOSTS[feed])
        self._clock = clock
        self._connect = connect or _default_connect
        self._sleep = sleep
        self.max_reconnects = max_reconnects
        mode, delay, note = FEEDS[feed]
        self.base_mode: FeedMode = mode
        self.delay_seconds = delay
        self.coverage_note = note
        self.freshness = c.FreshnessMonitor(base=mode, delay_seconds=delay)
        self.revisions = c.RevisionTracker()
        self.invalid = c.InvalidRecords(self.name)

    @property
    def last_dropped(self) -> int:
        """Invalid provider records dropped in the most recent call or stream connection (SR-16, /v1/status)."""
        return self.invalid.last

    def configured(self) -> bool:
        return bool(self._key)

    def __repr__(self) -> str:
        return f"MassivePriceProvider(feed={self.feed_name!r}, configured={self.configured()})"

    def _headers(self) -> dict[str, str]:
        if not self.configured():
            raise ProviderError("provider_not_configured", "set MASSIVE_API_KEY on the backend", provider=self.name)
        return {"Authorization": f"Bearer {self._key}", "Accept": "application/json"}

    def feed(self, as_of: dt.datetime | None, *, live_range: bool = True) -> Feed:
        now = self._clock()
        # "closed" always reflects the market now; "stale" only applies when the range reaches the present.
        if live_range:
            mode = c.feed_mode(now, as_of, base=self.base_mode, delay_seconds=self.delay_seconds)
        else:
            mode = "closed" if mcal.session_at(now) == "closed" else self.base_mode
        return Feed(provider=self.name, mode=mode, as_of=as_of, received_at=now, delay_seconds=self.delay_seconds,
                    coverage_note=self.coverage_note)

    async def _get(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> Any:
        data = await c.get_json(client, f"https://{API_HOST}{path}", provider=self.name, now=self._clock(),
                                params=params, headers=self._headers(), allowed_hosts=self.hosts)
        if isinstance(data, dict) and data.get("status") == "ERROR":
            raise ProviderError("provider_unavailable", str(data.get("error", "provider error"))[:200],
                                provider=self.name, retryable=True)
        return data

    # ------------------------------------------------------------------ instruments
    def _to_instrument(self, r: Any) -> Instrument | None:
        if not isinstance(r, dict):
            return None
        asset = TYPE_TO_ASSET.get(str(r.get("type", "")))
        mic = str(r.get("primary_exchange") or "").upper()
        sym = str(r.get("ticker") or "").upper()
        if not asset or r.get("market") not in ("stocks", None) or r.get("locale", "us") != "us":
            return None
        if not c.INSTRUMENT_ID_RE.match(f"{mic}:{sym}"):
            self.invalid.drop("ticker")
            return None
        cur = str(r.get("currency_name") or "usd").upper()
        cik = r.get("cik") if isinstance(r.get("cik"), str) and r["cik"].isdigit() else None
        figi = r.get("composite_figi") if isinstance(r.get("composite_figi"), str) else None
        return Instrument(instrument_id=f"{mic}:{sym}", symbol=sym, mic=mic,
                          exchange_name=c.MIC_NAMES.get(mic, mic), name=str(r.get("name") or sym)[:200],
                          asset_type=asset, currency=cur, cik=cik, figi=figi, active=bool(r.get("active", True)))

    async def search(self, client: httpx.AsyncClient, q: str, limit: int) -> list[Instrument]:
        self.invalid.reset()
        q = (q or "").strip()
        if not q or len(q) > 200 or any(ord(ch) < 32 or ord(ch) == 127 for ch in q):
            raise ProviderError("invalid_input", "query must be 1–200 printable characters", provider=self.name)
        limit = max(1, min(int(limit), 50))
        data = await self._get(client, "/v3/reference/tickers",
                               {"search": q, "market": "stocks", "active": "true", "limit": 100})
        res = data.get("results") if isinstance(data, dict) else None
        insts = [i for i in (self._to_instrument(r) for r in (res or [])) if i]
        qu = q.upper()
        insts.sort(key=lambda i: (i.symbol != qu, not i.symbol.startswith(qu), len(i.symbol), i.symbol))
        return insts[:limit]

    async def _verify(self, client: httpx.AsyncClient, instrument_id: str) -> str:
        mic, sym = c.parse_instrument_id(instrument_id, self.name)
        data = await self._get(client, "/v3/reference/tickers", {"ticker": sym, "market": "stocks", "limit": 1})
        res = data.get("results") if isinstance(data, dict) else None
        insts = [i for i in (self._to_instrument(r) for r in (res or [])) if i]
        if not insts or insts[0].mic != mic:
            raise ProviderError("not_found", f"unknown instrument {instrument_id}", provider=self.name)
        return sym

    # ------------------------------------------------------------------ quotes
    async def quotes(self, client: httpx.AsyncClient, ids: list[str]) -> tuple[list[Quote], Feed]:
        self.invalid.reset()
        if not ids or len(ids) > 50:
            raise ProviderError("invalid_input", "1–50 instrument ids", provider=self.name)
        symmap = {c.parse_instrument_id(i, self.name)[1]: i for i in ids}
        data = await self._get(client, "/v2/snapshot/locale/us/markets/stocks/tickers",
                               {"tickers": ",".join(symmap)})
        now = self._clock()
        quotes: list[Quote] = []
        newest: dt.datetime | None = None
        for t in (data.get("tickers") or []) if isinstance(data, dict) else []:
            if not isinstance(t, dict) or t.get("ticker") not in symmap:
                continue
            iid = symmap[t["ticker"]]
            lt = t.get("lastTrade") if isinstance(t.get("lastTrade"), dict) else {}
            px = c.finite_positive(lt.get("p"))
            at = c.from_epoch_ns(lt["t"]) if c.nonneg_int(lt.get("t")) else None
            if lt and (px is None or at is None):
                self.invalid.drop("trade")
                px = at = None
            prev = t.get("prevDay") if isinstance(t.get("prevDay"), dict) else {}
            day = t.get("day") if isinstance(t.get("day"), dict) else {}
            prev_close = c.finite_positive(prev.get("c"))
            if prev and prev.get("c") is not None and prev_close is None:
                self.invalid.drop("prev_day")
            vol = c.optional_nonneg_int(day.get("v"))
            quotes.append(Quote(instrument_id=iid, last_price=px, last_trade_at=at, prev_regular_close=prev_close,
                                day_volume=vol if vol else None, session=mcal.session_at(now),
                                source=f"massive:{self.feed_name}"))
            if at and (newest is None or at > newest):
                newest = at
        if not quotes:
            raise ProviderError("not_found", "provider returned no data for the requested instruments",
                                provider=self.name)
        return quotes, self.feed(newest)

    # ------------------------------------------------------------------ bars
    def _bar(self, instrument_id: str, r: Any, source: str, now: dt.datetime, t_key: str = "t") -> Bar | None:
        if not isinstance(r, dict) or c.nonneg_int(r.get(t_key)) is None:
            self.invalid.drop("bar")
            return None
        start = c.from_epoch_ms(r[t_key])
        vals = c.valid_ohlcv(r.get("o"), r.get("h"), r.get("l"), r.get("c"), r.get("v"))
        n, vw = c.optional_nonneg_int(r.get("n")), c.optional_positive(r.get("vw"))
        if vals is None or start.second or start.microsecond or (r.get("n") is not None and n is None) \
                or (r.get("vw") is not None and vw is None):
            self.invalid.drop("bar")
            return None
        return c.make_bar(instrument_id, start, *vals, source=source, now=now, trade_count=n, vwap=vw)

    async def bars(self, client: httpx.AsyncClient, instrument_id: str, start: dt.datetime, end: dt.datetime,
                   adjustment: Literal["raw", "split"]) -> tuple[list[Bar], Feed]:
        self.invalid.reset()
        start = c.require_utc(start, self.name, "start")
        end = c.require_utc(end, self.name, "end")
        if adjustment not in ("raw", "split"):
            raise ProviderError("invalid_input", "adjustment must be raw or split", provider=self.name)
        if not start < end or end - start > MAX_RANGE:
            raise ProviderError("invalid_input", "need start < end and a range of at most 31 days",
                                provider=self.name)
        sym = await self._verify(client, instrument_id)
        now = self._clock()
        start_ms = int(start.timestamp() * 1000)
        end_ms = int(end.timestamp() * 1000) - 1          # Massive's `to` is inclusive; we want [start, end)
        path = f"/v2/aggs/ticker/{urlquote(sym, safe='')}/range/1/minute/{start_ms}/{end_ms}"
        # Massive `adjusted=true` adjusts for splits only (dividends are not applied to aggregates).
        params: dict[str, Any] = {"adjusted": "true" if adjustment == "split" else "false", "sort": "asc",
                                  "limit": 50000}
        src = f"massive:{self.feed_name}:{adjustment}"
        out: list[Bar] = []
        for _ in range(MAX_PAGES):
            data = await self._get(client, path, params)
            res = data.get("results") if isinstance(data, dict) else None
            for r in res or []:
                b = self._bar(instrument_id, r, src, now)
                if b is not None and start <= b.start < end:
                    out.append(b)
            nxt = data.get("next_url") if isinstance(data, dict) else None
            if not nxt:
                break
            path, params = self._next_page(nxt, sym)
        else:
            raise ProviderError("provider_unavailable", "too many pages from provider", provider=self.name)
        bars = c.dedupe_sorted(out)
        as_of = bars[-1].end if bars and bars[-1].status != "partial" else (bars[-1].start if bars else None)
        return bars, self.feed(as_of, live_range=end >= now - dt.timedelta(minutes=2 + self.delay_seconds / 60))

    def _next_page(self, next_url: str, sym: str) -> tuple[str, dict[str, Any]]:
        """Validate a provider-supplied next_url (https, our API host, same ticker's minute-aggregate path) and turn
        it back into path + params, dropping any apiKey. Anything else is refused rather than followed."""
        u = httpx.URL(str(next_url))
        m = _NEXT_PATH.match(u.path)
        if u.scheme != "https" or u.host != API_HOST or not m or m.group(1) != sym:
            raise ProviderError("provider_unavailable", "unexpected pagination link from provider",
                                provider=self.name)
        params = {k: v for k, v in u.params.multi_items() if k.lower() != "apikey"}
        return u.path, params

    # ------------------------------------------------------------------ streaming
    def stream_url(self) -> str:
        return f"wss://{WS_HOSTS[self.feed_name]}/stocks"

    async def _recv(self, ws) -> list[dict[str, Any]]:
        try:
            raw = await ws.recv()
        except Exception as e:
            raise _Disconnected(type(e).__name__) from e
        try:
            msgs = json.loads(raw)
        except (TypeError, ValueError) as e:
            raise ProviderError("provider_unavailable", "malformed stream message", provider=self.name,
                                retryable=True) from e
        return msgs if isinstance(msgs, list) else [msgs]

    async def _handshake(self, ws, symbols: list[str]) -> None:
        self._headers()
        await ws.send(json.dumps({"action": "auth", "params": self._key}))
        for _ in range(5):
            for m in await self._recv(ws):
                if m.get("ev") != "status":
                    continue
                st = m.get("status")
                if st == "auth_success":
                    chans = ",".join([f"AM.{s}" for s in symbols] + [f"T.{s}" for s in symbols])
                    await ws.send(json.dumps({"action": "subscribe", "params": chans}))
                    return
                if st in ("auth_failed", "auth_timeout"):
                    raise ProviderError("provider_not_configured",
                                        f"massive stream: {str(m.get('message', st))[:200]}", provider=self.name)
                if st in ("error", "max_connections", "not_authorized"):
                    raise ProviderError("forbidden", f"massive stream: {str(m.get('message', st))[:200]}",
                                        provider=self.name)
        raise ProviderError("provider_unavailable", "massive stream did not authenticate", provider=self.name,
                            retryable=True)

    async def stream(self, ids: list[str], client: httpx.AsyncClient | None = None) -> AsyncIterator[Quote | Bar]:
        """AM (minute aggregate) → Bar final; a repeated AM for the same minute → corrected, revision+1; T (trade)
        → Quote. Massive documents no late-correction channel for minute aggregates, so corrections after the fact
        come from re-reading bars(). `client` (the core's shared client) is used only to backfill after reconnect."""
        if not ids or len(ids) > 50:
            raise ProviderError("invalid_input", "1–50 instrument ids", provider=self.name)
        symmap = {c.parse_instrument_id(i, self.name)[1]: i for i in ids}
        url = self.stream_url()
        last_final_end: dict[str, dt.datetime] = {}
        seen_minutes: set[tuple[str, dt.datetime]] = set()
        attempt = 0
        while True:
            try:
                async with self._connect(url) as ws:
                    await self._handshake(ws, list(symmap))
                    self.freshness.connected = True
                    self.invalid.reset()
                    if attempt and client is not None:
                        for sym, iid in symmap.items():
                            since = last_final_end.get(sym)
                            upto = c.floor_minute(self._clock())
                            if since is None or since >= upto:
                                continue
                            try:
                                bars, _ = await self.bars(client, iid, since, upto, "raw")
                            except ProviderError as e:
                                self.freshness.errors.append(f"backfill {iid} failed ({e.code})")
                                continue
                            for b in bars:
                                if b.status == "final":
                                    seen_minutes.add((iid, b.start))
                                    last_final_end[sym] = max(last_final_end.get(sym, b.end), b.end)
                                    yield b
                    attempt = 0
                    while True:
                        for m in await self._recv(ws):
                            item = self._handle(m, symmap, seen_minutes, last_final_end)
                            if item is not None:
                                yield item
            except (_Disconnected, OSError) as e:
                self.freshness.connected = False
                attempt += 1
                if attempt > self.max_reconnects:
                    raise ProviderError("provider_unavailable", "massive stream disconnected; reconnects exhausted",
                                        provider=self.name, retryable=True) from e
                await self._sleep(min(30.0, 2.0 ** (attempt - 1)))
            except ProviderError as e:
                self.freshness.connected = False
                if not e.retryable:
                    raise
                attempt += 1
                if attempt > self.max_reconnects:
                    raise
                await self._sleep(min(30.0, 2.0 ** (attempt - 1)))

    def _handle(self, m: dict[str, Any], symmap: dict[str, str], seen: set[tuple[str, dt.datetime]],
                last_final_end: dict[str, dt.datetime]) -> Quote | Bar | None:
        now = self._clock()
        ev, sym = m.get("ev"), m.get("sym")
        if ev == "status" or sym not in symmap:
            return None
        iid = symmap[sym]
        src = f"massive:{self.feed_name}"
        if ev == "T":
            px, ts, size = c.finite_positive(m.get("p")), c.nonneg_int(m.get("t")), c.nonneg_int(m.get("s", 0))
            if px is None or ts is None or size is None:
                self.invalid.drop("trade")
                return None
            at = c.from_epoch_ms(ts)
            self.freshness.touch(now, at)
            return Quote(instrument_id=iid, last_price=px, last_trade_at=at, prev_regular_close=None,
                         day_volume=None, session=mcal.session_at(at), source=src)
        if ev == "AM":
            if m.get("e") is not None and (c.nonneg_int(m.get("e")) is None or c.nonneg_int(m.get("s")) is None
                                           or m["e"] - m["s"] != 60_000):
                self.invalid.drop("bar")
                return None
            bar = self._bar(iid, m, src, now, t_key="s")
            if bar is None:
                return None
            self.freshness.touch(now, bar.end)
            key = (iid, bar.start)
            if key in seen:
                bar = self.revisions.correct(bar)
            else:
                seen.add(key)
                self.revisions.seen(bar)
                if bar.status == "final":
                    last_final_end[sym] = max(last_final_end.get(sym, bar.end), bar.end)
            cutoff = now - dt.timedelta(hours=24)
            for k in [k for k in seen if k[1] < cutoff]:
                seen.discard(k)
            return bar
        return None

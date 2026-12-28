"""Alpaca Market Data adapter (primary price provider).

Docs (checked 2026-12-28; direct fetch was blocked from the build sandbox, see docs/providers-prices.md):
- Plans/feeds:      https://docs.alpaca.markets/docs/about-market-data-api
- Historical bars:  https://docs.alpaca.markets/reference/stockbars
- Snapshots:        https://docs.alpaca.markets/reference/stocksnapshots-1
- Assets:           https://docs.alpaca.markets/reference/get-v2-assets-1
- Streaming:        https://docs.alpaca.markets/docs/real-time-stock-pricing-data
                    https://docs.alpaca.markets/docs/streaming-market-data

Feeds (env ALPACA_DATA_FEED):
- "iex" (default, free Basic plan): real-time, IEX venue only. NOT consolidated.
- "sip" (paid Algo Trader Plus): real-time consolidated tape of all US exchanges (SIP), plus FINRA TRF prints.
- "delayed_sip": consolidated, 15-minute delayed (REST only; Alpaca has no delayed SIP websocket for free users).

Credentials come only from ALPACA_API_KEY_ID / ALPACA_API_SECRET_KEY. They are sent as headers and never logged.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
import re
from typing import Any, AsyncIterator, Callable, Literal

import httpx

from ... import calendar as mcal
from ..base import Bar, Feed, FeedMode, Instrument, ProviderError, Quote
from . import common as c

log = logging.getLogger("minutelens.prices.alpaca")

DATA_HOST = "data.alpaca.markets"
STREAM_HOST = "stream.data.alpaca.markets"
TRADING_HOSTS = ("paper-api.alpaca.markets", "api.alpaca.markets")   # /v2/assets lives on the Trading API

# Alpaca asset "exchange" → ISO 10383 MIC of the primary listing.
EXCHANGE_TO_MIC = {"NASDAQ": "XNAS", "NYSE": "XNYS", "ARCA": "ARCX", "NYSEARCA": "ARCX", "BATS": "BATS",
                   "AMEX": "XASE"}
# OTC, CRYPTO, INDEX and venues without a confirmed MIC mapping (e.g. TXSE) are excluded from search.

# Alpaca's asset list has no ETF/stock flag, so asset_type is "unknown" (contract §1). The name pattern below is only a
# hint for search ranking and for `etf_guess()`; it never sets asset_type.
_ETF_NAME = re.compile(r"\b(ETF|ETFs|Exchange[- ]Traded Fund|Index Fund|SPDR|iShares|Invesco QQQ)\b", re.I)


def etf_guess(inst: Instrument) -> str | None:
    """Human-readable reason if the name looks like a fund ("name contains 'ETF'"), else None. A guess, not a fact."""
    m = _ETF_NAME.search(inst.name)
    return f"name contains '{m.group(0)}' (guess; provider has no ETF flag)" if m else None

FEEDS: dict[str, tuple[FeedMode, int, str]] = {
    "iex": ("realtime", 0, "IEX venue only (~2–3 % of US volume); not consolidated, so prices and volume can differ "
                           "from the consolidated tape"),
    "sip": ("realtime", 0, "consolidated (SIP): all US exchanges plus FINRA TRF off-exchange prints"),
    "delayed_sip": ("delayed", 900, "consolidated (SIP), 15-min delayed"),
}

ASSET_TTL = dt.timedelta(hours=24)
MAX_PAGES = 60
MAX_RANGE = dt.timedelta(days=31)
STREAM_ERRORS = {  # Alpaca websocket error codes → (contract code, retry by reconnecting?)
    400: ("invalid_input", False), 401: ("provider_not_configured", False), 402: ("provider_not_configured", False),
    403: ("provider_not_configured", False), 404: ("provider_unavailable", True),
    405: ("forbidden", False), 406: ("provider_unavailable", False), 407: ("provider_unavailable", True),
    409: ("forbidden", False), 410: ("invalid_input", False), 500: ("provider_unavailable", True),
}


def _default_connect(url: str):
    import websockets  # imported lazily so REST-only use does not need it

    return websockets.connect(url, open_timeout=15, ping_interval=20, ping_timeout=20, max_size=2 ** 22)


class _Disconnected(Exception):
    pass


class AlpacaPriceProvider:
    name = "alpaca"

    def __init__(self, *, env: dict[str, str] | None = None, clock: c.Clock = c.utcnow,
                 connect: Callable[[str], Any] | None = None,
                 sleep: Callable[[float], Any] = asyncio.sleep, max_reconnects: int = 8,
                 partial_interval_s: float = 1.0) -> None:
        e = os.environ if env is None else env
        self._key_id = (e.get("ALPACA_API_KEY_ID") or "").strip()
        self._secret = (e.get("ALPACA_API_SECRET_KEY") or "").strip()
        feed = (e.get("ALPACA_DATA_FEED") or "iex").strip().lower()
        if feed not in FEEDS:
            raise ValueError(f"ALPACA_DATA_FEED must be one of {sorted(FEEDS)}")
        self.feed_name = feed
        self._trading_host = (e.get("ALPACA_TRADING_HOST") or TRADING_HOSTS[0]).strip()
        if self._trading_host not in TRADING_HOSTS:
            raise ValueError(f"ALPACA_TRADING_HOST must be one of {TRADING_HOSTS}")
        self.hosts: tuple[str, ...] = (DATA_HOST, STREAM_HOST, self._trading_host)
        self._clock = clock
        self._connect = connect or _default_connect
        self._sleep = sleep
        self.max_reconnects = max_reconnects
        self.partial_interval_s = partial_interval_s
        self._assets: dict[str, Instrument] | None = None
        self._assets_at: dt.datetime | None = None
        self._assets_lock = asyncio.Lock()
        mode, delay, note = FEEDS[feed]
        self.base_mode: FeedMode = mode
        self.delay_seconds = delay
        self.coverage_note = note
        self.freshness = c.FreshnessMonitor(base=mode, delay_seconds=delay)
        self.revisions = c.RevisionTracker()
        self.invalid = c.InvalidRecords(self.name)

    # ------------------------------------------------------------------ config
    @property
    def last_dropped(self) -> int:
        """Invalid provider records dropped in the most recent call or stream connection (SR-16, /v1/status)."""
        return self.invalid.last

    def configured(self) -> bool:
        return bool(self._key_id and self._secret)

    def _headers(self) -> dict[str, str]:
        if not self.configured():
            raise ProviderError("provider_not_configured",
                                "set ALPACA_API_KEY_ID and ALPACA_API_SECRET_KEY on the backend", provider=self.name)
        return {"APCA-API-KEY-ID": self._key_id, "APCA-API-SECRET-KEY": self._secret, "Accept": "application/json"}

    def __repr__(self) -> str:  # never show secrets
        return f"AlpacaPriceProvider(feed={self.feed_name!r}, configured={self.configured()})"

    def feed(self, as_of: dt.datetime | None, *, live_range: bool = True) -> Feed:
        now = self._clock()
        # "closed" always reflects the market now; "stale" only applies when the range reaches the present.
        if live_range:
            mode = c.feed_mode(now, as_of, base=self.base_mode, delay_seconds=self.delay_seconds)
        else:
            mode = "closed" if mcal.session_at(now) == "closed" else self.base_mode
        return Feed(provider=self.name, mode=mode, as_of=as_of, received_at=now, delay_seconds=self.delay_seconds,
                    coverage_note=self.coverage_note)

    async def _get(self, client: httpx.AsyncClient, host: str, path: str, params: dict[str, Any] | None = None) -> Any:
        return await c.get_json(client, f"https://{host}{path}", provider=self.name, now=self._clock(),
                                params=params, headers=self._headers(), allowed_hosts=self.hosts)

    # ------------------------------------------------------------------ instruments
    def _asset_to_instrument(self, a: dict[str, Any]) -> Instrument | None:
        if a.get("class") not in ("us_equity", None) or a.get("status", "active") != "active":
            return None
        mic = EXCHANGE_TO_MIC.get(str(a.get("exchange", "")).upper())
        sym = str(a.get("symbol", "")).upper()
        if not mic or not c.INSTRUMENT_ID_RE.match(f"{mic}:{sym}"):
            return None
        name = str(a.get("name") or sym)[:200]
        return Instrument(instrument_id=f"{mic}:{sym}", symbol=sym, mic=mic, exchange_name=c.MIC_NAMES[mic],
                          name=name, asset_type="unknown",
                          active=True)

    async def _asset_index(self, client: httpx.AsyncClient) -> dict[str, Instrument]:
        async with self._assets_lock:
            now = self._clock()
            if self._assets is None or self._assets_at is None or now - self._assets_at > ASSET_TTL:
                data = await self._get(client, self._trading_host, "/v2/assets",
                                       {"status": "active", "asset_class": "us_equity"})
                if not isinstance(data, list):
                    raise ProviderError("provider_unavailable", "unexpected assets payload", provider=self.name,
                                        retryable=True)
                idx: dict[str, Instrument] = {}
                for a in data:
                    inst = self._asset_to_instrument(a) if isinstance(a, dict) else None
                    if inst:
                        idx[inst.symbol] = inst
                    elif isinstance(a, dict) and str(a.get("exchange", "")).upper() in EXCHANGE_TO_MIC:
                        self.invalid.drop("asset")   # listed venue but malformed symbol/record
                self._assets, self._assets_at = idx, now
            return self._assets

    async def search(self, client: httpx.AsyncClient, q: str, limit: int) -> list[Instrument]:
        self.invalid.reset()
        q = (q or "").strip()
        if not q or len(q) > 200 or any(ord(ch) < 32 or ord(ch) == 127 for ch in q):
            raise ProviderError("invalid_input", "query must be 1–200 printable characters", provider=self.name)
        limit = max(1, min(int(limit), 50))
        idx = await self._asset_index(client)
        qu, ql = q.upper(), q.lower()
        scored: list[tuple[int, str, Instrument]] = []
        for sym, inst in idx.items():
            nl = inst.name.lower()
            if sym == qu:
                score = 0
            elif sym.startswith(qu):
                score = 1
            elif re.search(rf"\b{re.escape(ql)}", nl):
                score = 2
            elif ql in nl:
                score = 3
            else:
                continue
            scored.append((score, sym, inst))
        scored.sort(key=lambda t: (t[0], len(t[1]), t[1]))
        return [t[2] for t in scored[:limit]]

    async def _resolve(self, client: httpx.AsyncClient, ids: list[str]) -> dict[str, str]:
        """symbol → instrument_id for ids whose MIC matches the provider's primary listing. Unknown ids are dropped;
        if none remain, raise not_found."""
        if not ids:
            raise ProviderError("invalid_input", "no instrument ids", provider=self.name)
        if len(ids) > 50:
            raise ProviderError("invalid_input", "at most 50 instrument ids", provider=self.name)
        parsed = [(i, *c.parse_instrument_id(i, self.name)) for i in ids]
        idx = await self._asset_index(client)
        out: dict[str, str] = {}
        for iid, mic, sym in parsed:
            inst = idx.get(sym)
            if inst and inst.mic == mic:
                out[sym] = iid
        if not out:
            raise ProviderError("not_found", "unknown instrument(s): " + ", ".join(ids)[:200], provider=self.name)
        return out

    # ------------------------------------------------------------------ quotes
    def _daily(self, snap: dict[str, Any]) -> list[tuple[dt.date, float, int | None]]:
        out = []
        for k in ("prevDailyBar", "dailyBar"):
            b = snap.get(k)
            if not isinstance(b, dict):
                continue
            t, close, vol = c.parse_time_or_none(b.get("t")), c.finite_positive(b.get("c")), \
                c.optional_nonneg_int(b.get("v"))
            if t is None or close is None or ("v" in b and vol is None):
                self.invalid.drop("daily_bar")
                continue
            out.append((t.astimezone(mcal.ET).date(), close, vol))
        return out

    async def quotes(self, client: httpx.AsyncClient, ids: list[str]) -> tuple[list[Quote], Feed]:
        self.invalid.reset()
        symmap = await self._resolve(client, ids)
        data = await self._get(client, DATA_HOST, "/v2/stocks/snapshots",
                               {"symbols": ",".join(symmap), "feed": self.feed_name})
        if isinstance(data, dict) and isinstance(data.get("snapshots"), dict):
            data = data["snapshots"]
        if not isinstance(data, dict):
            raise ProviderError("provider_unavailable", "unexpected snapshot payload", provider=self.name,
                                retryable=True)
        now = self._clock()
        quotes: list[Quote] = []
        newest: dt.datetime | None = None
        for sym, iid in symmap.items():
            snap = data.get(sym)
            if not isinstance(snap, dict):
                continue      # provider has no data for it: omitted, not invented
            lt = snap.get("latestTrade") if isinstance(snap.get("latestTrade"), dict) else {}
            last_at, last_px = c.parse_time_or_none(lt.get("t")), c.finite_positive(lt.get("p"))
            if lt and (last_at is None or last_px is None):
                self.invalid.drop("trade")
                last_at = last_px = None
            prev_close, day_vol = c.prev_close_for(now, self._daily(snap))
            quotes.append(Quote(instrument_id=iid, last_price=last_px,
                                last_trade_at=last_at, prev_regular_close=prev_close, day_volume=day_vol,
                                session=mcal.session_at(now), source=f"alpaca:{self.feed_name}"))
            if last_at and (newest is None or last_at > newest):
                newest = last_at
        if not quotes:
            raise ProviderError("not_found", "provider returned no data for the requested instruments",
                                provider=self.name)
        return quotes, self.feed(newest)

    # ------------------------------------------------------------------ bars
    def _bar(self, instrument_id: str, b: Any, source: str, now: dt.datetime) -> Bar | None:
        """Validated bar from an Alpaca bar record {t,o,h,l,c,v,n,vw}; None (and counted) if invalid (SR-16)."""
        if not isinstance(b, dict):
            self.invalid.drop("bar")
            return None
        t = c.parse_time_or_none(b.get("t"))
        vals = c.valid_ohlcv(b.get("o"), b.get("h"), b.get("l"), b.get("c"), b.get("v"))
        n, vw = c.optional_nonneg_int(b.get("n")), c.optional_positive(b.get("vw"))
        if t is None or vals is None or t.second or t.microsecond or (b.get("n") is not None and n is None) \
                or (b.get("vw") is not None and vw is None):
            self.invalid.drop("bar")
            return None
        return c.make_bar(instrument_id, t, *vals, source=source, now=now, trade_count=n, vwap=vw)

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
        symmap = await self._resolve(client, [instrument_id])
        sym = next(iter(symmap))
        now = self._clock()
        params: dict[str, Any] = {"symbols": sym, "timeframe": "1Min", "start": c.to_rfc3339(start),
                                  "end": c.to_rfc3339(end), "limit": 10000, "adjustment": adjustment,
                                  "feed": self.feed_name, "sort": "asc"}
        out: list[Bar] = []
        for _ in range(MAX_PAGES):
            data = await self._get(client, DATA_HOST, "/v2/stocks/bars", params)
            raw = data.get("bars") if isinstance(data, dict) else None
            if isinstance(raw, dict):
                raw = raw.get(sym) or []
            if raw is None:
                raw = []
            if not isinstance(raw, list):
                raise ProviderError("provider_unavailable", "unexpected bars payload", provider=self.name,
                                    retryable=True)
            for b in raw:
                bar = self._bar(instrument_id, b, f"alpaca:{self.feed_name}:{adjustment}", now)
                if bar is not None and start <= bar.start < end:
                    out.append(bar)
            token = data.get("next_page_token")
            if not token:
                break
            params = {**params, "page_token": token}
        else:
            raise ProviderError("provider_unavailable", "too many pages from provider", provider=self.name)
        bars = c.dedupe_sorted(out)
        as_of = bars[-1].end if bars and bars[-1].status != "partial" else (bars[-1].start if bars else None)
        live = end >= now - dt.timedelta(minutes=2)
        return bars, self.feed(as_of, live_range=live)

    # ------------------------------------------------------------------ streaming
    def stream_url(self) -> str:
        feed = "sip" if self.feed_name == "sip" else "iex"
        if self.feed_name == "delayed_sip":
            raise ProviderError("provider_unavailable", "Alpaca offers no delayed-SIP websocket; poll REST instead",
                                provider=self.name)
        return f"wss://{STREAM_HOST}/v2/{feed}"

    def _stream_error(self, msg: dict[str, Any]) -> ProviderError:
        code = int(msg.get("code", 500))
        ccode, retry = STREAM_ERRORS.get(code, ("provider_unavailable", True))
        text = str(msg.get("msg", "stream error"))[:200]
        return ProviderError(ccode, f"alpaca stream error {code}: {text}", provider=self.name, retryable=retry)

    async def _recv(self, ws) -> list[dict[str, Any]]:
        try:
            raw = await ws.recv()
        except Exception as e:  # websockets.ConnectionClosed, OSError, ...
            raise _Disconnected(type(e).__name__) from e
        try:
            msgs = json.loads(raw)
        except (TypeError, ValueError) as e:
            raise ProviderError("provider_unavailable", "malformed stream message", provider=self.name,
                                retryable=True) from e
        return msgs if isinstance(msgs, list) else [msgs]

    async def _handshake(self, ws, symbols: list[str]) -> None:
        self._headers()   # raises provider_not_configured early
        await ws.send(json.dumps({"action": "auth", "key": self._key_id, "secret": self._secret}))
        for _ in range(5):
            for m in await self._recv(ws):
                if m.get("T") == "error":
                    raise self._stream_error(m)
                if m.get("T") == "success" and m.get("msg") == "authenticated":
                    await ws.send(json.dumps({"action": "subscribe", "trades": symbols, "bars": symbols,
                                              "updatedBars": symbols}))
                    return
        raise ProviderError("provider_unavailable", "alpaca stream did not authenticate", provider=self.name,
                            retryable=True)

    async def stream(self, ids: list[str], client: httpx.AsyncClient | None = None) -> AsyncIterator[Quote | Bar]:
        """Live trades (as Quote), the in-progress minute (Bar status=partial, throttled), closed minutes
        (status=final) and late corrections from `updatedBars` (status=corrected, revision+1).

        `client` is the core's shared egress client (SR-06); the adapter never creates its own. With a client the
        adapter verifies ids against the asset list, seeds previous closes, and after a reconnect backfills final
        bars missed while disconnected through REST. Without one, ids are only syntax-checked and the core must
        backfill through bars() itself. The websocket goes only to STREAM_HOST, which is declared in `hosts`.

        Reconnects with backoff. Raises ProviderError when reconnects are exhausted or the provider refuses
        (auth, plan, limits)."""
        url = self.stream_url()
        if client is not None:
            symmap = await self._resolve(client, ids)
        else:
            if not ids or len(ids) > 50:
                raise ProviderError("invalid_input", "1–50 instrument ids", provider=self.name)
            symmap = {c.parse_instrument_id(i, self.name)[1]: i for i in ids}
        prev_close: dict[str, float | None] = {}
        if client is not None:
            try:
                qs, _ = await self.quotes(client, list(symmap.values()))
                prev_close = {q.instrument_id: q.prev_regular_close for q in qs}
            except ProviderError as e:
                log.warning("alpaca stream: could not seed previous closes (%s)", e.code)
        aggs = {sym: c.MinuteAggregator(iid, f"alpaca:{self.feed_name}") for sym, iid in symmap.items()}
        last_partial: dict[str, dt.datetime] = {}
        last_final_end: dict[str, dt.datetime] = {}
        attempt = 0
        while True:
            try:
                async with self._connect(url) as ws:
                    await self._handshake(ws, list(symmap))
                    self.freshness.connected = True
                    self.invalid.reset()
                    if attempt and client is not None:
                        async for b in self._backfill(client, symmap, last_final_end):
                            yield b
                    attempt = 0
                    while True:
                        for m in await self._recv(ws):
                            for item in self._handle(m, symmap, aggs, prev_close, last_partial, last_final_end):
                                yield item
            except _Disconnected as e:
                self.freshness.connected = False
                attempt += 1
                self.freshness.errors[:] = self.freshness.errors[-49:] + [f"{self._clock().isoformat()} disconnected ({e})"]
                if attempt > self.max_reconnects:
                    raise ProviderError("provider_unavailable", "alpaca stream disconnected; reconnects exhausted",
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
            except OSError as e:
                self.freshness.connected = False
                attempt += 1
                if attempt > self.max_reconnects:
                    raise ProviderError("provider_unavailable", "cannot connect to alpaca stream",
                                        provider=self.name, retryable=True) from e
                await self._sleep(min(30.0, 2.0 ** (attempt - 1)))

    def _handle(self, m: dict[str, Any], symmap: dict[str, str], aggs: dict[str, c.MinuteAggregator],
                prev_close: dict[str, float | None], last_partial: dict[str, dt.datetime],
                last_final_end: dict[str, dt.datetime]) -> list[Quote | Bar]:
        now = self._clock()
        kind, sym = m.get("T"), m.get("S")
        if kind == "error":
            raise self._stream_error(m)
        if kind in ("success", "subscription") or sym not in symmap:
            return []
        iid = symmap[sym]
        src = f"alpaca:{self.feed_name}"
        out: list[Quote | Bar] = []
        if kind == "t":
            t, px, size = c.parse_time_or_none(m.get("t")), c.finite_positive(m.get("p")), c.nonneg_int(m.get("s", 0))
            if t is None or px is None or size is None:
                self.invalid.drop("trade")
                return []
            self.freshness.touch(now, t)
            out.append(Quote(instrument_id=iid, last_price=px, last_trade_at=t,
                             prev_regular_close=prev_close.get(iid), day_volume=None, session=mcal.session_at(t),
                             source=src))
            agg = aggs[sym]
            agg.add(px, size, t)
            lp = last_partial.get(sym)
            if lp is None or (now - lp).total_seconds() >= self.partial_interval_s:
                pb = agg.partial(now)
                if pb:
                    last_partial[sym] = now
                    out.append(pb)
        elif kind in ("b", "u"):
            bar = self._bar(iid, m, src, now)
            if bar is None:
                return []
            self.freshness.touch(now, bar.end)
            if kind == "u":
                bar = self.revisions.correct(bar)
            else:
                self.revisions.seen(bar)
                if bar.status == "final" and (sym not in last_final_end or bar.end > last_final_end[sym]):
                    last_final_end[sym] = bar.end
            self.revisions.prune(now - dt.timedelta(hours=24))
            out.append(bar)
        return out

    async def _backfill(self, client: httpx.AsyncClient, symmap: dict[str, str],
                        last_final_end: dict[str, dt.datetime]) -> AsyncIterator[Bar]:
        now = self._clock()
        upto = c.floor_minute(now)
        for sym, iid in symmap.items():
            since = last_final_end.get(sym)
            if since is None or since >= upto:
                continue
            try:
                bars, _ = await self.bars(client, iid, since, upto, "raw")
            except ProviderError as e:
                self.freshness.errors.append(f"{now.isoformat()} backfill {iid} failed ({e.code})")
                continue
            for b in bars:
                if b.status == "final":
                    self.revisions.seen(b)
                    last_final_end[sym] = max(last_final_end.get(sym, b.end), b.end)
                    yield b

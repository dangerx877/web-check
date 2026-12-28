"""Finnhub adapter: the PRIMARY price provider (user's choice: Finnhub free).

Docs (checked 2026-12-28; finnhub.io pages were not fetchable from the build sandbox, so these are cited as the
official locations, with shapes from search-result quotes and widely published examples):
- Quote:         https://finnhub.io/docs/api/quote            GET /api/v1/quote?symbol=  → {c,d,dp,h,l,o,pc,t}
- Symbol list:   https://finnhub.io/docs/api/stock-symbols    GET /api/v1/stock/symbol?exchange=US
                 → [{currency, description, displaySymbol, figi, isin, mic, shareClassFIGI, symbol, symbol2, type}]
- Candles:       https://finnhub.io/docs/api/stock-candles    premium on current plans (free key → 403, 3rd-party)
- Trades WS:     https://finnhub.io/docs/api/websocket-trades wss://ws.finnhub.io?token=<key>
                 → {"type":"trade","data":[{"s","p","t"(ms),"v","c":[conditions]}]}, {"type":"ping"}
- Pricing:       https://finnhub.io/pricing                   free: 60 calls/min, personal use

What Finnhub free gives MinuteLens:
- Real-time last trades over the websocket. Venue coverage is NOT confirmed from an official page; a third-party
  copy of Finnhub's own spec describes the US trade stream as IEX. So it is treated as possibly single-venue.
- /quote: current price, previous close, change; no volume.
- No 1-minute history: bars() raises provider_not_configured and `history = "recorded"`, so the core serves bars
  that this adapter's stream builds from real trades (contract §14).

Credentials: FINNHUB_API_KEY from env or Docker secret. REST sends it only in the X-Finnhub-Token header. The
websocket requires it in the URL query (Finnhub has no header auth for WS), so the URL is never logged and
connection errors are re-raised without their original exception (which may contain the URL).
FINNHUB_KEY_VIA_PROXY=1 (sandbox/dev only): no key in the backend; REST sends a dummy header value that an
injecting egress proxy replaces. The websocket cannot work in that mode (a proxy cannot add a query token).
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
import os
from typing import Any, AsyncIterator, Callable, Literal

import httpx

from ... import calendar as mcal
from ..base import Bar, Feed, FeedMode, Instrument, ProviderError, Quote
from . import common as c

log = logging.getLogger("minutelens.prices.finnhub")

REST_HOST = "finnhub.io"
WS_HOST = "ws.finnhub.io"
BASE = f"https://{REST_HOST}/api/v1"
PROXY_DUMMY = "injected-by-egress-proxy"
TYPE_TO_ASSET = {"Common Stock": "stock", "ETP": "etf"}
# US primary-listing MICs we serve; OTC venues and anything unknown are excluded from search.
US_LISTING_MICS = frozenset(c.MIC_NAMES)
ASSET_TTL = dt.timedelta(hours=24)
COVERAGE = ("Finnhub trade stream (US); venue coverage not confirmed by Finnhub docs (third-party copies say IEX "
            "only), so volume may be a fraction of the consolidated tape")


def _default_connect(url: str):
    import websockets

    return websockets.connect(url, open_timeout=15, ping_interval=20, ping_timeout=20, max_size=2 ** 22)


class _Disconnected(Exception):
    pass


class FinnhubPriceProvider:
    name = "finnhub"
    history: Literal["recorded"] = "recorded"     # no provider 1-min history on the free plan: core serves recorded bars

    def __init__(self, *, env: dict[str, str] | None = None, clock: c.Clock = c.utcnow,
                 connect: Callable[[str], Any] | None = None, sleep: Callable[[float], Any] = asyncio.sleep,
                 max_reconnects: int = 8, tick_s: float = 1.0, partial_interval_s: float = 1.0,
                 grace_s: float = 2.0) -> None:
        e = os.environ if env is None else env
        self._key = (e.get("FINNHUB_API_KEY") or "").strip()
        self._via_proxy = (e.get("FINNHUB_KEY_VIA_PROXY") or "").strip() in ("1", "true", "yes")
        excl = (e.get("FINNHUB_EXCLUDED_CONDITIONS") or "").strip()
        # No official Finnhub condition table was reachable, so nothing is excluded by default; an operator can list
        # condition codes (as strings, comma-separated) whose trades must not update last price or OHLC.
        self.excluded_conditions = frozenset(x.strip() for x in excl.split(",") if x.strip())
        self.hosts: tuple[str, ...] = (REST_HOST, WS_HOST)
        self._clock = clock
        self._connect = connect or _default_connect       # the core replaces this with its guarded hook (§13.8)
        self._sleep = sleep
        self.max_reconnects = max_reconnects
        self.tick_s, self.partial_interval_s, self.grace_s = tick_s, partial_interval_s, grace_s
        self.base_mode: FeedMode = "realtime"
        self.delay_seconds = 0
        self.coverage_note = COVERAGE
        self.freshness = c.FreshnessMonitor(base="realtime")
        self.invalid = c.InvalidRecords(self.name)
        self.excluded_trades = 0
        self.builders: dict[str, c.RecordedBarBuilder] = {}
        self._assets: dict[str, Instrument] | None = None
        self._assets_at: dt.datetime | None = None
        self._assets_lock = asyncio.Lock()

    # ------------------------------------------------------------------ config
    @property
    def last_dropped(self) -> int:
        return self.invalid.last

    def configured(self) -> bool:
        return bool(self._key) or self._via_proxy

    def __repr__(self) -> str:
        return f"FinnhubPriceProvider(configured={self.configured()}, via_proxy={self._via_proxy})"

    def _headers(self) -> dict[str, str]:
        if self._key:
            return {"X-Finnhub-Token": self._key, "Accept": "application/json"}
        if self._via_proxy:
            return {"X-Finnhub-Token": PROXY_DUMMY, "Accept": "application/json"}
        raise ProviderError("provider_not_configured", "set FINNHUB_API_KEY on the backend", provider=self.name)

    def coverage_note_since(self, recorded_since: dt.datetime | None) -> str:
        """§14 note for recorded bars, e.g. '…, bars built by your MinuteLens server since 2026-12-28T14:30:00Z'."""
        since = c.to_rfc3339(recorded_since) if recorded_since else "the start of recording"
        return f"{COVERAGE}; bars built by your MinuteLens server since {since}"

    def feed(self, as_of: dt.datetime | None) -> Feed:
        now = self._clock()
        return Feed(provider=self.name, mode=c.feed_mode(now, as_of, base="realtime"), as_of=as_of, received_at=now,
                    delay_seconds=0, coverage_note=self.coverage_note)

    async def _get(self, client: httpx.AsyncClient, path: str, params: dict[str, Any]) -> Any:
        return await c.get_json(client, f"{BASE}{path}", provider=self.name, now=self._clock(), params=params,
                                headers=self._headers(), allowed_hosts=self.hosts)

    # ------------------------------------------------------------------ instruments
    def _to_instrument(self, r: Any) -> Instrument | None:
        if not isinstance(r, dict):
            self.invalid.drop("symbol")
            return None
        mic = str(r.get("mic") or "").upper()
        sym = str(r.get("symbol") or "").upper()
        if mic not in US_LISTING_MICS:
            return None                                 # OTC or unknown venue: out of scope, not invalid
        if not c.INSTRUMENT_ID_RE.match(f"{mic}:{sym}"):
            self.invalid.drop("symbol")
            return None
        cur = str(r.get("currency") or "USD").upper()
        figi = r.get("figi") if isinstance(r.get("figi"), str) and r["figi"] else None
        return Instrument(instrument_id=f"{mic}:{sym}", symbol=sym, mic=mic, exchange_name=c.MIC_NAMES[mic],
                          name=str(r.get("description") or sym)[:200],
                          asset_type=TYPE_TO_ASSET.get(str(r.get("type") or ""), "unknown"),  # type: ignore[arg-type]
                          currency=cur, figi=figi)

    async def _asset_index(self, client: httpx.AsyncClient) -> dict[str, Instrument]:
        async with self._assets_lock:
            now = self._clock()
            if self._assets is None or self._assets_at is None or now - self._assets_at > ASSET_TTL:
                data = await self._get(client, "/stock/symbol", {"exchange": "US"})
                if not isinstance(data, list):
                    raise ProviderError("provider_unavailable", "unexpected symbol-list payload", provider=self.name,
                                        retryable=True)
                idx: dict[str, Instrument] = {}
                for r in data:
                    inst = self._to_instrument(r)
                    if inst:
                        idx[inst.symbol] = inst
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
        scored = []
        for sym, inst in idx.items():
            nl = inst.name.lower()
            if sym == qu:
                score = 0
            elif sym.startswith(qu):
                score = 1
            elif f" {ql}" in f" {nl}":
                score = 2
            elif ql in nl:
                score = 3
            else:
                continue
            scored.append((score, len(sym), sym, inst))
        scored.sort(key=lambda t: t[:3])
        return [t[3] for t in scored[:limit]]

    async def _resolve(self, client: httpx.AsyncClient, ids: list[str]) -> dict[str, str]:
        if not ids or len(ids) > 50:
            raise ProviderError("invalid_input", "1–50 instrument ids", provider=self.name)
        parsed = [(i, *c.parse_instrument_id(i, self.name)) for i in ids]
        idx = await self._asset_index(client)
        out = {sym: iid for iid, mic, sym in parsed if sym in idx and idx[sym].mic == mic}
        if not out:
            raise ProviderError("not_found", "unknown instrument(s): " + ", ".join(ids)[:200], provider=self.name)
        return out

    # ------------------------------------------------------------------ quotes
    async def quotes(self, client: httpx.AsyncClient, ids: list[str]) -> tuple[list[Quote], Feed]:
        """One /quote call per symbol (free plan: 60 calls/min — the core caches quotes for 5 s).
        `pc` is Finnhub's "previous close price". Whether it is the official regular-session close could not be
        verified (live calls returned 401 before a key was saved); it is passed through as prev_regular_close and
        documented as unverified in docs/providers-prices.md."""
        self.invalid.reset()
        symmap = await self._resolve(client, ids)
        now = self._clock()
        quotes: list[Quote] = []
        newest: dt.datetime | None = None
        for sym, iid in symmap.items():
            d = await self._get(client, "/quote", {"symbol": sym})
            if not isinstance(d, dict):
                self.invalid.drop("quote")
                continue
            if d.get("t") in (0, None) and d.get("c") in (0, None):
                continue                                   # Finnhub's "no data" answer for unknown symbols
            px, ts, pc = c.finite_positive(d.get("c")), c.nonneg_int(d.get("t")), c.optional_positive(d.get("pc"))
            if px is None or not ts or (d.get("pc") not in (None, 0) and pc is None):
                self.invalid.drop("quote")
                continue
            at = dt.datetime.fromtimestamp(ts, c.UTC)
            quotes.append(Quote(instrument_id=iid, last_price=px, last_trade_at=at, prev_regular_close=pc,
                                day_volume=None, session=mcal.session_at(now), source="finnhub:quote"))
            if newest is None or at > newest:
                newest = at
        if not quotes:
            raise ProviderError("not_found", "provider returned no data for the requested instruments",
                                provider=self.name)
        return quotes, self.feed(newest)

    # ------------------------------------------------------------------ bars
    async def bars(self, client: httpx.AsyncClient, instrument_id: str, start: dt.datetime, end: dt.datetime,
                   adjustment: Literal["raw", "split"]) -> tuple[list[Bar], Feed]:
        """Finnhub free has no 1-minute candles (/stock/candle is premium). No request is made; the core serves
        bars recorded from the trade stream (history = "recorded")."""
        self.invalid.reset()
        c.parse_instrument_id(instrument_id, self.name)
        raise ProviderError("provider_not_configured",
                            "1-minute history not on Finnhub free; served from recorded bars", provider=self.name)

    # ------------------------------------------------------------------ streaming
    def _ws_url(self) -> str:
        if not self._key:
            raise ProviderError("provider_not_configured",
                                "the Finnhub websocket needs FINNHUB_API_KEY on the backend (a proxy cannot add the "
                                "query token)", provider=self.name)
        return str(httpx.URL(f"wss://{WS_HOST}", params={"token": self._key}))

    async def _recv(self, ws) -> list[dict[str, Any]] | None:
        """Next frame(s); None on a tick timeout (used to finalize minutes when no trade arrives)."""
        try:
            raw = await asyncio.wait_for(ws.recv(), timeout=self.tick_s)
        except (asyncio.TimeoutError, TimeoutError):
            return None
        except Exception as e:  # noqa: BLE001 - ConnectionClosed, OSError...
            raise _Disconnected(type(e).__name__) from None   # `from None`: never chain text that may hold the URL
        try:
            msg = json.loads(raw)
        except (TypeError, ValueError):
            self.invalid.drop("message")
            return []
        return msg if isinstance(msg, list) else [msg]

    def _tick(self, now: dt.datetime) -> list[Bar]:
        out: list[Bar] = []
        for b in self.builders.values():
            out.extend(b.tick(now))
        return out

    async def stream(self, ids: list[str], client: httpx.AsyncClient | None = None) -> AsyncIterator[Quote | Bar]:
        """Trades → Quote; trades → recorded 1-minute bars (§14): partial while forming, final at end + 2 s,
        corrected (revision + 1) when a late trade lands in a finalized minute. With the core's `client`, ids are
        verified against the symbol list and previous closes are seeded from /quote."""
        if not ids or len(ids) > 50:
            raise ProviderError("invalid_input", "1–50 instrument ids", provider=self.name)
        url = self._ws_url()
        if client is not None:
            symmap = await self._resolve(client, ids)
        else:
            symmap = {c.parse_instrument_id(i, self.name)[1]: i for i in ids}
        prev_close: dict[str, float | None] = {}
        if client is not None:
            try:
                qs, _ = await self.quotes(client, list(symmap.values()))
                prev_close = {q.instrument_id: q.prev_regular_close for q in qs}
            except ProviderError as e:
                log.warning("finnhub stream: could not seed previous closes (%s)", e.code)
        for sym, iid in symmap.items():
            self.builders.setdefault(sym, c.RecordedBarBuilder(iid, "finnhub:trades", grace_s=self.grace_s))
        last_partial: dict[str, dt.datetime] = {}
        attempt = 0
        while True:
            refused: ProviderError | None = None
            try:
                cm, failure = self._open(url)
                if cm is None:
                    raise failure  # type: ignore[misc]
                async with cm as ws:
                    for sym in symmap:
                        await ws.send(json.dumps({"type": "subscribe", "symbol": sym}))
                    now = self._clock()
                    self.invalid.reset()
                    self.freshness.connected = True
                    for b in self.builders.values():
                        b.connected(now)
                    attempt = 0
                    while True:
                        msgs = await self._recv(ws)
                        now = self._clock()
                        for bar in self._tick(now):
                            yield bar
                        for m in msgs or []:
                            for item in self._handle(m, symmap, prev_close, last_partial, now):
                                yield item
            except ProviderError as e:
                self._on_disconnect()
                if not e.retryable:
                    raise
                attempt += 1
                if attempt > self.max_reconnects:
                    raise
                await self._sleep(min(30.0, 2.0 ** (attempt - 1)))
                continue
            except (_Disconnected, OSError, Exception) as e:  # noqa: BLE001 - handshake errors from the ws library
                self._on_disconnect()
                refused = self._auth_error(e)
                kind = type(e).__name__
                del e
            # Raised outside the except block so no exception that may contain the tokenized URL is chained.
            if refused is not None:
                raise refused
            attempt += 1
            if attempt > self.max_reconnects:
                raise ProviderError("provider_unavailable", "finnhub stream disconnected; reconnects exhausted",
                                    provider=self.name, retryable=True)
            log.warning("finnhub stream disconnected (%s); reconnect %d", kind, attempt)
            await self._sleep(min(30.0, 2.0 ** (attempt - 1)))

    def _auth_error(self, e: BaseException) -> ProviderError | None:
        """A websocket handshake refused with 401/403 means a bad key: do not retry."""
        status = getattr(getattr(e, "response", None), "status_code", None) or getattr(e, "status_code", None)
        if status in (401, 403):
            return ProviderError("provider_not_configured", f"finnhub websocket refused the key (HTTP {status})",
                                 provider=self.name)
        return None

    def _open(self, url: str) -> tuple[Any, BaseException | None]:
        """Call the connect hook; on failure return a sanitized error (never the library's, which may hold the URL)."""
        try:
            return self._connect(url), None
        except ProviderError as pe:
            return None, ProviderError(pe.code, str(pe), provider=self.name, retryable=pe.retryable)
        except Exception as e:  # noqa: BLE001
            auth = self._auth_error(e)
            name = type(e).__name__
        return None, auth or OSError(f"websocket connect failed ({name})")

    def _on_disconnect(self) -> None:
        self.freshness.connected = False
        for b in self.builders.values():
            b.disconnected()

    def _handle(self, m: dict[str, Any], symmap: dict[str, str], prev_close: dict[str, float | None],
                last_partial: dict[str, dt.datetime], now: dt.datetime) -> list[Quote | Bar]:
        kind = m.get("type") if isinstance(m, dict) else None
        if kind == "ping":
            return []
        if kind == "error":
            msg = str(m.get("msg", "stream error"))[:200]
            low = msg.lower()
            if "invalid" in low and ("key" in low or "token" in low) or "unauthor" in low:
                raise ProviderError("provider_not_configured", f"finnhub stream: {msg}", provider=self.name)
            if "limit" in low or "subscri" in low:
                raise ProviderError("forbidden", f"finnhub stream: {msg}", provider=self.name)
            raise ProviderError("provider_unavailable", f"finnhub stream: {msg}", provider=self.name, retryable=True)
        if kind != "trade":
            return []
        data = m.get("data")
        if not isinstance(data, list):
            self.invalid.drop("trade")
            return []
        out: list[Quote | Bar] = []
        latest: dict[str, tuple[dt.datetime, float]] = {}
        touched: set[str] = set()
        for tr in data:
            if not isinstance(tr, dict) or tr.get("s") not in symmap:
                if not isinstance(tr, dict):
                    self.invalid.drop("trade")
                continue
            sym = tr["s"]
            px, ts, vol = c.finite_positive(tr.get("p")), c.nonneg_int(tr.get("t")), c.nonneg_int(tr.get("v"))
            conds = tr.get("c")
            if px is None or ts is None or vol is None or (conds is not None and not isinstance(conds, list)):
                self.invalid.drop("trade")
                continue
            if conds and self.excluded_conditions & {str(x) for x in conds}:
                self.excluded_trades += 1
                continue
            at = c.from_epoch_ms(ts)
            self.freshness.touch(now, at)
            bar = self.builders[sym].add_trade(px, vol, at, now)
            if bar is not None and bar.status == "corrected":
                out.append(bar)
            elif bar is not None:
                touched.add(sym)
            if sym not in latest or at >= latest[sym][0]:
                latest[sym] = (at, px)
        for sym, (at, px) in latest.items():
            iid = symmap[sym]
            out.append(Quote(instrument_id=iid, last_price=px, last_trade_at=at, prev_regular_close=prev_close.get(iid),
                             day_volume=None, session=mcal.session_at(at), source="finnhub:trades"))
        for sym in touched:
            lp = last_partial.get(sym)
            if lp is None or (now - lp).total_seconds() >= self.partial_interval_s:
                pb = self.builders[sym].partial(now)
                if pb is not None:
                    last_partial[sym] = now
                    out.append(pb)
        return out

"""Finnhub adapter (primary) and recorded 1-minute bars built from trades (contract §14). No network."""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging

import httpx
import pytest
import respx

from minutelens_api.providers.base import ProviderError
from minutelens_api.providers.prices import common as c
from minutelens_api.providers.prices.finnhub import PROXY_DUMMY, FinnhubPriceProvider
from prices_helpers import Clock, FakeConnector, fixture, no_sleep, utc

# asyncio_mode = "auto" (pyproject.toml) runs the async tests; sync builder tests stay sync.

KEY = "test-finnhub-key-not-real"
ENV = {"FINNHUB_API_KEY": KEY}
SYMBOLS = "https://finnhub.io/api/v1/stock/symbol"
QUOTE = "https://finnhub.io/api/v1/quote"


def prov(clock="2026-03-09T15:00:00Z", env=None, **kw) -> FinnhubPriceProvider:
    return FinnhubPriceProvider(env=ENV if env is None else env, clock=Clock(clock) if isinstance(clock, str) else clock,
                                sleep=no_sleep, **kw)


def mock_symbols(router):
    return router.get(SYMBOLS).mock(return_value=httpx.Response(200, json=fixture("finnhub_symbols.json")))


class TimedWS:
    """Each script entry is (clock time, frame | None). recv() sets the clock; None simulates a tick timeout."""

    def __init__(self, clock: Clock, script):
        self.clock, self.script, self.sent = clock, list(script), []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def send(self, msg):
        self.sent.append(json.loads(msg))

    async def recv(self):
        if not self.script:
            raise ConnectionError("closed")
        at, frame = self.script.pop(0)
        self.clock.t = utc(at)
        if frame is None:
            raise asyncio.TimeoutError()
        return json.dumps(frame)


# ------------------------------------------------------------------ configuration

async def test_missing_key_not_configured_and_no_http():
    p = prov(env={})
    assert not p.configured() and p.hosts == ("finnhub.io", "ws.finnhub.io") and p.history == "recorded"
    with respx.mock(assert_all_called=False) as router:
        route = router.route()
        async with httpx.AsyncClient() as client:
            for call in (p.search(client, "AAPL", 5), p.quotes(client, ["XNAS:AAPL"])):
                with pytest.raises(ProviderError) as ei:
                    await call
                assert ei.value.code == "provider_not_configured"
        assert route.call_count == 0
    with pytest.raises(ProviderError) as ei:
        async for _ in p.stream(["XNAS:AAPL"]):
            pass
    assert ei.value.code == "provider_not_configured"


@respx.mock
async def test_proxy_injection_mode_sends_dummy_header_and_refuses_websocket():
    route = mock_symbols(respx)
    p = prov(env={"FINNHUB_KEY_VIA_PROXY": "1"})
    assert p.configured()
    async with httpx.AsyncClient() as client:
        await p.search(client, "AAPL", 5)
    assert route.calls[0].request.headers["X-Finnhub-Token"] == PROXY_DUMMY
    with pytest.raises(ProviderError) as ei:
        async for _ in p.stream(["XNAS:AAPL"]):
            pass
    assert ei.value.code == "provider_not_configured"


# ------------------------------------------------------------------ search / quotes

@respx.mock
async def test_search_maps_mic_and_type_caches_and_counts_malformed():
    route = mock_symbols(respx)
    p = prov()
    async with httpx.AsyncClient() as client:
        aapl = (await p.search(client, "aapl", 5))[0]
        assert p.last_dropped == 2
        spy = (await p.search(client, "SPDR", 5))[0]
        tsm = (await p.search(client, "taiwan", 5))[0]
        brk = (await p.search(client, "BRK.B", 5))[0]
        assert await p.search(client, "nestle", 5) == []          # OTC (OOTC) excluded
    assert (aapl.instrument_id, aapl.asset_type, aapl.figi) == ("XNAS:AAPL", "stock", "BBG000B9XRY4")
    assert (spy.instrument_id, spy.asset_type, spy.exchange_name) == ("ARCX:SPY", "etf", "NYSE Arca")
    assert (tsm.instrument_id, tsm.asset_type) == ("XNYS:TSM", "unknown")
    assert brk.instrument_id == "XNYS:BRK.B"
    assert route.call_count == 1 and route.calls[0].request.url.params["exchange"] == "US"
    assert route.calls[0].request.headers["X-Finnhub-Token"] == KEY


@respx.mock
async def test_quote_fields_prev_close_and_unknown_or_wrong_ticker():
    mock_symbols(respx)
    qroute = respx.get(QUOTE).mock(side_effect=[httpx.Response(200, json=fixture("finnhub_quote.json")),
                                                httpx.Response(200, json=fixture("finnhub_quote_unknown.json"))])
    p = prov("2026-03-09T15:00:00Z")
    async with httpx.AsyncClient() as client:
        quotes, feed = await p.quotes(client, ["XNAS:AAPL"])
        with pytest.raises(ProviderError) as ei:                      # symbol list knows SPY, Finnhub has no data
            await p.quotes(client, ["ARCX:SPY"])
        assert ei.value.code == "not_found"
        for bad in (["XNAS:ZZZZ"], ["XNYS:AAPL"]):                   # unknown symbol; wrong MIC
            with pytest.raises(ProviderError) as ei:
                await p.quotes(client, bad)
            assert ei.value.code == "not_found"
    q = quotes[0]
    assert (q.last_price, q.prev_regular_close, q.day_volume, q.session) == (261.74, 262.58, None, "regular")
    assert q.last_trade_at == utc("2026-03-09T14:59:58Z") and q.source == "finnhub:quote"
    assert qroute.calls[0].request.url.params["symbol"] == "AAPL"
    assert feed.mode == "realtime" and "venue coverage not confirmed" in feed.coverage_note


@respx.mock
async def test_429_is_provider_unavailable_with_retry_after_and_401_not_configured():
    mock_symbols(respx)
    respx.get(QUOTE).mock(side_effect=[httpx.Response(429, json={"error": "API limit reached"}),
                                       httpx.Response(429, headers={"Retry-After": "9"}),
                                       httpx.Response(401, json={"error": "Invalid API key"})])
    p = prov()
    async with httpx.AsyncClient() as client:
        got = []
        for _ in range(3):
            with pytest.raises(ProviderError) as ei:
                await p.quotes(client, ["XNAS:AAPL"])
            got.append((ei.value.code, ei.value.retryable, ei.value.retry_after_s))
    assert got == [("provider_unavailable", True, 60.0), ("provider_unavailable", True, 9.0),
                   ("provider_not_configured", False, None)]


async def test_bars_raise_not_configured_with_recorded_history_and_make_no_request():
    p = prov()
    with respx.mock(assert_all_called=False) as router:
        route = router.route()
        async with httpx.AsyncClient() as client:
            with pytest.raises(ProviderError) as ei:
                await p.bars(client, "XNAS:AAPL", utc("2026-03-09T14:00:00Z"), utc("2026-03-09T15:00:00Z"), "raw")
        assert route.call_count == 0
    assert ei.value.code == "provider_not_configured" and "recorded bars" in str(ei.value)
    assert p.history == "recorded"
    assert "since 2026-03-09T14:30:00Z" in p.coverage_note_since(utc("2026-03-09T14:30:00Z"))


# ------------------------------------------------------------------ stream → recorded bars

async def run_session(caplog=None):
    clock = Clock("2026-03-09T14:04:30Z")
    ws = TimedWS(clock, fixture("finnhub_ws_session.json"))
    conn = FakeConnector([ws])
    p = FinnhubPriceProvider(env=ENV, clock=clock, connect=conn, sleep=no_sleep, max_reconnects=0,
                             partial_interval_s=0)
    items = []
    with pytest.raises(ProviderError) as ei:
        async for item in p.stream(["XNAS:AAPL"]):
            items.append((clock(), item))
    return p, ws, conn, items, ei.value


async def test_stream_builds_bars_from_trades_with_partial_final_and_correction(caplog):
    caplog.set_level(logging.DEBUG)
    p, ws, conn, items, err = await run_session()
    assert ws.sent == [{"type": "subscribe", "symbol": "AAPL"}]
    assert conn.urls == [f"wss://ws.finnhub.io/?token={KEY}"] or conn.urls == [f"wss://ws.finnhub.io?token={KEY}"]
    bars = [(t, b) for t, b in items if hasattr(b, "status")]
    finals = [b for _, b in bars if b.status == "final"]
    # 14:04 began before the connection: shown partial, never final. 14:06/14:07 had no trades: no bar.
    assert [b.start.strftime("%H:%M") for b in finals] == ["14:05", "14:08"]
    b5 = finals[0]
    assert (b5.open, b5.high, b5.low, b5.close, b5.volume, b5.trade_count) == (100.0, 101.0, 99.5, 100.5, 36, 4)
    assert (b5.start, b5.end, b5.session, b5.revision) == (utc("2026-03-09T14:05:00Z"), utc("2026-03-09T14:06:00Z"),
                                                           "regular", 0)
    # final only once end + 2 s had passed (emitted on the 14:06:02.5 tick, not the 14:06:01 one)
    t_final = next(t for t, b in bars if b is b5)
    assert t_final == utc("2026-03-09T14:06:02.5Z")
    partials_5 = [b for _, b in bars if b.status == "partial" and b.start == b5.start]
    assert partials_5 and all(t < utc("2026-03-09T14:06:02Z") for t, b in bars if b in partials_5)
    assert any(b.status == "partial" and b.start == utc("2026-03-09T14:04:00Z") for _, b in bars)
    corr = [b for _, b in bars if b.status == "corrected"]
    assert len(corr) == 1 and (corr[0].revision, corr[0].high, corr[0].close, corr[0].volume) == (1, 102.0, 102.0, 40)
    quotes = [q for _, q in items if not hasattr(q, "status")]
    assert quotes[1].last_price == 101.0                          # latest trade of a multi-trade message
    assert p.invalid.counts["trade"] == 1                          # malformed price dropped and counted
    assert p.builders["AAPL"].incomplete >= 1
    assert err.code == "provider_unavailable"
    assert KEY not in caplog.text and KEY not in str(err) and KEY not in repr(p)


async def test_stream_stale_detection():
    p, *_ = await run_session()
    assert p.freshness.mode(utc("2026-03-09T14:09:00Z")) == "realtime"   # last trade received 14:08:03
    assert p.freshness.mode(utc("2026-03-09T14:10:04Z")) == "stale"      # > 2 × 60 s, regular session
    assert p.freshness.mode(utc("2026-03-09T22:00:00Z")) == "realtime"   # post session: not judged stale
    assert p.freshness.mode(utc("2026-03-10T01:00:00Z")) == "closed"


async def test_excluded_conditions_do_not_update_bars_or_last():
    clock = Clock("2026-03-09T14:04:30Z")
    script = [["2026-03-09T14:05:01Z", {"type": "trade", "data": [
        {"s": "AAPL", "p": 100.0, "t": 1773065100100, "v": 10, "c": ["1"]},
        {"s": "AAPL", "p": 150.0, "t": 1773065100200, "v": 99, "c": ["12"]}]}],
        ["2026-03-09T14:06:03Z", None]]
    p = FinnhubPriceProvider(env=dict(ENV, FINNHUB_EXCLUDED_CONDITIONS="12"), clock=clock,
                             connect=FakeConnector([TimedWS(clock, script)]), sleep=no_sleep, max_reconnects=0)
    items = []
    with pytest.raises(ProviderError):
        async for it in p.stream(["XNAS:AAPL"]):
            items.append(it)
    final = [b for b in items if getattr(b, "status", "") == "final"][0]
    assert (final.high, final.volume) == (100.0, 10) and p.excluded_trades == 1
    assert [q.last_price for q in items if not hasattr(q, "status")] == [100.0]


async def test_stream_error_message_invalid_key_not_retried():
    clock = Clock("2026-03-09T15:00:00Z")
    conn = FakeConnector([TimedWS(clock, [["2026-03-09T15:00:01Z", {"type": "error", "msg": "Invalid API key"}]])])
    p = FinnhubPriceProvider(env=ENV, clock=clock, connect=conn, sleep=no_sleep)
    with pytest.raises(ProviderError) as ei:
        async for _ in p.stream(["XNAS:AAPL"]):
            pass
    assert ei.value.code == "provider_not_configured" and len(conn.urls) == 1


async def test_websocket_handshake_401_is_not_configured_and_hides_url(caplog):
    class Refused(Exception):
        def __init__(self, url):
            super().__init__(f"server rejected WebSocket connection to {url}: HTTP 401")
            self.response = type("R", (), {"status_code": 401})()

    class Conn:
        def __call__(self, url):
            raise Refused(url)

    caplog.set_level(logging.DEBUG)
    p = FinnhubPriceProvider(env=ENV, clock=Clock("2026-03-09T15:00:00Z"), connect=Conn(), sleep=no_sleep)
    with pytest.raises(ProviderError) as ei:
        async for _ in p.stream(["XNAS:AAPL"]):
            pass
    # connect() errors are converted without chaining (the original message contains the tokenized URL)
    assert ei.value.code == "provider_not_configured"
    chain = [ei.value, ei.value.__cause__, ei.value.__context__]
    assert all(KEY not in str(x) for x in chain if x is not None) and KEY not in caplog.text


# ------------------------------------------------------------------ builder rules (DST, session boundaries, gaps)

def build(trades, *, connected, ticks):
    b = c.RecordedBarBuilder("XNAS:AAPL", "finnhub:trades")
    b.connected(utc(connected))
    out = []
    events = [(utc(t), ("trade", p, v, utc(at))) for t, p, v, at in trades] + [(utc(t), ("tick",)) for t in ticks]
    for now, ev in sorted(events, key=lambda e: e[0]):
        if ev[0] == "trade":
            r = b.add_trade(ev[1], ev[2], ev[3], now)
            if r is not None and r.status == "corrected":
                out.append(r)
        else:
            out.extend(b.tick(now))
    return b, out


def test_session_boundaries_0930_and_1600_and_dst():
    # 2026-03-09 (EDT): 09:30 ET = 13:30Z, 16:00 ET = 20:00Z
    _, out = build([("2026-03-09T13:29:59.5Z", 1.0, 1, "2026-03-09T13:29:59.400Z"),
                    ("2026-03-09T13:30:00.2Z", 1.1, 1, "2026-03-09T13:30:00.100Z"),
                    ("2026-03-09T19:59:30Z", 1.2, 1, "2026-03-09T19:59:29Z"),
                    ("2026-03-09T20:00:10Z", 1.3, 1, "2026-03-09T20:00:05Z")],
                   connected="2026-03-09T13:00:00Z", ticks=["2026-03-09T13:31:05Z", "2026-03-09T20:01:05Z"])
    assert [(b.start.strftime("%H:%M"), b.session) for b in out] == [
        ("13:29", "pre"), ("13:30", "regular"), ("19:59", "regular"), ("20:00", "post")]
    # 2026-11-02 (EST, Monday after fall-back): 09:30 ET = 14:30Z
    _, out = build([("2026-11-02T14:29:30Z", 1.0, 1, "2026-11-02T14:29:20Z"),
                    ("2026-11-02T14:30:30Z", 1.0, 1, "2026-11-02T14:30:20Z")],
                   connected="2026-11-02T14:00:00Z", ticks=["2026-11-02T14:31:05Z"])
    assert [b.session for b in out] == ["pre", "regular"]


def test_minutes_without_trades_get_no_bar_and_late_first_trade_is_a_correction():
    b, out = build([("2026-03-09T14:05:10Z", 1.0, 1, "2026-03-09T14:05:09Z"),
                    ("2026-03-09T14:08:10Z", 1.0, 1, "2026-03-09T14:08:09Z"),
                    ("2026-03-09T14:08:30Z", 2.0, 3, "2026-03-09T14:06:59Z")],   # late, for the empty 14:06
                   connected="2026-03-09T14:00:00Z", ticks=["2026-03-09T14:06:03Z", "2026-03-09T14:07:03Z",
                                                             "2026-03-09T14:09:03Z"])
    assert [(x.start.strftime("%H:%M"), x.status, x.revision) for x in out] == [
        ("14:05", "final", 0), ("14:06", "corrected", 1), ("14:08", "final", 0)]


def test_disconnect_drops_open_minute_and_late_trade_past_retention():
    b = c.RecordedBarBuilder("XNAS:AAPL", "t", retention=dt.timedelta(minutes=30))
    b.connected(utc("2026-03-09T14:00:00Z"))
    assert b.add_trade(1.0, 1, utc("2026-03-09T14:05:10Z"), utc("2026-03-09T14:05:11Z")).status == "partial"
    b.disconnected()
    assert b.tick(utc("2026-03-09T14:07:00Z")) == [] and b.incomplete == 1
    b.connected(utc("2026-03-09T14:05:40Z"))
    assert b.add_trade(1.0, 1, utc("2026-03-09T14:05:45Z"), utc("2026-03-09T14:05:46Z")) is None   # known-incomplete
    assert b.add_trade(1.0, 1, utc("2026-03-09T13:00:00Z"), utc("2026-03-09T14:06:00Z")) is None
    assert b.late_unapplied == 1

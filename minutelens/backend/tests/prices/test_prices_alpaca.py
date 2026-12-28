"""Alpaca adapter against doc-shaped synthetic responses (respx); no network, no real credentials."""
from __future__ import annotations

import json
import logging

import httpx
import pytest
import respx

from minutelens_api.providers.base import ProviderError
from minutelens_api.providers.prices.alpaca import AlpacaPriceProvider, etf_guess
from prices_helpers import FAKE_ALPACA_ENV, SECRETS, Clock, FakeConnector, FakeWS, fixture, no_sleep, utc

pytestmark = pytest.mark.asyncio

ASSETS = "https://paper-api.alpaca.markets/v2/assets"
BARS = "https://data.alpaca.markets/v2/stocks/bars"
SNAP = "https://data.alpaca.markets/v2/stocks/snapshots"


def prov(clock="2026-03-09T15:00:00Z", **kw) -> AlpacaPriceProvider:
    return AlpacaPriceProvider(env=dict(FAKE_ALPACA_ENV, **kw.pop("env", {})), clock=Clock(clock), sleep=no_sleep,
                               **kw)


def mock_assets(router):
    return router.get(ASSETS).mock(return_value=httpx.Response(200, json=fixture("alpaca_assets.json")))


# ------------------------------------------------------------------ configuration / credentials

async def test_missing_credentials_not_configured_and_no_http():
    p = AlpacaPriceProvider(env={}, clock=Clock("2026-03-09T15:00:00Z"))
    assert p.configured() is False and p.last_dropped == 0
    assert "IEX venue only" in p.coverage_note
    with respx.mock(assert_all_called=False) as router:
        route = router.route()
        async with httpx.AsyncClient() as client:
            for call in (p.search(client, "AAPL", 5), p.quotes(client, ["XNAS:AAPL"]),
                         p.bars(client, "XNAS:AAPL", utc("2026-03-09T14:00:00Z"), utc("2026-03-09T15:00:00Z"), "raw")):
                with pytest.raises(ProviderError) as ei:
                    await call
                assert ei.value.code == "provider_not_configured"
        assert route.call_count == 0


async def test_hosts_declared_and_feed_modes():
    p = prov()
    assert set(p.hosts) == {"data.alpaca.markets", "stream.data.alpaca.markets", "paper-api.alpaca.markets"}
    sip = prov(env={"ALPACA_DATA_FEED": "sip"})
    assert sip.base_mode == "realtime" and "consolidated" in sip.coverage_note
    d = prov(env={"ALPACA_DATA_FEED": "delayed_sip"})
    assert d.base_mode == "delayed" and d.delay_seconds == 900
    with pytest.raises(ValueError):
        prov(env={"ALPACA_DATA_FEED": "all_exchanges"})
    assert all(v not in repr(p) for v in FAKE_ALPACA_ENV.values())


# ------------------------------------------------------------------ search / identity

@respx.mock
async def test_search_maps_primary_listing_mic_and_ranks_exact_ticker_first():
    route = mock_assets(respx)
    p = prov()
    async with httpx.AsyncClient() as client:
        res = await p.search(client, "aapl", 5)
        assert [i.instrument_id for i in res][0] == "XNAS:AAPL"
        assert p.last_dropped == 1                                  # malformed asset record in this call
        spy = (await p.search(client, "SPDR", 5))[0]
        # Alpaca has no ETF flag: asset_type is "unknown"; the name hint is exposed separately as a guess.
        assert (spy.instrument_id, spy.asset_type, spy.exchange_name) == ("ARCX:SPY", "unknown", "NYSE Arca")
        assert "guess" in etf_guess(spy) and etf_guess(res[0]) is None
        assert p.last_dropped == 0                                  # cached list: nothing dropped in this call
        assert (await p.search(client, "IBM", 1))[0].instrument_id == "XNYS:IBM"
        assert (await p.search(client, "momentum", 1))[0].instrument_id == "BATS:MTUM"
        assert (await p.search(client, "imperial", 1))[0].instrument_id == "XASE:IMO"
        assert await p.search(client, "nestle", 5) == []          # OTC excluded
        apple = await p.search(client, "apple", 5)
        assert {i.symbol for i in apple} == {"AAPL", "APLE"}
    assert route.call_count == 1                                     # asset list cached
    assert route.calls[0].request.headers["APCA-API-KEY-ID"] == FAKE_ALPACA_ENV["ALPACA_API_KEY_ID"]
    assert p.invalid.counts.get("asset") == 1                      # malformed symbol dropped and counted


@respx.mock
async def test_wrong_or_unknown_ticker():
    mock_assets(respx)
    snap = respx.get(SNAP)
    p = prov()
    async with httpx.AsyncClient() as client:
        for bad in (["XNAS:ZZZZ"], ["XNYS:AAPL"]):                   # unknown symbol; right symbol, wrong MIC
            with pytest.raises(ProviderError) as ei:
                await p.quotes(client, bad)
            assert ei.value.code == "not_found"
        for malformed in (["AAPL"], ["xnas:aapl"], ["XNAS:AAPL&x=1"], ["XNAS:" + "A" * 13]):
            with pytest.raises(ProviderError) as ei:
                await p.quotes(client, malformed)
            assert ei.value.code == "invalid_input"
        with pytest.raises(ProviderError) as ei:
            await p.search(client, "a\x00b", 5)
        assert ei.value.code == "invalid_input"
    assert snap.call_count == 0


# ------------------------------------------------------------------ bars

@respx.mock
async def test_bars_pagination_sessions_missing_minutes_and_params():
    mock_assets(respx)
    route = respx.get(BARS).mock(side_effect=[httpx.Response(200, json=fixture("alpaca_bars_page1.json")),
                                              httpx.Response(200, json=fixture("alpaca_bars_page2.json"))])
    p = prov("2026-03-09T18:00:00Z")
    async with httpx.AsyncClient() as client:
        bars, feed = await p.bars(client, "XNAS:AAPL", utc("2026-03-09T13:28:00Z"), utc("2026-03-09T13:34:00Z"), "raw")
    starts = [b.start.strftime("%H:%M") for b in bars]
    assert starts == ["13:28", "13:29", "13:30", "13:31", "13:33"]      # 13:32 stays missing
    assert [b.session for b in bars] == ["pre", "pre", "regular", "regular", "regular"]
    assert all(b.status == "final" and b.revision == 0 for b in bars)
    assert all((b.end - b.start).total_seconds() == 60 for b in bars)
    assert bars[2].trade_count == 510 and bars[2].vwap == pytest.approx(187.66)
    assert bars[0].source == "alpaca:iex:raw"
    q1, q2 = route.calls[0].request.url.params, route.calls[1].request.url.params
    assert q1["symbols"] == "AAPL" and q1["timeframe"] == "1Min" and q1["feed"] == "iex"
    assert q1["adjustment"] == "raw" and q1["start"] == "2026-03-09T13:28:00Z" and "page_token" not in q1
    assert q2["page_token"] == "QUFQTHxNfDIwMjYtMDMtMDlUMTM6MzA6MDBa"
    assert feed.provider == "alpaca" and feed.mode == "realtime" and feed.as_of == utc("2026-03-09T13:34:00Z")
    assert feed.coverage_note.startswith("IEX venue only")


@respx.mock
async def test_split_adjustment_is_explicit():
    mock_assets(respx)
    route = respx.get(BARS).mock(return_value=httpx.Response(200, json=fixture("alpaca_bars_page2.json")))
    p = prov("2026-03-09T18:00:00Z")
    async with httpx.AsyncClient() as client:
        bars, _ = await p.bars(client, "XNAS:AAPL", utc("2026-03-09T13:30:00Z"), utc("2026-03-09T13:40:00Z"), "split")
        with pytest.raises(ProviderError):
            await p.bars(client, "XNAS:AAPL", utc("2026-03-09T13:30:00Z"), utc("2026-03-09T13:40:00Z"), "all")
    assert route.calls[0].request.url.params["adjustment"] == "split"
    assert all(b.source == "alpaca:iex:split" for b in bars)


@respx.mock
async def test_in_progress_minute_is_partial_never_final():
    mock_assets(respx)
    respx.get(BARS).mock(return_value=httpx.Response(200, json=fixture("alpaca_bars_page2.json")))
    p = prov("2026-03-09T13:33:40Z")                                 # inside the 13:33 minute
    async with httpx.AsyncClient() as client:
        bars, feed = await p.bars(client, "XNAS:AAPL", utc("2026-03-09T13:30:00Z"), utc("2026-03-09T13:34:00Z"), "raw")
    assert [b.status for b in bars] == ["final", "partial"]
    assert feed.as_of == utc("2026-03-09T13:33:00Z")
    assert feed.mode == "realtime"


@respx.mock
async def test_holiday_returns_no_bars_and_nothing_is_filled():
    mock_assets(respx)
    respx.get(BARS).mock(return_value=httpx.Response(200, json={"bars": {}, "next_page_token": None}))
    p = prov("2026-11-26T18:00:00Z")
    async with httpx.AsyncClient() as client:
        bars, feed = await p.bars(client, "XNAS:AAPL", utc("2026-11-26T14:30:00Z"), utc("2026-11-26T17:00:00Z"), "raw")
    assert bars == [] and feed.mode == "closed" and feed.as_of is None


@respx.mock
async def test_early_close_bars_classified_regular_then_post():
    mock_assets(respx)
    body = {"bars": {"AAPL": [
        {"t": "2026-11-27T17:59:00Z", "o": 1.0, "h": 1.0, "l": 1.0, "c": 1.0, "v": 10},
        {"t": "2026-11-27T18:00:00Z", "o": 1.0, "h": 1.0, "l": 1.0, "c": 1.0, "v": 10},
        {"t": "2026-11-27T22:00:00Z", "o": 1.0, "h": 1.0, "l": 1.0, "c": 1.0, "v": 10}]}, "next_page_token": None}
    respx.get(BARS).mock(return_value=httpx.Response(200, json=body))
    p = prov("2026-11-28T12:00:00Z")
    async with httpx.AsyncClient() as client:
        bars, feed = await p.bars(client, "XNAS:AAPL", utc("2026-11-27T17:00:00Z"), utc("2026-11-27T23:00:00Z"), "raw")
    assert [b.session for b in bars] == ["regular", "post", "closed"]
    assert feed.mode == "closed"                                     # Saturday now: market closed


@respx.mock
async def test_invalid_records_dropped_and_counted_never_repaired():
    mock_assets(respx)
    respx.get(BARS).mock(return_value=httpx.Response(200, json=fixture("alpaca_bars_invalid.json")))
    p = prov("2026-03-09T18:00:00Z")
    async with httpx.AsyncClient() as client:
        bars, _ = await p.bars(client, "XNAS:AAPL", utc("2026-03-09T14:00:00Z"), utc("2026-03-09T14:10:00Z"), "raw")
    assert [(b.start.strftime("%H:%M"), b.close, b.volume) for b in bars] == [("14:06", 189.6, 300)]
    assert p.invalid.counts["bar"] == 6 and p.last_dropped == 7      # + 1 malformed asset in the same call


@respx.mock
async def test_stale_when_market_open_and_no_update_for_two_intervals():
    mock_assets(respx)
    respx.get(BARS).mock(return_value=httpx.Response(200, json=fixture("alpaca_bars_page2.json")))
    p = prov("2026-03-09T13:36:30Z")                                 # last bar ended 13:34 → 2.5 min old
    async with httpx.AsyncClient() as client:
        _, feed = await p.bars(client, "XNAS:AAPL", utc("2026-03-09T13:30:00Z"), utc("2026-03-09T13:37:00Z"), "raw")
    assert feed.mode == "stale"
    p2 = prov("2026-03-09T13:35:30Z")                                # 1.5 min old → fine
    async with httpx.AsyncClient() as client:
        _, feed2 = await p2.bars(client, "XNAS:AAPL", utc("2026-03-09T13:30:00Z"), utc("2026-03-09T13:36:00Z"), "raw")
    assert feed2.mode == "realtime"


# ------------------------------------------------------------------ quotes

@respx.mock
async def test_quotes_prev_regular_close_picks_the_right_daily_bar_premarket():
    mock_assets(respx)
    route = respx.get(SNAP).mock(return_value=httpx.Response(200, json=fixture("alpaca_snapshots.json")))
    p = prov("2026-03-10T12:00:00Z")                                 # Tue 08:00 ET pre-market
    async with httpx.AsyncClient() as client:
        quotes, feed = await p.quotes(client, ["XNAS:AAPL", "ARCX:SPY"])
    aapl, spy = quotes
    assert aapl.instrument_id == "XNAS:AAPL" and aapl.last_price == 189.10
    assert aapl.last_trade_at == utc("2026-03-10T11:59:58.123456Z")   # ns truncated, not rounded
    assert aapl.prev_regular_close == 188.75                         # Monday's close, from dailyBar
    assert aapl.day_volume is None                                   # no bar for Tuesday yet: not invented
    assert aapl.session == "pre"
    assert spy.last_price is None and spy.last_trade_at is None and spy.prev_regular_close == 584.0
    assert p.invalid.counts["trade"] == 1 and p.last_dropped == 2    # + 1 malformed asset in the same call
    assert route.calls[0].request.url.params["symbols"] == "AAPL,SPY"
    assert feed.mode == "realtime" and feed.as_of == aapl.last_trade_at


@respx.mock
async def test_quotes_during_regular_session_use_prev_daily_bar():
    mock_assets(respx)
    respx.get(SNAP).mock(return_value=httpx.Response(200, json=fixture("alpaca_snapshots.json")))
    p = prov("2026-03-09T15:00:00Z")                                 # Monday regular session
    async with httpx.AsyncClient() as client:
        quotes, feed = await p.quotes(client, ["XNAS:AAPL"])
    assert quotes[0].prev_regular_close == 186.40 and quotes[0].day_volume == 1250000
    assert quotes[0].session == "regular"


# ------------------------------------------------------------------ HTTP failures

@respx.mock
async def test_429_maps_to_provider_unavailable_with_retry_after():   # contract §13.6
    mock_assets(respx)
    respx.get(SNAP).mock(side_effect=[
        httpx.Response(429, headers={"Retry-After": "7"}, json={"message": "too many requests"}),
        httpx.Response(429, headers={"X-RateLimit-Reset": str(int(utc("2026-03-09T15:00:30Z").timestamp()))})])
    p = prov()
    async with httpx.AsyncClient() as client:
        with pytest.raises(ProviderError) as ei:
            await p.quotes(client, ["XNAS:AAPL"])
        assert (ei.value.code, ei.value.retryable, ei.value.retry_after_s) == ("provider_unavailable", True, 7.0)
        with pytest.raises(ProviderError) as ei:
            await p.quotes(client, ["XNAS:AAPL"])
        assert ei.value.retry_after_s == pytest.approx(30.0)


@respx.mock
@pytest.mark.parametrize("status", [500, 502, 503, 504])
async def test_5xx_maps_to_provider_unavailable(status):
    mock_assets(respx)
    respx.get(BARS).mock(return_value=httpx.Response(status, text="upstream down"))
    p = prov()
    async with httpx.AsyncClient() as client:
        with pytest.raises(ProviderError) as ei:
            await p.bars(client, "XNAS:AAPL", utc("2026-03-09T14:00:00Z"), utc("2026-03-09T14:30:00Z"), "raw")
    assert ei.value.code == "provider_unavailable" and ei.value.retryable


@respx.mock
async def test_network_error_and_auth_and_plan_errors():
    respx.get(ASSETS).mock(side_effect=httpx.ConnectError("boom"))
    p = prov()
    async with httpx.AsyncClient() as client:
        with pytest.raises(ProviderError) as ei:
            await p.search(client, "AAPL", 5)
        assert ei.value.code == "provider_unavailable" and ei.value.retryable
    respx.get(ASSETS).mock(return_value=httpx.Response(401, json={"message": "unauthorized."}))
    async with httpx.AsyncClient() as client:
        with pytest.raises(ProviderError) as ei:
            await p.search(client, "AAPL", 5)
        assert ei.value.code == "provider_not_configured"
    mock_assets(respx)
    respx.get(BARS).mock(return_value=httpx.Response(
        403, json={"message": "subscription does not permit querying recent SIP data"}))
    async with httpx.AsyncClient() as client:
        with pytest.raises(ProviderError) as ei:
            await p.bars(client, "XNAS:AAPL", utc("2026-03-09T14:00:00Z"), utc("2026-03-09T14:30:00Z"), "raw")
        assert ei.value.code == "forbidden"


@respx.mock
async def test_secrets_never_in_errors_logs_or_repr(caplog):
    caplog.set_level(logging.DEBUG)
    mock_assets(respx)
    respx.get(SNAP).mock(return_value=httpx.Response(500))
    p = prov()
    async with httpx.AsyncClient() as client:
        with pytest.raises(ProviderError) as ei:
            await p.quotes(client, ["XNAS:AAPL"])
    blob = caplog.text + str(ei.value) + repr(p) + repr(ei.value.__dict__)
    for s in SECRETS:
        assert s not in blob


# ------------------------------------------------------------------ streaming

def frames():
    return fixture("alpaca_stream_messages.json")


async def collect(gen, n):
    out = []
    async for item in gen:
        out.append(item)
        if len(out) >= n:
            break
    await gen.aclose()
    return out


async def test_stream_trades_partial_final_and_late_corrections():
    clock = Clock("2026-03-09T14:05:10.5Z")
    ws = FakeWS(frames())
    conn = FakeConnector([ws])
    p = AlpacaPriceProvider(env=FAKE_ALPACA_ENV, clock=clock, connect=conn, sleep=no_sleep, max_reconnects=0)
    items = await collect(p.stream(["XNAS:AAPL"]), 5)
    assert conn.urls == ["wss://stream.data.alpaca.markets/v2/iex"]
    assert ws.sent[0] == {"action": "auth", "key": FAKE_ALPACA_ENV["ALPACA_API_KEY_ID"],
                          "secret": FAKE_ALPACA_ENV["ALPACA_API_SECRET_KEY"]}
    assert ws.sent[1] == {"action": "subscribe", "trades": ["AAPL"], "bars": ["AAPL"], "updatedBars": ["AAPL"]}
    quote, partial, final, corr1, corr2 = items
    assert quote.last_price == 188.0 and quote.session == "regular" and quote.instrument_id == "XNAS:AAPL"
    assert partial.status == "partial" and partial.start == utc("2026-03-09T14:05:00Z") and partial.close == 188.0
    assert final.status == "final" and final.revision == 0 and final.start == utc("2026-03-09T14:04:00Z")
    assert (corr1.status, corr1.revision, corr1.volume) == ("corrected", 1, 5200)
    assert (corr2.status, corr2.revision, corr2.volume) == ("corrected", 2, 5300)
    assert p.freshness.mode(clock()) == "realtime"
    clock.advance(121)
    assert p.freshness.mode(clock()) == "stale"                      # > 2 × 60 s without an update, market open


async def test_stream_invalid_bar_dropped_then_disconnect_exhausts_reconnects():
    clock = Clock("2026-03-09T14:05:10.5Z")
    p = AlpacaPriceProvider(env=FAKE_ALPACA_ENV, clock=clock, connect=FakeConnector([FakeWS(frames())]),
                            sleep=no_sleep, max_reconnects=1)
    got = []
    with pytest.raises(ProviderError) as ei:
        async for item in p.stream(["XNAS:AAPL"]):
            got.append(item)
    assert len(got) == 5                                             # the high<low bar was not yielded
    assert p.invalid.counts["bar"] == 1
    assert ei.value.code == "provider_unavailable"


async def test_stream_auth_failure_is_not_retried():
    conn = FakeConnector([FakeWS([[{"T": "success", "msg": "connected"}],
                                  [{"T": "error", "code": 402, "msg": "auth failed"}]])])
    p = AlpacaPriceProvider(env=FAKE_ALPACA_ENV, clock=Clock("2026-03-09T15:00:00Z"), connect=conn, sleep=no_sleep)
    with pytest.raises(ProviderError) as ei:
        await collect(p.stream(["XNAS:AAPL"]), 1)
    assert ei.value.code == "provider_not_configured" and len(conn.urls) == 1
    conn = FakeConnector([FakeWS([[{"T": "success", "msg": "connected"}],
                                  [{"T": "error", "code": 409, "msg": "insufficient subscription"}]])])
    p = AlpacaPriceProvider(env=FAKE_ALPACA_ENV, clock=Clock("2026-03-09T15:00:00Z"), connect=conn, sleep=no_sleep)
    with pytest.raises(ProviderError) as ei:
        await collect(p.stream(["XNAS:AAPL"]), 1)
    assert ei.value.code == "forbidden"


async def test_stream_missing_credentials():
    p = AlpacaPriceProvider(env={}, clock=Clock("2026-03-09T15:00:00Z"),
                            connect=FakeConnector([FakeWS([[{"T": "success", "msg": "connected"}]])]))
    with pytest.raises(ProviderError) as ei:
        await collect(p.stream(["XNAS:AAPL"]), 1)
    assert ei.value.code == "provider_not_configured"


@respx.mock
async def test_stream_reconnect_backfills_missed_final_bars_with_core_client(monkeypatch):
    mock_assets(respx)
    respx.get(SNAP).mock(return_value=httpx.Response(200, json=fixture("alpaca_snapshots.json")))
    backfill = {"bars": {"AAPL": [
        {"t": "2026-03-09T14:05:00Z", "o": 188.0, "h": 188.3, "l": 187.9, "c": 188.2, "v": 4000},
        {"t": "2026-03-09T14:07:00Z", "o": 188.2, "h": 188.4, "l": 188.1, "c": 188.3, "v": 3000}]},
        "next_page_token": None}
    bars_route = respx.get(BARS).mock(return_value=httpx.Response(200, json=backfill))
    clock = Clock("2026-03-09T14:05:10.5Z")
    first = FakeWS(frames()[:5])                                     # up to the first final bar, then drops
    second = FakeWS(frames()[:3] + [[{"T": "b", "S": "AAPL", "o": 188.3, "h": 188.5, "l": 188.2, "c": 188.4,
                                      "v": 900, "t": "2026-03-09T14:08:00Z"}]])

    class Conn(FakeConnector):
        def __call__(self, url):
            if len(self.urls) == 1:
                clock.t = utc("2026-03-09T14:09:05Z")               # time passes while disconnected
            return super().__call__(url)

    async with httpx.AsyncClient() as client:
        # SR-06: the adapter must not create its own httpx client.
        def forbid(*a, **k):
            raise AssertionError("adapter created its own httpx.AsyncClient")
        monkeypatch.setattr(httpx, "AsyncClient", forbid)
        p = AlpacaPriceProvider(env=FAKE_ALPACA_ENV, clock=clock, connect=Conn([first, second]), sleep=no_sleep,
                                max_reconnects=2)
        items = await collect(p.stream(["XNAS:AAPL"], client=client), 6)
    assert items[0].prev_regular_close == 186.40                     # seeded from the snapshot
    bars = [i for i in items if getattr(i, "status", None) == "final"]
    assert [b.start.strftime("%H:%M") for b in bars] == ["14:04", "14:05", "14:07", "14:08"]   # 14:06 stays missing
    q = bars_route.calls[0].request.url.params
    assert q["start"] == "2026-03-09T14:05:00Z" and q["end"] == "2026-03-09T14:09:00Z"

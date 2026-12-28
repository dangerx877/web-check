"""Massive (ex-Polygon.io) adapter against doc-shaped synthetic responses (respx); no network."""
from __future__ import annotations

import logging

import httpx
import pytest
import respx

from minutelens_api.providers.base import ProviderError
from minutelens_api.providers.prices.massive import MassivePriceProvider
from prices_helpers import FAKE_MASSIVE_ENV, SECRETS, Clock, FakeConnector, FakeWS, fixture, no_sleep, utc

pytestmark = pytest.mark.asyncio

API = "https://api.massive.com"
TICKERS = API + "/v3/reference/tickers"
SNAP = API + "/v2/snapshot/locale/us/markets/stocks/tickers"
AGGS_PREFIX = API + "/v2/aggs/ticker/AAPL/range/1/minute/"


def prov(clock="2026-11-02T16:00:00Z", env=None, **kw) -> MassivePriceProvider:
    return MassivePriceProvider(env=dict(FAKE_MASSIVE_ENV, **(env or {})), clock=Clock(clock), sleep=no_sleep, **kw)


def mock_tickers(router):
    return router.get(TICKERS).mock(return_value=httpx.Response(200, json=fixture("massive_tickers.json")))


async def test_missing_key_not_configured_and_no_http():
    p = MassivePriceProvider(env={})
    assert not p.configured()
    with respx.mock(assert_all_called=False) as router:
        route = router.route()
        async with httpx.AsyncClient() as client:
            with pytest.raises(ProviderError) as ei:
                await p.quotes(client, ["XNAS:AAPL"])
        assert ei.value.code == "provider_not_configured" and route.call_count == 0


async def test_hosts_and_modes():
    d = prov()
    assert d.hosts == ("api.massive.com", "delayed.massive.com") and d.base_mode == "delayed"
    assert d.delay_seconds == 900 and "15-min delayed" in d.coverage_note
    r = prov(env={"MASSIVE_FEED": "realtime"})
    assert r.hosts == ("api.massive.com", "socket.massive.com") and r.base_mode == "realtime"
    assert r.stream_url() == "wss://socket.massive.com/stocks"


@respx.mock
async def test_search_uses_encoded_params_maps_mic_and_type():
    route = mock_tickers(respx)
    p = prov()
    async with httpx.AsyncClient() as client:
        res = await p.search(client, "AAPL & co/../x?y=1", 10)
    req = route.calls[0].request
    assert req.url.path == "/v3/reference/tickers"                  # SR-11: user text never enters the path
    assert req.url.params["search"] == "AAPL & co/../x?y=1"
    assert req.headers["Authorization"] == "Bearer " + FAKE_MASSIVE_ENV["MASSIVE_API_KEY"]
    assert "apiKey" not in str(req.url)
    assert [(i.instrument_id, i.asset_type) for i in res] == [("XNAS:AAPL", "stock"), ("XNAS:AAPU", "etf")]
    assert p.last_dropped == 0                                       # warrant is skipped by type, not invalid
    assert res[0].cik == "0000320193" and res[0].figi == "BBG000B9XRY4" and res[0].currency == "USD"


@respx.mock
async def test_bars_pagination_via_validated_next_url_dst_fall_back_and_gap():
    mock_tickers(respx)
    route = respx.get(url__startswith=AGGS_PREFIX).mock(side_effect=[
        httpx.Response(200, json=fixture("massive_aggs_page1.json")),
        httpx.Response(200, json=fixture("massive_aggs_page2.json"))])
    p = prov("2026-11-02T18:00:00Z")
    async with httpx.AsyncClient() as client:
        bars, feed = await p.bars(client, "XNAS:AAPL", utc("2026-11-02T14:28:00Z"), utc("2026-11-02T14:36:00Z"), "raw")
    assert [b.start.strftime("%H:%M") for b in bars] == ["14:28", "14:29", "14:30", "14:32"]   # 14:31 missing
    assert [b.session for b in bars] == ["pre", "pre", "regular", "regular"]
    first, second = route.calls[0].request.url, route.calls[1].request.url
    assert first.path.endswith(f"/{int(utc('2026-11-02T14:28:00Z').timestamp() * 1000)}/"
                               f"{int(utc('2026-11-02T14:36:00Z').timestamp() * 1000) - 1}")
    assert first.params["adjusted"] == "false" and first.params["sort"] == "asc"
    assert second.params["cursor"] == "bGltaXQ9MiZzb3J0PWFzYw" and "apiKey" not in str(second)
    assert feed.mode == "delayed" and feed.delay_seconds == 900 and bars[0].source == "massive:delayed:raw"


@respx.mock
async def test_next_url_to_foreign_host_is_refused():
    mock_tickers(respx)
    page = fixture("massive_aggs_page1.json")
    page["next_url"] = "https://evil.example.com/v2/aggs/ticker/AAPL/range/1/minute/1/2?cursor=x"
    respx.get(url__startswith=AGGS_PREFIX).mock(return_value=httpx.Response(200, json=page))
    p = prov("2026-11-02T18:00:00Z")
    async with httpx.AsyncClient() as client:
        with pytest.raises(ProviderError) as ei:
            await p.bars(client, "XNAS:AAPL", utc("2026-11-02T14:28:00Z"), utc("2026-11-02T14:36:00Z"), "split")
    assert ei.value.code == "provider_unavailable"


@respx.mock
async def test_wrong_mic_or_unknown_ticker_not_found():
    respx.get(TICKERS).mock(side_effect=[httpx.Response(200, json=fixture("massive_tickers.json")),
                                         httpx.Response(200, json={"results": [], "status": "OK", "count": 0})])
    aggs = respx.get(url__startswith=API + "/v2/aggs/")
    p = prov()
    async with httpx.AsyncClient() as client:
        for iid in ("XNYS:AAPL", "XNAS:ZZZZ"):
            with pytest.raises(ProviderError) as ei:
                await p.bars(client, iid, utc("2026-11-02T14:28:00Z"), utc("2026-11-02T14:36:00Z"), "raw")
            assert ei.value.code == "not_found"
    assert aggs.call_count == 0


@respx.mock
async def test_quotes_snapshot_and_unknown_symbol():
    route = respx.get(SNAP).mock(side_effect=[httpx.Response(200, json=fixture("massive_snapshot.json")),
                                              httpx.Response(200, json={"status": "OK", "count": 0, "tickers": []})])
    p = prov("2026-11-02T14:33:30Z")
    async with httpx.AsyncClient() as client:
        quotes, feed = await p.quotes(client, ["XNAS:AAPL"])
        with pytest.raises(ProviderError) as ei:
            await p.quotes(client, ["XNAS:ZZZZ"])
    q = quotes[0]
    assert (q.last_price, q.prev_regular_close, q.day_volume, q.session) == (201.60, 200.40, 3100000, "regular")
    assert q.last_trade_at == utc("2026-11-02T14:33:20Z")
    assert route.calls[0].request.url.params["tickers"] == "AAPL"
    assert feed.mode == "delayed"                                    # 10 s old, delay-adjusted: not stale
    assert ei.value.code == "not_found"


@respx.mock
async def test_rate_limit_server_error_and_plan_forbidden(caplog):
    caplog.set_level(logging.DEBUG)
    respx.get(SNAP).mock(side_effect=[httpx.Response(429, headers={"Retry-After": "12"}),
                                      httpx.Response(503),
                                      httpx.Response(403, json={"status": "NOT_AUTHORIZED",
                                                                "message": "You are not entitled to this data."})])
    p = prov()
    async with httpx.AsyncClient() as client:
        codes = []
        for _ in range(3):
            with pytest.raises(ProviderError) as ei:
                await p.quotes(client, ["XNAS:AAPL"])
            codes.append((ei.value.code, ei.value.retryable, ei.value.retry_after_s))
    assert codes == [("provider_unavailable", True, 12.0), ("provider_unavailable", True, None), ("forbidden", False, None)]
    for s in SECRETS:
        assert s not in caplog.text


async def test_stream_am_bars_trades_corrections_and_invalid_span():
    clock = Clock("2026-11-02T14:41:06Z")
    ws = FakeWS(fixture("massive_ws_messages.json"))
    conn = FakeConnector([ws])
    p = MassivePriceProvider(env=dict(FAKE_MASSIVE_ENV), clock=clock, connect=conn, sleep=no_sleep, max_reconnects=0)
    got = []
    with pytest.raises(ProviderError):
        async for item in p.stream(["XNAS:AAPL"]):
            got.append(item)
    assert conn.urls == ["wss://delayed.massive.com/stocks"]
    assert ws.sent == [{"action": "auth", "params": FAKE_MASSIVE_ENV["MASSIVE_API_KEY"]},
                       {"action": "subscribe", "params": "AM.AAPL,T.AAPL"}]
    bar, quote, corr = got
    assert (bar.status, bar.revision, bar.start, bar.session) == ("final", 0, utc("2026-11-02T14:40:00Z"), "regular")
    assert quote.last_price == 201.55 and quote.last_trade_at == utc("2026-11-02T14:41:05Z")
    assert (corr.status, corr.revision, corr.volume) == ("corrected", 1, 4200)
    assert p.invalid.counts["bar"] == 1 and p.last_dropped == 1


async def test_stream_auth_failed():
    conn = FakeConnector([FakeWS([[{"ev": "status", "status": "connected"}],
                                  [{"ev": "status", "status": "auth_failed", "message": "authentication failed"}]])])
    p = MassivePriceProvider(env=dict(FAKE_MASSIVE_ENV), clock=Clock("2026-11-02T15:00:00Z"), connect=conn,
                             sleep=no_sleep)
    with pytest.raises(ProviderError) as ei:
        async for _ in p.stream(["XNAS:AAPL"]):
            pass
    assert ei.value.code == "provider_not_configured" and len(conn.urls) == 1

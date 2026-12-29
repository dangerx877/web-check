"""Shared helpers: validation (SR-16), egress guard (SR-06/SR-11), redaction (SR-07), freshness, time parsing."""
from __future__ import annotations

import math

import httpx
import pytest
import respx

from minutelens_api.providers.base import ProviderError
from minutelens_api.providers.prices import build_price_providers
from minutelens_api.providers.prices import common as c
from prices_helpers import utc


@pytest.mark.parametrize("rec,ok", [
    ((1.0, 2.0, 0.5, 1.5, 10), True),
    ((1.0, 2.0, 0.5, 1.5, 0), True),
    ((1.0, 0.5, 2.0, 1.5, 10), False),           # high < low
    ((3.0, 2.0, 0.5, 1.5, 10), False),           # open above high
    ((1.0, 2.0, 0.5, 0.4, 10), False),           # close below low
    ((0.0, 2.0, 0.5, 1.5, 10), False),           # zero price
    ((-1.0, 2.0, 0.5, 1.5, 10), False),
    ((math.nan, 2.0, 0.5, 1.5, 10), False),
    ((math.inf, 2.0, 0.5, 1.5, 10), False),
    (("1.0", 2.0, 0.5, 1.5, 10), False),         # strings are not coerced
    ((True, 2.0, 0.5, 1.5, 10), False),
    ((1.0, 2.0, 0.5, 1.5, -1), False),
    ((1.0, 2.0, 0.5, 1.5, 1.5), False),          # fractional volume: dropped, not rounded
    ((1.0, 2.0, 0.5, 1.5, None), False),
])
def test_valid_ohlcv_strict(rec, ok):
    assert (c.valid_ohlcv(*rec) is not None) is ok


def test_timestamp_parsing_keeps_precision_and_truncates_nanos():
    assert c.parse_rfc3339("2026-03-09T14:03:25Z") == utc("2026-03-09T14:03:25Z")
    assert c.parse_rfc3339("2026-03-09T14:03:59.999999999Z").minute == 3
    assert c.parse_rfc3339("2026-03-09T10:03:25-04:00") == utc("2026-03-09T14:03:25Z")
    assert c.parse_time_or_none("2026-03-09 14:03") is None
    assert c.parse_time_or_none(12345) is None
    assert c.from_epoch_ns(1793630000123456789) == utc("2026-11-02T14:33:20.123456Z")
    assert c.to_rfc3339(utc("2026-03-09T14:03:25.123Z")) == "2026-03-09T14:03:25.123000Z"


def test_make_bar_rejects_off_minute_and_marks_current_minute_partial():
    with pytest.raises(ValueError):
        c.make_bar("XNAS:AAPL", utc("2026-03-09T14:03:30Z"), 1, 1, 1, 1, 1, source="t", now=utc("2026-03-09T15:00:00Z"))
    b = c.make_bar("XNAS:AAPL", utc("2026-03-09T14:59:00Z"), 1, 1, 1, 1, 1, source="t",
                   now=utc("2026-03-09T14:59:59Z"), status="final")
    assert b.status == "partial" and b.end == utc("2026-03-09T15:00:00Z")


def test_feed_mode_stale_closed_delayed():
    open_now = utc("2026-03-09T15:00:00Z")
    assert c.feed_mode(open_now, utc("2026-03-09T14:59:00Z"), base="realtime") == "realtime"
    assert c.feed_mode(open_now, utc("2026-03-09T14:57:59Z"), base="realtime") == "stale"
    assert c.feed_mode(open_now, None, base="realtime") == "stale"
    # delayed feed: data 16 min old is normal
    assert c.feed_mode(open_now, utc("2026-03-09T14:44:00Z"), base="delayed", delay_seconds=900) == "delayed"
    assert c.feed_mode(open_now, utc("2026-03-09T14:40:00Z"), base="delayed", delay_seconds=900) == "stale"
    assert c.feed_mode(utc("2026-11-26T15:00:00Z"), None, base="realtime") == "closed"      # Thanksgiving
    assert c.feed_mode(utc("2026-03-09T12:00:00Z"), None, base="realtime") == "realtime"    # pre: not judged stale


def test_redaction():
    h = c.redact_headers({"APCA-API-KEY-ID": "k", "APCA-API-SECRET-KEY": "s", "Authorization": "Bearer x",
                          "Accept": "application/json"})
    assert h == {"APCA-API-KEY-ID": "[REDACTED]", "APCA-API-SECRET-KEY": "[REDACTED]",
                 "Authorization": "[REDACTED]", "Accept": "application/json"}
    assert c.redact_url("https://api.massive.com/v2/x?cursor=a&apiKey=SECRET1") == \
        "https://api.massive.com/v2/x?cursor=a&apiKey=[REDACTED]"


@pytest.mark.asyncio
async def test_get_json_refuses_undeclared_host_query_strings_and_http():
    with respx.mock(assert_all_called=False) as router:
        route = router.route()
        async with httpx.AsyncClient() as client:
            for url in ("https://evil.example.com/x", "https://data.alpaca.markets/x?symbols=AAPL",
                        "http://data.alpaca.markets/x"):
                with pytest.raises(ProviderError):
                    await c.get_json(client, url, provider="t", now=utc("2026-03-09T15:00:00Z"),
                                     allowed_hosts=("data.alpaca.markets",))
        assert route.call_count == 0


@pytest.mark.asyncio
async def test_malformed_json_is_provider_unavailable():
    with respx.mock() as router:
        router.get("https://data.alpaca.markets/x").mock(return_value=httpx.Response(200, text="<html>"))
        async with httpx.AsyncClient() as client:
            with pytest.raises(ProviderError) as ei:
                await c.get_json(client, "https://data.alpaca.markets/x", provider="t",
                                 now=utc("2026-03-09T15:00:00Z"), allowed_hosts=("data.alpaca.markets",))
    assert ei.value.code == "provider_unavailable"


def test_registry_reads_env_only_and_never_creates_clients(monkeypatch):
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **k: (_ for _ in ()).throw(AssertionError("client")))
    only = build_price_providers({})
    assert [(p.name, p.configured()) for p in only] == [("alpaca", False)]        # user's choice: Alpaca primary
    allp = build_price_providers({"FINNHUB_API_KEY": "x", "ALPACA_API_KEY_ID": "a", "ALPACA_API_SECRET_KEY": "b",
                                  "MASSIVE_API_KEY": "m"})
    assert [p.name for p in allp] == ["alpaca", "massive"]     # a Finnhub key alone does not switch prices
    assert all(p.configured() for p in allp)
    fh = build_price_providers({"MINUTELENS_PRICE_PROVIDER": "finnhub", "FINNHUB_API_KEY": "x"})
    assert [p.name for p in fh] == ["finnhub"]
    assert {h for p in fh for h in p.hosts} == {"finnhub.io", "ws.finnhub.io"}
    assert [p.name for p in build_price_providers({"MINUTELENS_PRICE_PROVIDER": "bogus"})] == ["alpaca"]


def test_minute_aggregator_partial_and_late_trades():
    agg = c.MinuteAggregator("XNAS:AAPL", "t")
    agg.add(10.0, 5, utc("2026-03-09T14:05:01Z"))
    agg.add(11.0, 5, utc("2026-03-09T14:05:20Z"))
    agg.add(9.5, 5, utc("2026-03-09T14:04:59Z"))      # late trade for the closed minute: ignored here
    b = agg.partial(utc("2026-03-09T14:05:30Z"))
    assert (b.status, b.open, b.high, b.low, b.close, b.volume) == ("partial", 10.0, 11.0, 10.0, 11.0, 10)
    assert agg.partial(utc("2026-03-09T14:06:00Z")) is None          # minute over: provider's bar replaces it

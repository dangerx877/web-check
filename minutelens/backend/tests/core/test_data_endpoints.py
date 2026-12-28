import datetime as dt

from minutelens_api.providers.base import ProviderError

from .conftest import T0, make_bar


async def test_quotes_shape_and_change(client, auth):
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.status_code == 200
    body = r.json()
    q = body["quotes"][0]
    assert set(q) == {"instrument_id", "last_price", "last_trade_at", "prev_regular_close", "change", "change_pct",
                      "day_volume", "session", "source", "feed"}
    assert q["change"] == 1.0 and q["change_pct"] == 1.0
    assert q["last_trade_at"] == "2026-03-09T14:09:55Z"
    f = body["feed"]
    assert set(f) >= {"provider", "mode", "as_of", "received_at", "delay_seconds", "coverage_note"}
    assert f["mode"] == "realtime" and f.get("outage") is None


async def test_provider_outage_reports_outage_no_fake_data(client, auth, price):
    price.fail = ProviderError("provider_unavailable", "HTTP 503", provider="fakeprice", retryable=True)
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.status_code == 503
    err = r.json()["error"]
    assert err["code"] == "provider_unavailable" and err["provider"] == "fakeprice" and err["retryable"] is True
    assert "quotes" not in r.json()
    r = await client.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-03-09T13:30:00Z",
                                             "to": "2026-03-09T14:00:00Z"}, headers=auth)
    assert r.status_code == 503 and "bars" not in r.json()
    st = (await client.get("/v1/status", headers=auth)).json()
    fp = next(p for p in st["providers"] if p["name"] == "fakeprice")
    assert fp["healthy"] is False and fp["outage"]["provider"] == "fakeprice"


async def test_outage_with_last_real_quote_is_stale_and_flagged(client, auth, price, clock, core):
    r1 = (await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)).json()
    price.fail = ProviderError("provider_unavailable", "down", provider="fakeprice", retryable=True)
    clock.advance(seconds=30)
    core.cache.clear()
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.status_code == 200
    body = r.json()
    assert body["feed"]["mode"] == "stale" and body["feed"]["outage"]["provider"] == "fakeprice"
    q = body["quotes"][0]
    assert q["last_price"] == r1["quotes"][0]["last_price"]          # the real stored value, not invented
    assert q["last_trade_at"] == r1["quotes"][0]["last_trade_at"]    # its true as-of time


async def test_not_configured(client, auth, price):
    price.is_configured = False
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.status_code == 503 and r.json()["error"]["code"] == "provider_not_configured"


async def test_stale_feed_when_no_update_for_two_intervals(client, auth, price, clock):
    price.as_of = clock() - dt.timedelta(seconds=121)     # market open (Mon 10:10 ET), interval 60 s
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.json()["feed"]["mode"] == "stale"


async def test_not_stale_when_market_closed(client, auth, price, clock):
    clock.t = dt.datetime(2026, 3, 8, 15, 0, tzinfo=dt.timezone.utc)   # Sunday
    price.as_of = clock() - dt.timedelta(hours=40)
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.json()["feed"]["mode"] != "stale"


async def test_retries_then_circuit_breaker(client, auth, price, core):
    price.fail = ProviderError("provider_unavailable", "x", provider="fakeprice", retryable=True)
    for i in range(2):
        core.cache.clear()
        await client.get("/v1/quotes", params={"ids": f"XNAS:B{i}"}, headers=auth)
    assert len([c for c in price.calls if c[0] == "quotes"]) == 5          # 3 attempts, then 2 (breaker opens at 5)
    r = await client.get("/v1/quotes", params={"ids": "XNAS:C1"}, headers=auth)
    assert r.status_code == 503 and r.json()["error"]["retry_after_s"] >= 1
    assert len([c for c in price.calls if c[0] == "quotes"]) == 5          # circuit open: provider not called


async def test_rate_limited_upstream_not_retried(client, auth, price):
    price.fail = ProviderError("rate_limited", "429", provider="fakeprice", retry_after_s=30)
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.status_code == 503 and r.json()["error"]["retry_after_s"] == 30
    assert len(price.calls) == 1


async def test_bars_filters_sessions_and_keeps_gaps(client, auth, price):
    s = dt.datetime(2026, 3, 9, 14, 0, tzinfo=dt.timezone.utc)
    price.bars_data["XNAS:AAPL"] = [make_bar("XNAS:AAPL", s, 100.0), make_bar("XNAS:AAPL", s + dt.timedelta(minutes=2), 101.0),
                                    make_bar("XNAS:AAPL", s + dt.timedelta(minutes=9), 102.0, status="partial")]
    r = await client.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-03-09T14:00:00Z",
                                             "to": "2026-03-09T14:10:00Z"}, headers=auth)
    body = r.json()
    assert r.status_code == 200 and body["adjustment"] == "raw"
    assert [b["start"] for b in body["bars"]] == ["2026-03-09T14:00:00Z", "2026-03-09T14:02:00Z", "2026-03-09T14:09:00Z"]
    assert body["bars"][1]["end"] == "2026-03-09T14:03:00Z"
    assert body["bars"][2]["status"] == "partial"
    r = await client.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-03-09T14:00:00Z",
                                             "to": "2026-03-09T14:10:00Z", "sessions": "pre"}, headers=auth)
    assert r.json()["bars"] == []


async def test_bar_revision_never_goes_backwards(core, price):
    s = dt.datetime(2026, 3, 9, 14, 0, tzinfo=dt.timezone.utc)
    from minutelens_api.core import bar_json
    feed = {"provider": "fakeprice"}
    ch, _ = core.market.put_bars("fakeprice", "raw", [bar_json(make_bar("XNAS:AAPL", s, 100.0), feed)], 0)
    assert len(ch) == 1
    ch, norm = core.market.put_bars("fakeprice", "raw", [bar_json(make_bar("XNAS:AAPL", s, 100.5), feed)], 1)
    assert ch[0]["status"] == "corrected" and ch[0]["revision"] == 1
    ch, norm = core.market.put_bars("fakeprice", "raw", [bar_json(make_bar("XNAS:AAPL", s, 100.5), feed)], 2)
    assert ch == [] and norm[0]["revision"] == 1 and norm[0]["status"] == "corrected"


async def test_instrument_search(client, auth):
    r = await client.get("/v1/instruments/search", params={"q": "apple"}, headers=auth)
    assert r.status_code == 200
    inst = r.json()["instruments"][0]
    assert inst["instrument_id"] == "XNAS:AAPL" and inst["mic"] == "XNAS" and inst["currency"] == "USD"
    assert inst["aliases"] == ["Apple"]


async def test_calendar(client, auth):
    r = await client.get("/v1/calendar", params={"from": "2026-11-25", "to": "2026-11-30"}, headers=auth)
    assert r.status_code == 200, r.text
    days = {d["date"]: d for d in r.json()["days"]}
    assert days["2026-11-26"]["status"] == "holiday"            # Thanksgiving
    assert days["2026-11-27"]["status"] == "early_close"
    assert days["2026-11-25"]["regular_open_utc"] == "2026-11-25T14:30:00Z"


async def test_status_lists_providers(client, auth, tokens):
    r = await client.get("/v1/status", headers=auth)
    body = r.json()
    assert body["device_id"] == tokens["device_id"]
    names = {(p["name"], p["kind"]) for p in body["providers"]}
    assert names == {("fakeprice", "prices"), ("fakenews", "news")}
    fn = next(p for p in body["providers"] if p["name"] == "fakenews")
    assert fn["search_mode"] == "keyword" and fn["last_dropped"] == 0
    assert body["retention_days"]["stories"] == 90
    assert "key" not in r.text.lower().replace("keyword", "")

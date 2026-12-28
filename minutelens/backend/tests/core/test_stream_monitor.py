import asyncio
import datetime as dt
import json

from minutelens_api.providers.base import ProviderError

from .conftest import make_bar, raw_story

UTC = dt.timezone.utc


def parse_sse(text: str) -> list[dict]:
    events = []
    for block in text.split("\n\n"):
        ev: dict = {}
        for line in block.splitlines():
            if line.startswith(":"):
                ev.setdefault("comments", []).append(line)
                continue
            k, _, v = line.partition(": ")
            ev[k] = v
        if ev:
            events.append(ev)
    return events


def quote(iid: str, price: float) -> dict:
    return {"instrument_id": iid, "last_price": price}


async def test_sse_resume_after_last_event_id(client, auth, core):
    evs = [core.bus.publish("quote", quote("XNAS:AAPL", 100 + i), ids={"XNAS:AAPL"}) for i in range(3)]
    core.bus.publish("quote", quote("XNAS:MSFT", 1), ids={"XNAS:MSFT"})       # other instrument: filtered out
    r = await client.get("/v1/stream", params={"ids": "XNAS:AAPL"},
                         headers={**auth, "Last-Event-ID": str(evs[0].id)})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    events = parse_sse(r.text)
    status = next(e for e in events if e.get("event") == "status")
    assert json.loads(status["data"])["resumed"] is True
    replayed = [e for e in events if e.get("event") == "quote"]
    assert [int(e["id"]) for e in replayed] == [evs[1].id, evs[2].id]
    assert [json.loads(e["data"])["last_price"] for e in replayed] == [101, 102]
    assert any("comments" in e for e in events)                               # heartbeat
    assert json.loads(events[-1]["data"])["closing"] == "shutdown"


async def test_sse_resync_when_id_too_old(client, auth, core):
    core.bus.publish("quote", quote("XNAS:AAPL", 1), ids={"XNAS:AAPL"})
    r = await client.get("/v1/stream", params={"ids": "XNAS:AAPL"}, headers={**auth, "Last-Event-ID": "5"})
    status = json.loads(parse_sse(r.text)[0]["data"])
    assert status["resync"] is True and status["resumed"] is False


async def test_sse_live_events_and_news(client, auth, core, app, news, clock):
    async def later():
        await asyncio.sleep(0.1)
        core.bus.publish("bar", {"instrument_id": "XNAS:AAPL", "close": 1}, ids={"XNAS:AAPL"})
        news.items = [raw_story("n9", "Unlinked macro headline about rates today", clock())]
        await app.state.monitor.poll_news_once(news)
    t = asyncio.create_task(later())
    r = await client.get("/v1/stream", params={"ids": "XNAS:AAPL"}, headers=auth)
    await t
    events = parse_sse(r.text)
    assert any(e.get("event") == "bar" for e in events)
    ids = [int(e["id"]) for e in events if "id" in e and e.get("event") in ("bar", "news", "quote")]
    assert ids == sorted(ids)


async def test_sse_closes_at_access_expiry(client, auth, clock, settings):
    settings.sse_max_seconds = 5

    async def expire():
        await asyncio.sleep(0.1)
        clock.advance(minutes=16)
    t = asyncio.create_task(expire())
    r = await client.get("/v1/stream", headers=auth)
    await t
    assert json.loads(parse_sse(r.text)[-1]["data"])["closing"] == "access_expired"


async def test_sse_closes_after_revocation(client, auth, core, tokens, settings):
    settings.sse_max_seconds = 5

    async def revoke():
        await asyncio.sleep(0.1)
        core.auth.revoke_device(tokens["device_id"], core.now_ms())
    t = asyncio.create_task(revoke())
    r = await client.get("/v1/stream", headers=auth)
    await t
    assert json.loads(parse_sse(r.text)[-1]["data"])["closing"] == "revoked"


async def test_sse_max_two_streams_per_device(client, auth):
    async def third():
        await asyncio.sleep(0.2)
        return await client.get("/v1/stream", headers=auth)
    res = await asyncio.gather(client.get("/v1/stream", headers=auth), client.get("/v1/stream", headers=auth), third())
    assert json.loads(parse_sse(res[2].text)[0]["data"])["closing"] == "too_many_streams"   # contract §13.5
    assert all("closing" not in json.loads(parse_sse(r.text)[0]["data"]) for r in res[:2])


async def test_stream_item_handling_and_backfill_after_reconnect(app, core, price, clock):
    mon = app.state.monitor
    s = dt.datetime(2026, 3, 9, 14, 0, tzinfo=UTC)
    mon.handle_price_item(price, make_bar("XNAS:AAPL", s, 100.0))
    mon.handle_price_item(price, make_bar("XNAS:AAPL", s + dt.timedelta(minutes=1), 100.1, status="partial"))
    assert core.market.last_bar_end_ms("XNAS:AAPL", "fakeprice") is not None
    # disconnected for minutes 14:01..14:04; provider has them (and a corrected 14:00)
    price.bars_data["XNAS:AAPL"] = [make_bar("XNAS:AAPL", s, 99.9, status="corrected", revision=1)] + \
        [make_bar("XNAS:AAPL", s + dt.timedelta(minutes=i), 100 + i) for i in range(1, 5)]
    before = core.bus.seq
    n = await mon.backfill(price, ["XNAS:AAPL"])
    assert n == 4
    published = [e for e in core.bus.buf if e.id > before]
    assert [json.loads(e.data)["start"] for e in published] == [
        "2026-03-09T14:01:00Z", "2026-03-09T14:02:00Z", "2026-03-09T14:03:00Z", "2026-03-09T14:04:00Z"]
    assert ("bars", ("XNAS:AAPL", s + dt.timedelta(minutes=1), clock())) in price.calls


async def test_price_loop_stream_failure_falls_back_and_backfills(app, core, price, settings):
    settings.watch_ids = ["XNAS:AAPL"]
    settings.quote_poll_s = 0.05
    s = dt.datetime(2026, 3, 9, 14, 0, tzinfo=UTC)
    price.stream_items = [make_bar("XNAS:AAPL", s, 100.0)]
    price.stream_error = ProviderError("provider_unavailable", "ws closed", provider="fakeprice", retryable=True)
    mon = app.state.monitor
    task = asyncio.create_task(mon._price_loop())
    await asyncio.sleep(0.3)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    types = {e.type for e in core.bus.buf}
    assert "bar" in types and "quote" in types               # stream bar + fallback poll quotes
    assert any(c[0] == "bars" for c in price.calls)           # backfill after the drop
    assert core.tracker.get("fakeprice").outage_since_ms is not None or core.tracker.get("fakeprice").last_ok_ms
    cov = core.db.all("SELECT status FROM coverage WHERE provider='fakeprice'")
    assert {r["status"] for r in cov} >= {"outage"}

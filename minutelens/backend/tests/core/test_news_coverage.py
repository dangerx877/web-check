import datetime as dt

from minutelens_api import timeutil
from minutelens_api.providers.base import Instrument, ProviderError

from .conftest import raw_story

UTC = dt.timezone.utc
ET_EXAMPLE_PUB = dt.datetime(2026, 3, 9, 14, 3, 25, tzinfo=UTC)      # 10:03:25 ET
ET_EXAMPLE_RECV = dt.datetime(2026, 3, 9, 14, 5, 10, tzinfo=UTC)     # 10:05:10 ET


def _seed_universe(core):
    core.stories.upsert_instruments([Instrument("XNAS:AAPL", "AAPL", "XNAS", "Nasdaq", "Apple Inc.", "stock",
                                                aliases=("Apple",), cik="0000320193")], core.now_ms())


async def test_first_received_at_stamped_at_receipt_and_never_changed(app, core, news, clock):
    _seed_universe(core)
    mon = app.state.monitor
    clock.t = ET_EXAMPLE_RECV
    news.items = [raw_story("n1", "Apple Inc. shares jump after $AAPL product launch", ET_EXAMPLE_PUB)]
    assert await mon.poll_news_once(news) == 1
    st = core.stories.search(q=None, ids=[], kinds=[], sources=[], start_ms=0, end_ms=2**50, min_relevance=0,
                             limit=10, cursor=None, now_ms=core.now_ms())[0][0]
    assert st["first_received_at"] == "2026-03-09T14:05:10.000Z"
    assert st["published_at"] == {"utc": "2026-03-09T14:03:25Z", "precision": "second"}
    assert st["time_basis"] == "published"
    assert any(lk["instrument_id"] == "XNAS:AAPL" and lk["match"] == "direct" for lk in st["links"])
    # seen again later (with an update) -> first_received_at unchanged, update recorded
    clock.advance(minutes=30)
    news.items[0].updated_at = [dt.datetime(2026, 3, 9, 14, 20, tzinfo=UTC)]
    assert await mon.poll_news_once(news) == 0
    st2 = core.stories.get(st["story_id"])
    assert st2["first_received_at"] == "2026-03-09T14:05:10.000Z"
    assert st2["updated_at"] == ["2026-03-09T14:20:00Z"]


async def test_story_never_counted_before_receipt(app, core, news, clock):
    """Contract §9 acceptance: counted in minute [10:05, 10:06) and no earlier minute."""
    _seed_universe(core)
    clock.t = ET_EXAMPLE_RECV
    news.items = [raw_story("n1", "Apple Inc. stock: $AAPL announces buyback", ET_EXAMPLE_PUB)]
    await app.state.monitor.poll_news_once(news)
    lo = timeutil.to_ms(dt.datetime(2026, 3, 9, 14, 0, tzinfo=UTC))
    hi = timeutil.to_ms(dt.datetime(2026, 3, 9, 14, 10, tzinfo=UTC))
    counts = core.stories.count_received_by_minute("XNAS:AAPL", lo, hi)
    assert counts == {timeutil.to_ms(dt.datetime(2026, 3, 9, 14, 5, tzinfo=UTC)): 1}
    # received-basis search for the publication minute finds nothing; the receipt minute finds it
    for start, n in ((dt.datetime(2026, 3, 9, 14, 3, tzinfo=UTC), 0), (dt.datetime(2026, 3, 9, 14, 5, tzinfo=UTC), 1)):
        res, _ = core.stories.search(q=None, ids=["XNAS:AAPL"], kinds=[], sources=[], start_ms=timeutil.to_ms(start),
                                     end_ms=timeutil.to_ms(start) + 60_000, min_relevance=0, limit=10, cursor=None,
                                     now_ms=core.now_ms(), time_basis="received")
        assert len(res) == n


async def test_news_search_endpoint_and_story_detail(client, auth, core, news, clock):
    _seed_universe(core)
    news.items = [
        raw_story("n1", "Apple Inc. shares rise as $AAPL beats estimates", clock() - dt.timedelta(minutes=5),
                  url="https://wire-a.example.com/apple-beats"),
        raw_story("n2", "<b>Apple Inc. shares rise as $AAPL beats estimates</b>", clock() - dt.timedelta(minutes=4),
                  url="javascript:alert(1)"),
    ]
    news.items[1].provider_story_id = "n2"
    news.items[1].publisher = "Other Paper"
    r = await client.get("/v1/news/search", params={"q": "apple", "ids": "XNAS:AAPL"}, headers=auth)
    assert r.status_code == 200, r.text
    body = r.json()
    assert news.calls == 1
    assert len(body["stories"]) == 2
    s2 = next(s for s in body["stories"] if s["publisher"] == "Other Paper")
    assert s2["url"] is None and "<b>" not in s2["headline"]        # unsafe URL dropped, HTML stripped
    s1 = next(s for s in body["stories"] if s["publisher"] == "Example Wire")
    assert s1["cluster_id"] == s2["cluster_id"]                     # syndicated copies grouped
    assert s1["syndicated"][0]["publisher"] == "Other Paper"
    assert body["feeds"][0]["provider"] == "fakenews"
    assert body["coverage"][0]["provider"] == "fakenews"
    d = (await client.get(f"/v1/news/{s1['story_id']}", headers=auth)).json()
    assert d["story"]["story_id"] == s1["story_id"] and [c["story_id"] for c in d["cluster"]] == [s2["story_id"]]
    assert (await client.get("/v1/news/st_nope", headers=auth)).status_code == 404


async def test_news_pagination_cursor(client, auth, core, news, clock):
    news.items = [raw_story(f"p{i}", f"Distinct headline number {i} about markets today",
                            clock() - dt.timedelta(minutes=i), url=f"https://x.example.com/{i}") for i in range(5)]
    await client.get("/v1/news/search", params={"q": "markets"}, headers=auth)
    seen = []
    cursor = None
    for _ in range(3):
        params = {"q": "markets", "limit": 2}
        if cursor:
            params["cursor"] = cursor
        body = (await client.get("/v1/news/search", params=params, headers=auth)).json()
        seen += [s["story_id"] for s in body["stories"]]
        cursor = body["next_cursor"]
        if not cursor:
            break
    assert len(seen) == 5 and len(set(seen)) == 5
    # a cursor is bound to its filters
    body = (await client.get("/v1/news/search", params={"q": "markets", "limit": 2}, headers=auth)).json()
    r = await client.get("/v1/news/search", params={"q": "other", "cursor": body["next_cursor"]}, headers=auth)
    assert r.status_code == 400


async def test_news_provider_outage_is_reported_not_hidden(client, auth, news):
    news.fail = ProviderError("provider_unavailable", "HTTP 500", provider="fakenews", retryable=True)
    r = await client.get("/v1/news/search", params={"q": "apple"}, headers=auth)
    assert r.status_code == 200
    body = r.json()
    assert body["stories"] == []
    assert body["feeds"][0]["outage"]["provider"] == "fakenews" and body["feeds"][0]["mode"] == "stale"


async def test_coverage_gaps_recorded(app, client, auth, core, news, clock):
    mon = app.state.monitor
    start = clock()
    await mon.poll_news_once(news)                     # 14:10 ok
    clock.advance(seconds=60)
    await mon.poll_news_once(news)                     # 14:11 ok  -> covered 14:10–14:11
    news.fail = ProviderError("provider_unavailable", "HTTP 503", provider="fakenews", retryable=True)
    for _ in range(3):
        clock.advance(seconds=60)
        try:
            await mon.poll_news_once(news)
        except Exception:
            pass
    news.fail = None
    core.breakers.clear()                              # breaker half-open after its (real-time) reset period
    clock.advance(seconds=60)
    await mon.poll_news_once(news)                     # 14:15 ok
    clock.advance(seconds=60)
    await mon.poll_news_once(news)                     # 14:16 ok
    r = await client.get("/v1/coverage", params={"from": timeutil.fmt(start), "to": timeutil.fmt(clock())},
                         headers=auth)
    assert r.status_code == 200
    cov = next(c for c in r.json()["coverage"] if c["provider"] == "fakenews")
    assert cov["kind"] == "news" and cov["status"] == "partial"
    assert cov["from"] == "2026-03-09T14:10:00.000Z"
    assert cov["gaps"] == [{"start": "2026-03-09T14:11:00.000Z", "end": "2026-03-09T14:15:00.000Z",
                            "reason": "The data provider is unavailable right now."}]
    fp = next(c for c in r.json()["coverage"] if c["provider"] == "fakeprice")
    assert fp["status"] == "not_covered"


async def test_coverage_future_and_poll_gap(app, client, auth, news, clock):
    mon = app.state.monitor
    start = clock()
    await mon.poll_news_once(news)
    clock.advance(minutes=10)                          # backend not polling for 10 min (> 2 × interval)
    await mon.poll_news_once(news)
    end = clock() + dt.timedelta(minutes=5)
    cov = (await client.get("/v1/coverage", params={"from": timeutil.fmt(start), "to": timeutil.fmt(end),
                                                    "kind": "news"}, headers=auth)).json()["coverage"][0]
    reasons = [g["reason"] for g in cov["gaps"]]
    assert reasons[0].startswith("no successful poll") and reasons[-1] == "in the future"


async def test_retention_purge(app, core, news, clock):
    news.items = [raw_story("old", "An old headline that should be purged eventually", clock())]
    await app.state.monitor.poll_news_once(news)
    from minutelens_api.core import bar_json
    from .conftest import make_bar
    core.market.put_bars("fakeprice", "raw", [bar_json(make_bar("XNAS:AAPL", clock(), 1.0), {})], core.now_ms())
    clock.advance(days=31)
    res = app.state.monitor.purge_once()
    assert res["bars"] == 1 and res["stories"] == 0
    clock.advance(days=60)
    res = app.state.monitor.purge_once()
    assert res["stories"] == 1 and res["coverage"] >= 1
    assert core.db.one("SELECT COUNT(*) AS n FROM story_links")["n"] == 0


async def test_cli_purge_and_wipe(settings, core, tmp_path):
    import io
    from minutelens_api import admin
    out = io.StringIO()
    assert admin.main(["purge"], settings=settings, out=out) == 0 and "stories=" in out.getvalue()
    assert admin.main(["purge", "--all-caches", "--yes"], settings=settings, out=io.StringIO()) == 0
    assert admin.main(["wipe", "--all", "--yes"], settings=settings, out=io.StringIO()) == 0

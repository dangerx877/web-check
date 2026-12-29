"""Regression tests for the 2026-12-29 fix round: QA-01, QA-03, QA-04, QA-07, QA-08 and SR-33/34/36/39/40/43."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging
import logging.handlers
import os
import time

import httpx
import pytest

from minutelens_api import logsafe, secretstore
from minutelens_api.__main__ import startup_problem
from minutelens_api.app import create_app
from minutelens_api.config import Settings
from minutelens_api.egress import HostLimiter, build_client, parse_host_limits
from minutelens_api.providers.base import Instrument, Quote, RawStory, Stamp
from minutelens_api.registry import Registry

from .conftest import T0, FakeNews, FakePrice, enroll, make_settings, raw_story

# ---- helpers -----------------------------------------------------------------------------------------------------
class SlowNews(FakeNews):
    """Keyword provider that never answers in time (GDELT unreachable / slow, QA-01)."""
    name = "slownews"

    async def fetch(self, client, *, q, symbols, start, end, limit):
        self.calls += 1
        await asyncio.sleep(30)
        return []


class TimeoutNews(FakeNews):
    """Provider whose own code raises a bare TimeoutError."""
    name = "timeoutnews"

    async def fetch(self, client, *, q, symbols, start, end, limit):
        raise TimeoutError()


SEC_TICKERS = {"0": {"cik_str": 789019, "ticker": "MSFT", "title": "MICROSOFT CORP"},
               "1": {"cik_str": 51143, "ticker": "IBM", "title": "INTERNATIONAL BUSINESS MACHINES CORP"},
               "2": {"cik_str": 884394, "ticker": "SPY", "title": "SPDR S&P 500 ETF TRUST"},
               "3": {"cik_str": 320193, "ticker": "AAPL", "title": "Apple Inc."},
               "4": {"cik_str": 1111111, "ticker": "ZZOT", "title": "Pink Sheet Co"}}
SEC_EXCHANGE = {"fields": ["cik", "name", "ticker", "exchange"],
                "data": [[789019, "MICROSOFT CORP", "MSFT", "Nasdaq"], [51143, "INTERNATIONAL BUSINESS MACHINES CORP",
                                                                         "IBM", "NYSE"],
                         [884394, "SPDR S&P 500 ETF TRUST", "SPY", "NYSE"], [320193, "Apple Inc.", "AAPL", "Nasdaq"],
                         [1111111, "Pink Sheet Co", "ZZOT", "OTC"]]}


def sec_client(seen: list[str]) -> httpx.AsyncClient:
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(f"{req.url.host}{req.url.path}")
        assert "@" in req.headers.get("user-agent", "")          # SEC fair-access User-Agent
        if req.url.path == "/files/company_tickers.json":
            return httpx.Response(200, json=SEC_TICKERS)
        if req.url.path == "/files/company_tickers_exchange.json":
            return httpx.Response(200, json=SEC_EXCHANGE)
        return httpx.Response(404)
    # The real allow-list transport in front of the mock: only www.sec.gov is reachable.
    return build_client({"www.sec.gov"}, inner=httpx.MockTransport(handler))


def filing(psid: str, cik: str, company: str, symbols=()) -> RawStory:
    return RawStory(provider="fakenews", provider_story_id=psid, headline=f"{company} files Form 8-K",
                    publisher="SEC EDGAR", url=f"https://www.sec.gov/Archives/{psid}.htm",
                    published_at=Stamp(T0 - dt.timedelta(days=2), "second"), kind="filing", cik=cik,
                    provider_symbols=list(symbols))


async def asgi_client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


# ---- QA-01 -------------------------------------------------------------------------------------------------------
async def test_news_search_slow_provider_reports_timeout_and_keeps_other_results(tmp_path, clock):
    s = make_settings(tmp_path)
    s.news_search_budget_s, s.news_search_provider_timeout_s = 1.0, 0.4
    fast, slow, boom = FakeNews(), SlowNews(), TimeoutNews()
    fast.items = [raw_story("n1", "Federal Reserve holds rates; Apple shares rise", T0 - dt.timedelta(minutes=5))]
    app = create_app(s, registry=Registry(prices=[FakePrice(clock)], news=[fast, slow, boom]), clock=clock,
                     http_client=httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(599))),
                     start_monitor=False)
    async with await asgi_client(app) as c:
        auth = {"Authorization": f"Bearer {(await enroll(c, app.state.core))['access_token']}"}
        t0 = time.monotonic()
        r = await c.get("/v1/news/search", params={"q": "Federal Reserve"}, headers=auth)
        elapsed = time.monotonic() - t0
        assert r.status_code == 200, r.text
        assert elapsed < 2.0                                       # inside the request budget, not 30 s
        body = r.json()
        assert [st["headline"] for st in body["stories"]] == ["Federal Reserve holds rates; Apple shares rise"]
        feeds = {f["provider"]: f for f in body["feeds"]}
        assert feeds["fakenews"]["outage"] is None
        assert "timed out" in feeds["slownews"]["outage"]["message"] and feeds["slownews"]["mode"] == "stale"
        assert feeds["timeoutnews"]["outage"] is not None           # TimeoutError never becomes `internal`
        # ids-only search goes the same way
        r = await c.get("/v1/news/search", params={"ids": "XNAS:AAPL"}, headers=auth)
        assert r.status_code == 200


async def test_unhandled_timeout_is_provider_unavailable_not_internal(client, auth, core, monkeypatch):
    async def boom(*a, **kw):
        raise TimeoutError()
    monkeypatch.setattr(core, "get_quotes", boom)
    r = await client.get("/v1/quotes", params={"ids": "XNAS:AAPL"}, headers=auth)
    assert r.status_code == 503 and r.json()["error"]["code"] == "provider_unavailable"


async def test_gdelt_fits_its_timeouts_and_retry_into_the_budget(monkeypatch):
    from minutelens_api.providers.news.gdelt import GdeltNews
    seen: list[dict] = []

    def handler(req):
        seen.append(req.extensions["timeout"])
        return httpx.Response(429, content=b"Please limit requests to one every 5 seconds")
    client = build_client({"api.gdeltproject.org"}, inner=httpx.MockTransport(handler))
    slept: list[float] = []

    async def fake_sleep(x):
        slept.append(x)
    g = GdeltNews(sleep=fake_sleep)
    g._gate.interval = 0
    with pytest.raises(Exception) as e:
        await g.fetch(client, q="ceasefire talks", symbols=[], start=T0 - dt.timedelta(hours=1), end=T0, limit=5,
                      budget_s=4.0)
    assert getattr(e.value, "code", None) == "rate_limited"
    assert len(seen) == 1 and slept == []                  # the 6 s polite retry does not fit into 4 s: not tried
    assert seen[0]["connect"] <= 2.0 and seen[0]["read"] <= 2.0


# ---- QA-03 -------------------------------------------------------------------------------------------------------
@pytest.fixture
def sec_app(tmp_path, clock, monkeypatch):
    monkeypatch.setenv("MINUTELENS_SEC_USER_AGENT", "MinuteLens test ops@example.org")
    seen: list[str] = []
    price = FakePrice(clock)
    price.is_configured = False                               # no price key at all
    news = FakeNews()
    app = create_app(make_settings(tmp_path), registry=Registry(prices=[price], news=[news]), clock=clock,
                     http_client=sec_client(seen), start_monitor=False)
    app.state.seen = seen
    return app


async def test_universe_from_sec_without_price_key_links_filings(sec_app):
    core = sec_app.state.core
    assert await core.universe.refresh() is True
    assert core.universe.entry("MSFT").cik == "0000789019"
    # A Nasdaq filer links directly through the SEC directory, without any watch or price key.
    st, _ = core.stories.ingest(filing("a1", "0000789019", "MICROSOFT CORP", ["MSFT"]), core.now_ms())
    links = {lk["instrument_id"]: lk for lk in st["links"]}
    assert set(links) == {"XNAS:MSFT"} and links["XNAS:MSFT"]["match"] == "direct"
    assert "SEC exchange list (Nasdaq)" in links["XNAS:MSFT"]["reason"]
    # An NYSE-group filer: no MIC is guessed (NYSE could be XNYS, ARCX or XASE) -> no link yet.
    ibm, _ = core.stories.ingest(filing("a2", "0000051143", "INTERNATIONAL BUSINESS MACHINES CORP"), core.now_ms())
    assert ibm["links"] == [] and core.universe.unlinked_unknown_exchange >= 1
    # OTC: likewise never linked by guess.
    otc, _ = core.stories.ingest(filing("a3", "0001111111", "Pink Sheet Co", ["ZZOT"]), core.now_ms())
    assert otc["links"] == []
    u = core.status("dev_x")["instrument_universe"]
    assert u["sec_tickers"] == 5 and u["sec_directory_as_of"] and u["unlinked_unknown_exchange"] >= 2


async def test_watched_id_is_seeded_and_stored_stories_relinked_with_venue_note(sec_app):
    core = sec_app.state.core
    await core.universe.refresh()
    ibm, _ = core.stories.ingest(filing("b1", "0000051143", "INTERNATIONAL BUSINESS MACHINES CORP"), core.now_ms())
    assert ibm["links"] == []
    async with await asgi_client(sec_app) as c:
        auth = {"Authorization": f"Bearer {(await enroll(c, core))['access_token']}"}
        r = await c.get("/v1/news/search", params={"ids": "XNYS:IBM", "from": "2026-03-01T00:00:00Z",
                                                   "to": "2026-03-09T15:00:00Z"}, headers=auth)
        assert r.status_code == 200, r.text
        stories = r.json()["stories"]
    assert [s["story_id"] for s in stories] == [ibm["story_id"]]
    lk = stories[0]["links"][0]
    assert lk["instrument_id"] == "XNYS:IBM" and lk["match"] == "direct"
    assert "CIK 0000051143 filer" in lk["reason"] and "venue not confirmed" in lk["reason"]
    inst = core.stories.instruments_by_id(["XNYS:IBM"])["XNYS:IBM"]
    assert inst["cik"] == "0000051143" and inst["name"].startswith("INTERNATIONAL BUSINESS")
    assert inst["mic"] == "XNYS"                                  # the watchlist's MIC, never replaced by a guess
    # SEC's upper-case title gets a title-cased alias, so "Microsoft" in a headline matches a seeded XNAS:MSFT
    await core.universe.ensure(["XNAS:MSFT"])
    st, _ = core.stories.ingest(raw_story("b2", "Microsoft shares jump after earnings beat",
                                          T0 - dt.timedelta(minutes=3), symbols=()), core.now_ms())
    assert [lk["instrument_id"] for lk in st["links"]] == ["XNAS:MSFT"]
    # a price provider's name is kept when SEC data is merged in
    core.stories.upsert_instruments([Instrument("XNAS:AAPL", "AAPL", "XNAS", "Nasdaq", "Apple Inc.", "stock")],
                                    core.now_ms())
    await core.universe.ensure(["XNAS:AAPL"])
    aapl = core.stories.instruments_by_id(["XNAS:AAPL"])["XNAS:AAPL"]
    assert aapl["name"] == "Apple Inc." and aapl["cik"] == "0000320193" and aapl["mic_source"] == "price_provider"


async def test_quotes_and_stream_ids_seed_the_universe(tmp_path, clock, monkeypatch):
    monkeypatch.setenv("MINUTELENS_SEC_USER_AGENT", "MinuteLens test ops@example.org")
    seen: list[str] = []
    app = create_app(make_settings(tmp_path), registry=Registry(prices=[FakePrice(clock)], news=[FakeNews()]),
                     clock=clock, http_client=sec_client(seen), start_monitor=False)
    core = app.state.core
    async with await asgi_client(app) as c:
        auth = {"Authorization": f"Bearer {(await enroll(c, core))['access_token']}"}
        r = await c.get("/v1/quotes", params={"ids": "XNAS:AAPL,ARCX:SPY"}, headers=auth)
        assert r.status_code == 200
        for _ in range(50):
            if {"XNAS:AAPL", "ARCX:SPY"} <= core.stories.known_instrument_ids():
                break
            await asyncio.sleep(0.02)
    got = core.stories.instruments_by_id(["XNAS:AAPL", "ARCX:SPY"])
    assert got["XNAS:AAPL"]["cik"] == "0000320193" and got["ARCX:SPY"]["cik"] == "0000884394"
    # SPY: SEC says "NYSE" but the id says ARCX -> kept, flagged as not confirmed in links
    st, _ = core.stories.ingest(raw_story("q1", "SPY falls as markets slide", T0 - dt.timedelta(minutes=1),
                                          symbols=("SPY",)), core.now_ms())
    spy = [lk for lk in st["links"] if lk["instrument_id"] == "ARCX:SPY"][0]
    assert "SEC lists the NYSE group, venue not confirmed" in spy["reason"]
    # The directory is cached (in the DB) for a day: a second universe does not download it again.
    n = len(seen)
    from minutelens_api.universe import Universe
    u2 = Universe(core)
    assert u2.loaded_ms is not None and await u2.refresh() is True and len(seen) == n


async def test_sec_directory_skipped_without_user_agent(tmp_path, clock, monkeypatch):
    monkeypatch.delenv("MINUTELENS_SEC_USER_AGENT", raising=False)
    seen: list[str] = []
    app = create_app(make_settings(tmp_path), registry=Registry(prices=[FakePrice(clock)], news=[FakeNews()]),
                     clock=clock, http_client=sec_client(seen), start_monitor=False)
    assert await app.state.core.universe.refresh() is False and seen == []
    # ids still join the universe (MIC from the id, no CIK)
    assert await app.state.core.universe.ensure(["XNAS:AAPL"]) == 1


# ---- QA-04 -------------------------------------------------------------------------------------------------------
async def test_first_poll_backfills_three_days_and_is_configurable(app, core, news, monkeypatch):
    seen = {}
    orig = news.fetch

    async def rec(client, *, q, symbols, start, end, limit):
        seen["start"], seen["end"] = start, end
        return await orig(client, q=q, symbols=symbols, start=start, end=end, limit=limit)
    news.fetch = rec
    await app.state.monitor.poll_news_once(news)
    assert seen["end"] - seen["start"] == dt.timedelta(days=3)
    await app.state.monitor.poll_news_once(news)                  # later polls continue from the last success
    assert seen["end"] - seen["start"] == dt.timedelta(minutes=2)
    # an adapter's own history cap wins
    news.max_lookback_s = 3600
    app.state.monitor.news_last_ok.clear()
    await app.state.monitor.poll_news_once(news)
    assert seen["end"] - seen["start"] == dt.timedelta(hours=1)
    monkeypatch.setenv("MINUTELENS_NEWS_LOOKBACK_S", "600")
    assert Settings.from_env().news_lookback_s == 600


# ---- QA-07 / QA-08 -----------------------------------------------------------------------------------------------
async def test_untrusted_host_gets_json_envelope(client):
    r = await client.get("/v1/status", headers={"Host": "evil.example"})
    assert r.status_code == 400 and r.headers["content-type"].startswith("application/json")
    assert r.json()["error"]["code"] == "invalid_input" and "x-content-type-options" in r.headers
    assert (await client.get("/healthz", headers={"Host": "localhost:8000"})).status_code == 200


async def test_bars_range_message_says_trading_days(client, auth):
    r = await client.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-02-01T14:30:00Z",
                                             "to": "2026-02-20T15:00:00Z"}, headers=auth)
    assert r.status_code == 400 and "at most 5 trading days" in r.json()["error"]["message"].lower()


# ---- SR-33 -------------------------------------------------------------------------------------------------------
class PerSymbolPrice(FakePrice):
    """Like Finnhub /quote: one upstream call per symbol through the shared client."""
    name = "persymbol"
    hosts = ("api.persymbol.example",)

    async def quotes(self, client, ids):
        out = []
        for i in ids:
            r = await client.get("https://api.persymbol.example/quote", params={"symbol": i.split(":")[1]})
            r.raise_for_status()
            out.append(Quote(i, 10.0, self.clock(), 9.0, None, "regular", "x"))
        return out, self._feed()


def metered_app(tmp_path, clock, host_limits=None):
    calls: list[str] = []

    def handler(req):
        calls.append(req.url.params.get("symbol"))
        return httpx.Response(200, json={})
    client = build_client({"api.persymbol.example"}, inner=httpx.MockTransport(handler), host_limits=host_limits)
    price = PerSymbolPrice(clock)
    app = create_app(make_settings(tmp_path), registry=Registry(prices=[price], news=[]), clock=clock,
                     http_client=client, start_monitor=False)
    return app, calls


async def test_budget_is_charged_per_upstream_call(tmp_path, clock):
    app, calls = metered_app(tmp_path, clock)
    core = app.state.core
    core.budget.limit = 8
    async with await asgi_client(app) as c:
        tok = await enroll(c, core)
        auth = {"Authorization": f"Bearer {tok['access_token']}"}
        r = await c.get("/v1/quotes", params={"ids": "XNAS:A,XNAS:B,XNAS:C,XNAS:D,XNAS:E"}, headers=auth)
        assert r.status_code == 200 and len(calls) == 5
        assert core.budget.used(tok["device_id"]) == 5                # 5 upstream calls, not 1 request
        # same ids in another order: served from the cache, no calls, no charge
        r = await c.get("/v1/quotes", params={"ids": "XNAS:E,XNAS:D,XNAS:C,XNAS:B,XNAS:A"}, headers=auth)
        assert r.status_code == 200 and len(calls) == 5 and core.budget.used(tok["device_id"]) == 5
        # 5 more calls would exceed 8: stopped mid-call with our own 429, without tripping the provider breaker
        r = await c.get("/v1/quotes", params={"ids": "XNAS:F,XNAS:G,XNAS:H,XNAS:I,XNAS:J"}, headers=auth)
        assert r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"
        assert len(calls) == 8 and core.budget.used(tok["device_id"]) == 8
        assert core.breaker("persymbol").failures == 0 and core.tracker.outage("persymbol") is None


async def test_process_wide_host_limit(tmp_path, clock):
    app, calls = metered_app(tmp_path, clock, host_limits={"api.persymbol.example": (3, 60.0)})
    core = app.state.core
    async with await asgi_client(app) as c:
        auth = {"Authorization": f"Bearer {(await enroll(c, core))['access_token']}"}
        r = await c.get("/v1/quotes", params={"ids": "XNAS:A,XNAS:B,XNAS:C,XNAS:D"}, headers=auth)
    assert len(calls) == 3
    assert r.status_code == 503 and r.json()["error"]["code"] == "provider_unavailable"
    assert r.json()["error"]["retry_after_s"] >= 1 and core.breaker("persymbol").failures == 0


def test_host_limiter_and_spec():
    t = [0.0]
    lim = HostLimiter({"finnhub.io": (2, 60.0)}, clock=lambda: t[0])
    assert lim.take("finnhub.io") == 0 and lim.take("finnhub.io") == 0 and lim.take("finnhub.io") > 0
    assert lim.take("data.sec.gov") == 0                         # unlimited host
    t[0] += 30
    assert lim.take("finnhub.io") == 0
    assert parse_host_limits("finnhub.io=50/60, bad, x.example=5") == {"finnhub.io": (50.0, 60.0),
                                                                        "x.example": (5.0, 60.0)}
    assert Settings().host_rate_limits == "finnhub.io=50/60"


# ---- SR-34 -------------------------------------------------------------------------------------------------------
async def test_stream_slot_released_when_client_leaves_before_first_chunk(app, client, auth, core):
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "http_version": "1.1",
             "method": "GET", "scheme": "http", "path": "/v1/stream", "raw_path": b"/v1/stream",
             "query_string": b"ids=XNAS:AAPL", "root_path": "", "server": ("testserver", 80),
             "client": ("127.0.0.1", 1234),
             "headers": [(b"host", b"testserver"), (b"authorization", auth["Authorization"].encode())]}

    async def receive():
        await asyncio.sleep(10)
        return {"type": "http.disconnect"}

    async def send(msg):
        if msg["type"] == "http.response.start":
            raise OSError("client went away")                   # ASGI 2.4: send raises once the client is gone
    for _ in range(3):
        with pytest.raises(Exception):
            await app(scope, receive, send)
    assert all(v == 0 for v in app.state.streams.values())
    assert core.bus.subscribers == set()
    r = await client.get("/v1/stream", headers=auth)              # a new stream is not refused
    assert "too_many_streams" not in r.text


# ---- SR-36 -------------------------------------------------------------------------------------------------------
def test_unstripped_secret_registered_and_header_tuples_redacted(monkeypatch):
    monkeypatch.setenv("FINNHUB_API_KEY", "  TESTSECRET456pad \n")
    secretstore.provider_env()
    assert "TESTSECRET456pad" in secretstore.known_secret_values()
    assert "TESTSECRET456pad" not in logsafe.redact("calling with TESTSECRET456pad")
    probes = [repr(httpx.Headers([("X-Finnhub-Token", "abcDEF987654"), ("X-Finnhub-Token", "abcDEF987654")])),
              "[(b'X-Finnhub-Token', b'abcDEF987654')]", "('apca-api-secret-key', 'abcDEF987654')"]
    for p in probes:
        assert "abcDEF987654" not in logsafe.redact(p), p


# ---- SR-39 -------------------------------------------------------------------------------------------------------
def test_log_files_rotate_daily_and_keep_14_days(tmp_path):
    d = tmp_path / "logs"
    d.mkdir()
    old, recent = d / "minutelens.log.2026-12-01", d / "minutelens.log.2026-12-27"
    for f in (old, recent):
        f.write_text("x")
    os.utime(old, (time.time() - 15 * 86400,) * 2)
    os.utime(recent, (time.time() - 2 * 86400,) * 2)
    root = logging.getLogger()
    before = list(root.handlers)
    try:
        logsafe.install("INFO", str(d), 14)
        fh = [h for h in root.handlers if isinstance(h, logging.handlers.TimedRotatingFileHandler)]
        assert len(fh) == 1 and fh[0].backupCount == 13 and fh[0].when == "MIDNIGHT" and fh[0].utc
        logging.getLogger("minutelens.test").info("token=SHOULDNOTAPPEAR123 hello")
        fh[0].flush()
        text = (d / "minutelens.log").read_text()
        assert "hello" in text and "SHOULDNOTAPPEAR123" not in text
    finally:
        for h in list(root.handlers):
            if h not in before:
                root.removeHandler(h)
                h.close()
    assert not old.exists() and recent.exists()
    assert logsafe.prune_logs(str(d), 1) == 1 and not recent.exists()


# ---- SR-40 -------------------------------------------------------------------------------------------------------
def test_caddy_without_trusted_proxies_is_a_startup_error():
    s = Settings()
    assert "MINUTELENS_TRUSTED_PROXIES" in startup_problem(s, {"MINUTELENS_DOMAIN": "ml.example.org"})
    s.trusted_proxies = ["172.28.0.10"]
    assert startup_problem(s, {"MINUTELENS_DOMAIN": "ml.example.org"}) is None
    assert startup_problem(Settings(), {}) is None


async def test_xff_from_untrusted_peer_is_logged_once(client, auth, caplog):
    with caplog.at_level(logging.WARNING, logger="minutelens.api"):
        for _ in range(2):
            await client.get("/v1/status", headers={**auth, "X-Forwarded-For": "203.0.113.9"})
    assert sum("untrusted_proxy" in r.getMessage() for r in caplog.records) == 1


# ---- SR-43 -------------------------------------------------------------------------------------------------------
async def test_revoked_devices_purged_after_90_days(app, client, core, clock):
    a = await enroll(client, core, "old phone")
    b = await enroll(client, core, "recent phone")
    core.market.set_watched(a["device_id"], ["XNAS:AAPL"], core.now_ms())
    core.auth.revoke_device(a["device_id"], core.now_ms())
    clock.advance(days=60)
    core.auth.revoke_device(b["device_id"], core.now_ms())
    clock.advance(days=31)
    res = app.state.monitor.purge_once()
    assert res["revoked_devices"] == 1
    left = {r["device_id"] for r in core.db.all("SELECT device_id FROM devices")}
    assert left == {b["device_id"]}
    assert core.db.one("SELECT COUNT(*) AS n FROM watched_ids WHERE device_id=?", (a["device_id"],))["n"] == 0
    assert core.db.one("SELECT COUNT(*) AS n FROM refresh_tokens WHERE device_id=?", (a["device_id"],))["n"] == 0

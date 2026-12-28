"""Contract §14: bars recorded from a trade stream (Finnhub free), recording coverage, watchlist persistence,
the core's websocket hook and token redaction."""
import asyncio
import datetime as dt
import json
import logging

import pytest

from minutelens_api import logsafe, secretstore, timeutil
from minutelens_api.egress import make_ws_connect
from minutelens_api.providers.base import ProviderError

from .conftest import FakePrice, make_bar

UTC = dt.timezone.utc
S = dt.datetime(2026, 3, 9, 14, 0, tzinfo=UTC)


class Freshness:
    def __init__(self):
        self.connected = False
        self.errors: list[str] = []


class RecordedPrice(FakePrice):
    """Shaped like FinnhubPriceProvider: history='recorded', bars() unavailable, `_connect` hook."""
    name = "finnhubfake"
    hosts = ("api.fakeprice.example", "ws.fakeprice.example")
    history = "recorded"

    def __init__(self, clock):
        super().__init__(clock)
        self.freshness = Freshness()
        self._connect = lambda url: (_ for _ in ()).throw(AssertionError("adapter's own connector used"))
        self.connect_urls: list[str] = []
        self.hold = asyncio.Event()

    async def bars(self, client, instrument_id, start, end, adjustment):
        raise ProviderError("provider_not_configured", "no 1-min history on free plan", provider=self.name)

    async def stream(self, ids, client=None):
        try:
            self._connect("wss://ws.fakeprice.example/?token=TESTSECRET123")
        except Exception:
            pass
        self.connect_urls.append("called")
        self.freshness.connected = True
        for it in self.stream_items:
            yield it
        await self.hold.wait()


@pytest.fixture
def rec(clock):
    return RecordedPrice(clock)


@pytest.fixture
def rapp(settings, clock, rec, news):
    import httpx
    from minutelens_api.app import create_app
    from minutelens_api.registry import Registry
    dummy = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(599)))
    return create_app(settings, registry=Registry(prices=[rec], news=[news]), clock=clock, http_client=dummy,
                      start_monitor=False)


@pytest.fixture
async def rclient(rapp):
    import httpx
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=rapp), base_url="http://testserver") as c:
        yield c


@pytest.fixture
async def rauth(rclient, rapp):
    from .conftest import enroll
    t = await enroll(rclient, rapp.state.core)
    return {"Authorization": f"Bearer {t['access_token']}"}


async def test_recorded_bars_served_from_store_with_recorded_since(rapp, rclient, rauth, rec, clock, settings):
    core, mon = rapp.state.core, rapp.state.monitor
    settings.recording_heartbeat_s = 60          # this test steps the clock a minute at a time
    clock.t = S
    state: dict = {}
    rec.freshness.connected = True
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)                  # recording starts 14:00
    for i in (0, 1, 3):                                              # no trades in 14:02 -> no bar
        clock.t = S + dt.timedelta(minutes=i + 1, seconds=2)
        mon.handle_price_item(rec, make_bar("XNAS:AAPL", S + dt.timedelta(minutes=i), 100 + i))
        mon.record_heartbeat(rec, ["XNAS:AAPL"], state)
    # late trade corrects the 14:01 bar; then the 14:04 bar is still forming
    mon.handle_price_item(rec, make_bar("XNAS:AAPL", S + dt.timedelta(minutes=1), 101.5, status="corrected", revision=1))
    mon.handle_price_item(rec, make_bar("XNAS:AAPL", S + dt.timedelta(minutes=4), 104, status="partial"))
    clock.t = S + dt.timedelta(minutes=4, seconds=30)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)
    r = await rclient.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-03-09T14:00:00Z",
                                              "to": "2026-03-09T14:10:00Z"}, headers=rauth)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["recorded_since"] == "2026-03-09T14:00:00Z"
    starts = [(b["start"], b["status"], b["revision"], b["close"]) for b in body["bars"]]
    assert starts == [("2026-03-09T14:00:00Z", "final", 0, 100.0),
                      ("2026-03-09T14:01:00Z", "corrected", 1, 101.5),
                      ("2026-03-09T14:03:00Z", "final", 0, 103.0),
                      ("2026-03-09T14:04:00Z", "partial", 0, 104.0)]
    assert "since 2026-03-09T14:00:00Z" in body["feed"]["coverage_note"]
    assert not any(c[0] == "bars" for c in rec.calls)                # the provider has no history; never asked
    r = await rclient.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-03-09T14:00:00Z",
                                              "to": "2026-03-09T14:10:00Z", "adjustment": "split"}, headers=rauth)
    assert r.status_code == 400


async def test_recording_gap_never_bridged_and_reported(rapp, rclient, rauth, rec, clock):
    mon = rapp.state.monitor
    state: dict = {}
    rec.freshness.connected = True
    clock.t = S
    for _ in range(3):                                   # 14:00:00–14:00:20 recording
        mon.record_heartbeat(rec, ["XNAS:AAPL"], state)
        clock.advance(seconds=10)
    rec.freshness.connected = False                      # stream down at 14:00:30
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)
    clock.advance(seconds=10)
    rec.freshness.connected = True                       # up again at 14:00:40
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)
    clock.advance(seconds=10)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)
    # a reconnect between heartbeats (connect count rises) is also a gap, even if `connected` looks fine
    mon.ws_sessions[rec.name] = {"connects": 1}
    clock.advance(seconds=10)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)      # marker changes from previous -> drop recorded
    mon.ws_sessions[rec.name] = {"connects": 2}
    clock.advance(seconds=10)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)      # 14:01:10: reconnect detected -> outage
    clock.advance(seconds=10)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], state)      # 14:01:20 covered again
    r = await rclient.get("/v1/coverage", params={"from": "2026-03-09T14:00:00Z", "to": "2026-03-09T14:01:20Z",
                                                  "kind": "prices", "id": "XNAS:AAPL"}, headers=rauth)
    cov = r.json()["coverage"][0]
    assert cov["kind"] == "prices" and cov["status"] == "partial"
    gaps = [(g["start"][11:19], g["end"][11:19], g["reason"]) for g in cov["gaps"]]
    assert gaps[0] == ("14:00:20", "14:00:40", "trade stream disconnected")
    assert any(g[2] == "trade stream reconnected after a drop" for g in gaps[1:])
    # provider-level prices coverage too
    r = await rclient.get("/v1/coverage", params={"from": "2026-03-09T14:00:00Z", "to": "2026-03-09T14:01:20Z",
                                                  "kind": "prices"}, headers=rauth)
    assert r.json()["coverage"][0]["status"] == "partial"
    # recorded_since restarts after the last gap
    r = await rclient.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-03-09T14:00:00Z",
                                              "to": "2026-03-09T14:05:00Z"}, headers=rauth)
    assert r.json()["recorded_since"] == "2026-03-09T14:01:20Z"      # first heartbeat after the last drop


async def test_backend_downtime_is_a_gap(rapp, rclient, rauth, rec, clock):
    mon = rapp.state.monitor
    rec.freshness.connected = True
    clock.t = S
    mon.record_heartbeat(rec, ["XNAS:AAPL"], {})
    clock.advance(seconds=10)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], {})
    rapp.state.core.coverage.state.clear()               # simulate a backend restart (in-memory state lost)
    clock.advance(minutes=5)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], {})
    clock.advance(seconds=10)
    mon.record_heartbeat(rec, ["XNAS:AAPL"], {})
    cov = (await rclient.get("/v1/coverage", params={"from": "2026-03-09T14:00:00Z", "to": "2026-03-09T14:05:20Z",
                                                     "id": "XNAS:AAPL"}, headers=rauth)).json()["coverage"][0]
    assert [(g["start"][11:19], g["end"][11:19], g["reason"]) for g in cov["gaps"]] == \
        [("14:00:10", "14:05:10", "not monitored")]


async def test_removed_id_interval_closed(rapp, rec, clock):
    mon, core = rapp.state.monitor, rapp.state.core
    rec.freshness.connected = True
    clock.t = S
    mon.record_heartbeat(rec, ["XNAS:AAPL", "XNAS:MSFT"], {})
    mon._ids_changed_coverage(rec, ("XNAS:AAPL", "XNAS:MSFT"), ["XNAS:AAPL"])
    clock.advance(seconds=10)
    mon.record_heartbeat(rec, ["XNAS:AAPL", "XNAS:MSFT"], {})       # MSFT back within max gap: new interval
    rows = core.db.all("SELECT start_ms FROM coverage WHERE instrument_id='XNAS:MSFT' AND status='covered'")
    assert len(rows) == 2


async def test_watchlist_persisted_and_drives_stream(rapp, rclient, rauth, rec, settings, clock):
    core = rapp.state.core
    r = await rclient.get("/v1/stream", params={"ids": "XNAS:AAPL,ARCX:SPY"}, headers=rauth)
    assert r.status_code == 200
    # after the stream closed, the ids remain watched (persisted, not just in-memory subscriptions)
    assert core.watched_ids() == ["XNAS:AAPL", "ARCX:SPY"] or set(core.watched_ids()) == {"XNAS:AAPL", "ARCX:SPY"}
    dump = "\n".join(core.db.conn.iterdump())
    assert "ARCX:SPY" in dump
    # a second device's list is unioned; the cap applies
    from .conftest import enroll
    t2 = await enroll(rclient, core, "Tablet")
    await rclient.get("/v1/stream", params={"ids": "XNAS:MSFT"}, headers={"Authorization": f"Bearer {t2['access_token']}"})
    assert set(core.watched_ids()) == {"XNAS:AAPL", "ARCX:SPY", "XNAS:MSFT"}
    settings.max_watch_ids = 2
    assert len(core.watched_ids()) == 2 and core.watch_dropped == 1
    settings.max_watch_ids = 50
    # revoking a device removes its ids from the union; retention drops stale ones
    core.auth.revoke_device(t2["device_id"], core.now_ms())
    assert "XNAS:MSFT" not in core.watched_ids()
    clock.advance(days=31)
    assert core.watched_ids() == []
    res = rapp.state.monitor.purge_once()
    assert res["watched_ids"] == 3


async def test_price_loop_uses_core_connect_hook_and_records(rapp, rec, settings):
    core, mon = rapp.state.core, rapp.state.monitor
    settings.watch_ids = ["XNAS:AAPL"]
    settings.recording_heartbeat_s = 0.05
    rec.stream_items = [make_bar("XNAS:AAPL", S, 100.0)]
    seen = []
    core.ws_connect = lambda url, **kw: seen.append(url) or _Dummy()
    task = asyncio.create_task(mon._price_loop())
    await asyncio.sleep(0.2)
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    assert seen and seen[0].startswith("wss://ws.fakeprice.example/")       # the adapter used the core's hook
    assert core.db.one("SELECT COUNT(*) AS n FROM bar_cache")["n"] == 1
    assert core.db.one("SELECT COUNT(*) AS n FROM coverage WHERE instrument_id='XNAS:AAPL' AND status='covered'")["n"] >= 1


class _Dummy:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


async def test_ws_connect_hook_allow_list_and_token_redaction(caplog):
    secretstore.register_secret_value("TESTSECRET123")

    def failing(url, **kw):
        raise OSError(f"cannot connect to {url}")              # library errors often embed the URL
    connect = make_ws_connect({"ws.fakeprice.example"}, inner=failing)
    caplog.handler.addFilter(logsafe.RedactingFilter())
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(ConnectionError) as ei:
            async with connect("wss://ws.fakeprice.example/?token=TESTSECRET123"):
                pass
        logging.getLogger("minutelens.test").exception("stream failed: %s", ei.value)
        with pytest.raises(Exception) as blocked:
            connect("wss://evil.example/?token=TESTSECRET123")
    assert "TESTSECRET123" not in str(ei.value) and ei.value.__cause__ is None and ei.value.__suppress_context__
    assert "TESTSECRET123" not in str(blocked.value)
    assert "TESTSECRET123" not in caplog.text
    with pytest.raises(Exception):
        connect("ws://ws.fakeprice.example/?token=x")


def test_token_query_redacted_in_logs():
    assert "TESTSECRET123" not in logsafe.redact("connecting wss://ws.finnhub.io?token=TESTSECRET123")
    assert "TESTSECRET123" not in logsafe.redact("InvalidURI: wss://ws.finnhub.io/?token=TESTSECRET123 is bad")

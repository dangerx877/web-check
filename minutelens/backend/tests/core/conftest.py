"""Fixtures for service-api tests: fake providers (no network), a controllable clock, an app + ASGI client."""
from __future__ import annotations

import datetime as dt
from typing import Any, AsyncIterator

import httpx
import pytest

from minutelens_api.app import create_app
from minutelens_api.config import Settings
from minutelens_api.providers.base import Bar, Feed, Instrument, ProviderError, Quote, RawStory, Stamp
from minutelens_api.registry import Registry

UTC = dt.timezone.utc
# Monday 2026-03-09 10:10 ET (EDT) = 14:10 UTC, regular session.
T0 = dt.datetime(2026, 3, 9, 14, 10, 0, tzinfo=UTC)


class Clock:
    def __init__(self, t: dt.datetime = T0):
        self.t = t

    def __call__(self) -> dt.datetime:
        return self.t

    def advance(self, **kw: float) -> None:
        self.t += dt.timedelta(**kw)


class FakePrice:
    name = "fakeprice"
    hosts = ("api.fakeprice.example",)
    expected_interval_s = 60.0
    supports_stream = True

    def __init__(self, clock: Clock):
        self.clock = clock
        self.fail: ProviderError | Exception | None = None
        self.calls: list[tuple[str, Any]] = []
        self.bars_data: dict[str, list[Bar]] = {}
        self.as_of: dt.datetime | None = None
        self.stream_items: list[Any] = []
        self.stream_error: Exception | None = None
        self.is_configured = True

    def configured(self) -> bool:
        return self.is_configured

    def _feed(self) -> Feed:
        return Feed(self.name, "realtime", self.as_of or self.clock(), self.clock(), 0, "fake venue")

    async def search(self, client, q, limit):
        self.calls.append(("search", q))
        if self.fail:
            raise self.fail
        return [Instrument("XNAS:AAPL", "AAPL", "XNAS", "Nasdaq", "Apple Inc.", "stock", aliases=("Apple",),
                           cik="0000320193")][:limit]

    async def quotes(self, client, ids):
        self.calls.append(("quotes", tuple(ids)))
        if self.fail:
            raise self.fail
        return [Quote(i, 101.0, self.clock() - dt.timedelta(seconds=5), 100.0, 12345, "regular", "fake")
                for i in ids], self._feed()

    async def bars(self, client, instrument_id, start, end, adjustment):
        self.calls.append(("bars", (instrument_id, start, end)))
        if self.fail:
            raise self.fail
        return [b for b in self.bars_data.get(instrument_id, []) if start <= b.start < end], self._feed()

    async def stream(self, ids, client=None) -> AsyncIterator[Any]:
        for it in self.stream_items:
            yield it
        if self.stream_error:
            raise self.stream_error


class FakeNews:
    name = "fakenews"
    hosts = ("api.fakenews.example",)
    kinds = ("general", "company_announcement")
    searchable = True
    search_mode = "keyword"
    last_dropped = 0
    min_poll_interval_s = 60

    def __init__(self):
        self.items: list[RawStory] = []
        self.fail: Exception | None = None
        self.calls = 0

    def configured(self) -> bool:
        return True

    async def fetch(self, client, *, q, symbols, start, end, limit):
        self.calls += 1
        if self.fail:
            raise self.fail
        return list(self.items)


def make_bar(iid: str, start: dt.datetime, close: float, status: str = "final", revision: int = 0) -> Bar:
    return Bar(iid, start, start + dt.timedelta(minutes=1), close, close, close, close, 100, "regular", status,
               "fake", revision)


def raw_story(psid: str, headline: str, published: dt.datetime, *, symbols=("AAPL",), precision="second",
              url="https://news.example.com/a/" + "x") -> RawStory:
    return RawStory(provider="fakenews", provider_story_id=psid, headline=headline, publisher="Example Wire",
                    url=url, published_at=Stamp(published, precision), kind="company_announcement",
                    provider_symbols=list(symbols))


def make_settings(tmp_path) -> Settings:
    s = Settings()
    s.db_path = str(tmp_path / "t.db")
    s.allowed_hosts = ["testserver", "localhost"]
    s.monitor_enabled = False
    s.retry_base_s = 0.0
    s.sse_max_seconds = 1.0
    s.sse_heartbeat_s = 0.2
    s.rl_refresh_capacity = 1000
    s.rl_enroll_ip_capacity = 1000
    s.rl_enroll_global_capacity = 1000
    return s


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def price(clock) -> FakePrice:
    return FakePrice(clock)


@pytest.fixture
def news() -> FakeNews:
    return FakeNews()


@pytest.fixture
def settings(tmp_path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture
def app(settings, clock, price, news):
    reg = Registry(prices=[price], news=[news])
    dummy = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(599)))
    return create_app(settings, registry=reg, clock=clock, http_client=dummy, start_monitor=False)


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as c:
        yield c


@pytest.fixture
def core(app):
    return app.state.core


async def enroll(client, core, name="Test phone") -> dict:
    code, _ = core.auth.create_enrollment_code(name, core.now_ms())
    r = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": name})
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
async def tokens(client, core) -> dict:
    return await enroll(client, core)


@pytest.fixture
def auth(tokens) -> dict:
    return {"Authorization": f"Bearer {tokens['access_token']}"}

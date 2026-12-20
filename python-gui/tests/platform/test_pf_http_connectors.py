import gzip

import httpx
import pytest

from webcheck_pro.platform.config import HttpSettings
from webcheck_pro.platform.connectors import (ConnectorNotReady, ConnectorState, Connector, CredentialField)
from webcheck_pro.platform.http import (DeadlineExceeded, HttpClientFactory, HttpStatusError, ResponseTooLarge,
                                        ScopeError, TokenBucket, TransportError, parse_retry_after)


class FakeTime:
    def __init__(self):
        self.t = 1000.0
        self.sleeps = []

    def clock(self):
        return self.t

    def sleep(self, s):
        self.sleeps.append(round(s, 3))
        self.t += s


def factory(handler, *, resolver=None, cache=None, **settings):
    ft = FakeTime()
    st = HttpSettings(**{"per_host_rate": 1000.0, "per_host_burst": 1000, "backoff_base": 0.5, **settings})
    f = HttpClientFactory(st, transport=httpx.MockTransport(handler), resolver=resolver or (lambda h: []),
                          cache=cache, version="3.0", clock=ft.clock, sleep=ft.sleep)
    return f, ft


def test_token_bucket():
    ft = FakeTime()
    b = TokenBucket(2.0, 2, clock=ft.clock, sleep=ft.sleep)
    for _ in range(6):
        b.acquire()
    assert sum(ft.sleeps) == pytest.approx(2.0, abs=0.01)
    assert b.acquire(timeout=0.1) is False


def test_rate_limit_per_host_and_user_agent():
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"ok": True})
    f, ft = factory(handler, contact="ops@example.org", host_rates={"slow.example": 0.5})
    c = f.client("demo")
    for _ in range(3):
        assert c.get_json("https://slow.example/api") == {"ok": True}
    assert sum(ft.sleeps) == pytest.approx(4.0, abs=0.01)       # 0.5 req/s, burst 1
    ft.sleeps.clear()
    for _ in range(3):
        c.get("https://fast.example/")
    assert sum(ft.sleeps) == 0
    assert seen[0].headers["user-agent"] == "WebCheckPro/3.0 (+ops@example.org)"
    c2 = f.client("strict", rate=0.25)
    ft.sleeps.clear()
    c2.get("https://other.example/")
    c2.get("https://other.example/")
    assert sum(ft.sleeps) == pytest.approx(4.0, abs=0.01)


def test_retry_after_and_backoff():
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        if req.url.path == "/429":
            return httpx.Response(429, headers={"Retry-After": "3"}) if calls["n"] == 1 else httpx.Response(200, text="ok")
        if req.url.path == "/503":
            return httpx.Response(503)
        if req.url.path == "/long":
            return httpx.Response(429, headers={"Retry-After": "9999"})
        return httpx.Response(404)
    f, ft = factory(handler, max_retries=2)
    c = f.client()
    r = c.get("https://api.example/429")
    assert r.status == 200 and r.text == "ok" and 3.0 in ft.sleeps
    calls["n"] = 0
    ft.sleeps.clear()
    r = c.get("https://api.example/503")
    assert r.status == 503 and calls["n"] == 3 and len(ft.sleeps) == 2 and ft.sleeps[1] > ft.sleeps[0]
    with pytest.raises(HttpStatusError) as ei:
        r.raise_for_status()
    assert ei.value.status == 503
    calls["n"] = 0
    assert c.post("https://api.example/503", json={"a": 1}).status == 503 and calls["n"] == 1   # not idempotent
    calls["n"] = 0
    assert c.get("https://api.example/long").status == 429 and calls["n"] == 1   # Retry-After too long
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now=1445412480 - 10) == pytest.approx(10)
    assert parse_retry_after("junk") is None


def test_transport_errors_retried_then_raised():
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        if calls["n"] < 3:
            raise httpx.ConnectError("refused", request=req)
        return httpx.Response(200, text="up")
    f, _ = factory(handler, max_retries=3)
    assert f.client().get("https://flaky.example/").text == "up"

    def down(req):
        raise httpx.ReadTimeout("slow", request=req)
    f2, _ = factory(down, max_retries=1)
    with pytest.raises(TransportError):
        f2.client().get("https://down.example/")


def test_deadline():
    holder = {"n": 0}

    def handler(req):
        holder["n"] += 1
        holder["ft"].t += 40
        return httpx.Response(503)
    f, ft = factory(handler, max_retries=10, deadline=100)
    holder["ft"] = ft
    r = f.client().get("https://slow.example/")
    assert r.status == 503 and holder["n"] == 3          # no retry is started that would overrun the deadline
    f2, _ = factory(lambda req: httpx.Response(200), deadline=100, host_rates={"tiny.example": 0.001})
    c = f2.client()
    c.get("https://tiny.example/")
    with pytest.raises(DeadlineExceeded):
        c.get("https://tiny.example/")                    # rate-limit wait (1000 s) exceeds the deadline


def test_size_cap_and_gzip_bomb():
    big = b"a" * 5000
    bomb = gzip.compress(b"\0" * 20_000_000)

    def handler(req):
        if req.url.path == "/big":
            return httpx.Response(200, content=big)
        return httpx.Response(200, content=bomb, headers={"Content-Encoding": "gzip"})
    f, _ = factory(handler, max_response_bytes=4096)
    c = f.client()
    with pytest.raises(ResponseTooLarge):
        c.get("https://x.example/big")
    with pytest.raises(ResponseTooLarge):
        c.get("https://x.example/bomb")
    assert len(c.get("https://x.example/big", max_bytes=10_000).content) == 5000
    ok = gzip.compress(b"hello world")
    f2, _ = factory(lambda r: httpx.Response(200, content=ok, headers={"Content-Encoding": "gzip"}))
    assert f2.client().get("https://x.example/").text == "hello world"


def test_ssrf_guard_and_redirects():
    def handler(req):
        p = req.url.path
        if p == "/to-private":
            return httpx.Response(302, headers={"Location": "http://internal.corp/admin"})
        if p == "/to-file":
            return httpx.Response(302, headers={"Location": "file:///etc/passwd"})
        if p == "/to-other":
            return httpx.Response(307, headers={"Location": "https://other.example/landing"})
        return httpx.Response(200, json={"host": req.url.host, "auth": req.headers.get("authorization")})
    resolver = {"internal.corp": ["10.1.2.3"], "public.example": ["93.184.216.34"],
                "other.example": ["93.184.216.35"], "mapped.example": ["::ffff:169.254.169.254"]}
    f, _ = factory(handler, resolver=lambda h: resolver.get(h, []))
    c = f.client()
    assert c.get_json("https://public.example/x")["host"] == "public.example"
    for url in ("http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/meta-data",
                "https://internal.corp/", "https://mapped.example/", "ftp://public.example/"):
        with pytest.raises(ScopeError):
            c.get(url)
    with pytest.raises(ScopeError):
        c.get("https://public.example/to-private")
    with pytest.raises(ScopeError):
        c.get("https://public.example/to-file")
    r = c.get("https://public.example/to-other", headers={"Authorization": "Bearer secret"})
    assert r.json() == {"host": "other.example", "auth": None}        # credentials not forwarded cross-host
    assert r.history and "307" in r.history[0]
    assert f.client(allow_private=True).get_json("https://internal.corp/")["host"] == "internal.corp"
    assert f.client(allow_hosts=["internal.corp"]).get("https://internal.corp/").ok


def test_cache_revalidation(sqlite_platform):
    calls = []

    def handler(req):
        calls.append(dict(req.headers))
        if req.headers.get("if-none-match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, json={"v": 1}, headers={"ETag": '"v1"', "Content-Type": "application/json"})
    f, ft = factory(handler, cache=sqlite_platform.cache)
    c = f.client("cached", cache_ttl=60)
    r1 = c.get("https://api.example/data", params={"q": "x"})
    r2 = c.get("https://api.example/data", params={"q": "x"})
    assert r1.json() == r2.json() == {"v": 1} and r2.from_cache and len(calls) == 1
    import datetime as dt
    real = sqlite_platform.cache.clock
    sqlite_platform.cache.clock = lambda: real() + dt.timedelta(seconds=120)
    try:
        r3 = c.get("https://api.example/data", params={"q": "x"})
    finally:
        sqlite_platform.cache.clock = real
    assert r3.revalidated and r3.json() == {"v": 1} and len(calls) == 2
    assert calls[1]["if-none-match"] == '"v1"'
    c.get("https://api.example/data", params={"q": "other"})
    assert len(calls) == 3


def test_platform_for_testing_transport(tmp_path):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path, transport=httpx.MockTransport(lambda r: httpx.Response(200, text="mocked")))
    try:
        assert p.http.client().get("https://anything.example/").text == "mocked"
    finally:
        p.close()


# ------------------------------------------------------------- connectors --
class OpenData(Connector):
    name = "opendata"
    label = "Open data"
    category = "research"
    data_types = ["org"]


class Keyed(Connector):
    name = "keyed"
    label = "Needs key"
    credential_fields = [CredentialField("api_key", "API key")]
    rate_limit = 5.0


class People(Connector):
    name = "people"
    label = "Professional directory"
    personal_data = True
    terms_note = "Requires a commercial licence."


def test_connector_gating(sqlite_platform):
    p = sqlite_platform
    for cls in (OpenData, Keyed, People):
        p.connectors.register(cls)
    assert p.connectors.names() == ["keyed", "opendata", "people"]
    assert p.connectors.get("opendata").status().state is ConnectorState.READY
    st = p.connectors.get("keyed").status()
    assert st.state is ConnectorState.NOT_CONFIGURED and st.missing == ["api_key"]
    with pytest.raises(ConnectorNotReady):
        p.connectors.get("keyed").ensure_ready()
    p.connectors.get("keyed").set_credential("api_key", "abc", actor="alice")
    assert p.connectors.get("keyed").status().ready and p.connectors.get("keyed").credential("api_key") == "abc"
    assert p.secrets.get("connector.keyed.api_key") == "abc"
    assert p.connectors.get("people").status().state is ConnectorState.NOT_APPROVED
    p.config.privacy.auto_approve_non_personal = False
    assert p.connectors.get("opendata").status().state is ConnectorState.NOT_APPROVED
    p.connectors.approve("opendata", actor="alice")
    p.connectors.approve("people", actor="alice")
    assert p.connectors.get("people").status().ready and p.connectors.get("opendata").status().ready
    p.connectors.set_enabled("people", False, actor="alice")
    assert p.connectors.get("people").status().state is ConnectorState.DISABLED
    from webcheck_pro.platform.config import Config
    saved = Config.load(paths=p.paths, env={})
    assert "people" in saved.privacy.approved_sources and "people" in saved.privacy.disabled_connectors
    p.connectors.revoke("opendata", actor="alice")
    assert p.connectors.get("opendata").status().state is ConnectorState.NOT_APPROVED
    p.config.privacy.auto_approve_non_personal = True
    d = p.connectors.get("keyed").describe()
    assert d["credential_fields"][0]["name"] == "api_key" and d["state"] == "ready" and "abc" not in str(d)
    assert p.connectors.get("keyed").http().rate == 5.0
    assert [e.action for e in p.audit.query(target_type="connector")].count("connector.approve") == 2
    with pytest.raises(KeyError):
        p.connectors.get("missing")

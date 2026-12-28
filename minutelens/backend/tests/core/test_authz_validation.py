import pytest
from fastapi.routing import APIRoute

from minutelens_api.admin import safe

PUBLIC = {"/v1/auth/enroll", "/v1/auth/refresh", "/healthz"}
SAMPLE = {"/v1/news/{story_id}": "/v1/news/st_abc"}


def _routes(app):
    for r in app.routes:
        if isinstance(r, APIRoute):
            for m in r.methods:
                yield m, r.path


async def test_every_non_auth_route_requires_token(app, client, tokens, clock):
    routes = [(m, p) for m, p in _routes(app) if p not in PUBLIC]
    assert len(routes) == 10   # logout, status, instruments, quotes, bars, calendar, news x2, coverage, stream
    for m, p in routes:
        url = SAMPLE.get(p, p)
        r = await client.request(m, url)
        assert r.status_code == 401, (m, p)
        assert r.json()["error"]["code"] == "unauthenticated", (m, p)
        r = await client.request(m, url, headers={"Authorization": "Bearer mla_" + "A" * 43})
        assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"
        r = await client.request(m, url, headers={"Authorization": "Basic Zm9vOmJhcg=="})
        assert r.status_code == 401
    clock.advance(minutes=16)
    for m, p in routes:
        r = await client.request(m, SAMPLE.get(p, p), headers={"Authorization": f"Bearer {tokens['access_token']}"})
        assert r.status_code == 401 and r.json()["error"]["code"] == "session_expired", (m, p)


async def test_docs_and_openapi_disabled_and_no_cors(client):
    for path in ("/docs", "/openapi.json", "/redoc"):
        r = await client.get(path)
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    r = await client.options("/v1/status", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in r.headers


async def test_security_headers_and_error_envelope(client):
    r = await client.get("/v1/status")
    for h in ("x-content-type-options", "content-security-policy", "cache-control", "referrer-policy"):
        assert h in r.headers
    assert "server" not in r.headers
    assert set(r.json()["error"]) >= {"code", "message", "retryable"}


async def test_untrusted_host_header_rejected(client):
    r = await client.get("/v1/status", headers={"Host": "evil.example"})
    assert r.status_code == 400


async def test_healthz_local_only(client):
    r = await client.get("/healthz")
    assert r.status_code == 200 and r.text == "ok"


async def test_token_in_query_rejected(client, auth, tokens):
    r = await client.get("/v1/stream", params={"access_token": tokens["access_token"]})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_input"


@pytest.mark.parametrize("params", [
    {"ids": "AAPL"}, {"ids": "xnas:aapl"}, {"ids": "XNAS:AAPL;DROP"}, {"ids": "XNAS:" + "A" * 13},
    {"ids": ",".join(f"XNAS:A{i}" for i in range(51))}, {},
])
async def test_quotes_id_validation(client, auth, params):
    r = await client.get("/v1/quotes", params=params, headers=auth)
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_input"


async def test_fifty_ids_accepted(client, auth):
    r = await client.get("/v1/quotes", params={"ids": ",".join(f"XNAS:A{i}" for i in range(50))}, headers=auth)
    assert r.status_code == 200


@pytest.mark.parametrize("path,params", [
    ("/v1/instruments/search", {"q": "a" * 201}),
    ("/v1/instruments/search", {"q": "bad\x00q"}),
    ("/v1/instruments/search", {"q": "apple", "limit": 51}),
    ("/v1/instruments/search", {"q": "apple", "limit": 0}),
    ("/v1/news/search", {"limit": 201}),
    ("/v1/news/search", {"min_relevance": 2}),
    ("/v1/news/search", {"kinds": "rumour"}),
    ("/v1/news/search", {"from": "2026-01-01T00:00:00Z", "to": "2026-03-01T00:00:00Z"}),   # > 31 days
    ("/v1/news/search", {"from": "2026-03-01T00:00:00"}),                                   # naive
    ("/v1/news/search", {"cursor": "forged.cursor"}),
    ("/v1/news/search", {"sources": "<script>"}),
    ("/v1/bars", {"id": "XNAS:AAPL", "from": "2026-03-01T00:00:00Z", "to": "2026-03-20T00:00:00Z"}),
    ("/v1/bars", {"id": "XNAS:AAPL", "from": "2026-03-09T15:00:00Z", "to": "2026-03-09T14:00:00Z"}),
    ("/v1/bars", {"id": "XNAS:AAPL", "from": "2026-03-09T14:00:00Z", "to": "2026-03-09T15:00:00Z", "sessions": "night"}),
    ("/v1/bars", {"id": "XNAS:AAPL", "from": "2026-03-09T14:00:00Z", "to": "2026-03-09T15:00:00Z", "adjustment": "div"}),
    ("/v1/coverage", {"from": "2026-01-01T00:00:00Z", "to": "2026-03-01T00:00:00Z"}),
    ("/v1/calendar", {"from": "2020-01-01", "to": "2026-01-01"}),
    ("/v1/news/bad$id", {}),
])
async def test_input_limits(client, auth, path, params):
    r = await client.get(path, params=params, headers=auth)
    assert r.status_code == 400, (path, params, r.text)
    assert r.json()["error"]["code"] == "invalid_input"


async def test_bars_more_than_five_trading_days_rejected(client, auth):
    # Mon 2026-03-02 .. Mon 2026-03-09 = 6 trading days (within the 9-calendar-day ceiling).
    r = await client.get("/v1/bars", params={"id": "XNAS:AAPL", "from": "2026-03-02T13:00:00Z",
                                             "to": "2026-03-09T21:00:00Z"}, headers=auth)
    assert r.status_code == 400 and "5 trading days" in r.json()["error"]["message"]


async def test_body_size_limit(client):
    r = await client.post("/v1/auth/enroll", content=b"{" + b" " * 20000 + b"}",
                          headers={"Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["error"]["code"] == "invalid_input"


async def test_last_event_id_validation(client, auth):
    r = await client.get("/v1/stream", headers={**auth, "Last-Event-ID": "abc"})
    assert r.status_code == 400
    r = await client.get("/v1/stream", headers={**auth, "Last-Event-ID": "1" * 21})
    assert r.status_code == 400


async def test_device_rate_limit_429(client, auth, app):
    app.state.limiters["device"].__init__(3, 0.001)
    codes = [(await client.get("/v1/status", headers=auth)).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    r = await client.get("/v1/status", headers=auth)
    assert r.json()["error"]["code"] == "rate_limited" and r.json()["error"]["retryable"] is True
    assert int(r.headers["retry-after"]) >= 1 and r.json()["error"]["retry_after_s"] >= 1


async def test_ip_rate_limit_429(client, app):
    app.state.limiters["ip"].__init__(2, 0.001)
    codes = [(await client.get("/v1/status")).status_code for _ in range(3)]
    assert codes == [401, 401, 429]


async def test_daily_provider_budget(client, auth, core):
    core.budget.limit = 2
    ok = [(await client.get("/v1/quotes", params={"ids": f"XNAS:A{i}"}, headers=auth)).status_code for i in range(2)]
    assert ok == [200, 200]
    r = await client.get("/v1/quotes", params={"ids": "XNAS:ZZ"}, headers=auth)
    assert r.status_code == 429 and r.json()["error"]["code"] == "rate_limited"
    # cached responses do not consume budget
    assert (await client.get("/v1/quotes", params={"ids": "XNAS:A0"}, headers=auth)).status_code == 200


def test_cli_safe_escapes_terminal_sequences():
    assert safe("a\x1b]0;pwn\x07b") == "a\\x1b]0;pwn\\x07b"

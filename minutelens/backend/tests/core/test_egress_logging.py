import gzip
import logging
import re
from pathlib import Path

import httpx
import pytest

from minutelens_api import logsafe
from minutelens_api.egress import EgressBlocked, WebSocketBlocked, build_client, check_ws_url, guard_ws_connect
from minutelens_api.registry import Registry

ALLOWED = {"api.fakeprice.example"}


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"ok": True})


async def test_allow_listed_https_host_passes():
    async with build_client(ALLOWED, inner=httpx.MockTransport(_ok)) as c:
        r = await c.get("https://api.fakeprice.example/v1/x")
        assert r.json() == {"ok": True}


@pytest.mark.parametrize("url", [
    "https://evil.example/steal",
    "http://api.fakeprice.example/v1/x",
    "https://api.fakeprice.example:8443/v1/x",
    "https://user:pw@api.fakeprice.example/v1/x",
    "https://api.fakeprice.example.evil.example/",
    "https://169.254.169.254/latest/meta-data",
])
async def test_non_approved_requests_blocked(url):
    seen = []
    async with build_client(ALLOWED, inner=httpx.MockTransport(lambda r: seen.append(r) or _ok(r))) as c:
        with pytest.raises(EgressBlocked):
            await c.get(url)
    assert seen == []                       # never reached the network layer


async def test_redirects_not_followed_even_when_requested():
    def redirect(r):
        return httpx.Response(302, headers={"Location": "https://evil.example/?apikey=x"})
    async with build_client(ALLOWED, inner=httpx.MockTransport(redirect)) as c:
        with pytest.raises(EgressBlocked):
            await c.get("https://api.fakeprice.example/a", follow_redirects=True)


async def test_response_size_cap_including_gzip_bomb():
    bomb = gzip.compress(b"0" * (3 * 1024 * 1024))
    assert len(bomb) < 10_000

    def handler(r):
        return httpx.Response(200, content=bomb, headers={"Content-Encoding": "gzip"})
    async with build_client(ALLOWED, inner=httpx.MockTransport(handler), max_response_bytes=1024 * 1024) as c:
        with pytest.raises(EgressBlocked):
            await c.get("https://api.fakeprice.example/big")
    small = gzip.compress(b'{"a": 1}')
    async with build_client(ALLOWED, inner=httpx.MockTransport(
            lambda r: httpx.Response(200, content=small, headers={"Content-Encoding": "gzip"}))) as c:
        assert (await c.get("https://api.fakeprice.example/s")).json() == {"a": 1}


def test_client_ignores_env_proxies_and_verifies_tls():
    c = build_client(ALLOWED)
    assert c._trust_env is False
    assert c.follow_redirects is False
    assert c.timeout.connect == 5.0


def test_websocket_guard():
    check_ws_url("wss://stream.fakeprice.example/v2/iex", {"stream.fakeprice.example"})
    for bad in ("ws://stream.fakeprice.example/", "wss://evil.example/", "wss://stream.fakeprice.example:9443/"):
        with pytest.raises(WebSocketBlocked):
            check_ws_url(bad, {"stream.fakeprice.example"})
    calls = []
    g = guard_ws_connect(lambda url: calls.append(url), {"stream.fakeprice.example"})
    g("wss://stream.fakeprice.example/x")
    with pytest.raises(WebSocketBlocked):
        g("wss://evil.example/x")
    assert calls == ["wss://stream.fakeprice.example/x"]


def test_real_adapters_discovered_and_hosts_unioned():
    reg = Registry.load({})
    assert reg.prices[0].name == "alpaca"            # the user's choice (2026-12-29); finnhub via MINUTELENS_PRICE_PROVIDER
    assert len(reg.news) >= 3
    hosts = reg.allowed_hosts()
    # SR-35: with no keys only the keyless public sources are allow-listed (SEC, BLS, Fed, GDELT)
    assert hosts == {"data.sec.gov", "www.sec.gov", "www.bls.gov", "www.federalreserve.gov", "api.gdeltproject.org"}
    assert reg.configured_prices() == []            # no keys in this env -> nothing configured, nothing faked
    reg2 = Registry.load({"ALPACA_API_KEY_ID": "dummy-id", "ALPACA_API_SECRET_KEY": "dummy-secret",
                          "FINNHUB_API_KEY": "dummy-finnhub-key", "MASSIVE_API_KEY": "dummy-massive"})
    assert [p.name for p in reg2.configured_prices()][0] == "alpaca"
    hosts2 = reg2.allowed_hosts()
    assert {"data.alpaca.markets", "stream.data.alpaca.markets", "finnhub.io"} <= hosts2   # Alpaca prices, Finnhub news
    assert "ws.finnhub.io" not in hosts2 and all("/" not in h for h in hosts2)  # no Finnhub trade stream unless chosen
    off = Registry.load({"MINUTELENS_GDELT_ENABLED": "false"})
    assert "api.gdeltproject.org" not in off.allowed_hosts()          # a keyless source switched off is not allowed
    reg3 = Registry.load({"MINUTELENS_PRICE_PROVIDER": "finnhub", "FINNHUB_API_KEY": "dummy-finnhub-key"})
    assert [p.name for p in reg3.configured_prices()] == ["finnhub"] and "ws.finnhub.io" in reg3.allowed_hosts()


def test_demo_providers_refused():
    from minutelens_api.registry import _allowed

    class DemoPrice:
        name = "demo_prices"
        hosts = ()
    assert _allowed(DemoPrice()) is False


def test_adapters_use_only_the_injected_client():
    root = Path(__file__).resolve().parents[2] / "minutelens_api" / "providers"
    offenders = []
    for f in root.rglob("*.py"):
        src = f.read_text()
        if re.search(r"httpx\.(Async)?Client\(|^\s*import requests|urllib\.request|aiohttp", src, re.M):
            offenders.append(str(f))
    assert offenders == []


# ---- logging / redaction ------------------------------------------------------------------------------------
@pytest.mark.parametrize("line", [
    "GET https://api.example.com/v1/quote?symbol=AAPL&apikey=TESTSECRET123",
    "headers={'Authorization': 'Bearer TESTSECRET123'}",
    "APCA-API-SECRET-KEY: TESTSECRET123",
    "token=TESTSECRET123&x=1",
    '{"refresh_token": "TESTSECRET123"}',
])
def test_redaction_patterns(line):
    assert "TESTSECRET123" not in logsafe.redact(line)


def test_own_tokens_and_codes_redacted():
    assert "mla_" + "A" * 43 not in logsafe.redact("token mla_" + "A" * 43)
    assert "ABCDE-FGHJK-MNPQR-STVWX" not in logsafe.redact("code ABCDE-FGHJK-MNPQR-STVWX")


async def test_dummy_key_never_in_logs_during_provider_call(caplog, monkeypatch, tmp_path):
    """SR-07: run a real adapter (Alpaca) call with dummy keys through the shared client and capture all logs."""
    from minutelens_api import secretstore
    from minutelens_api.providers.prices import AlpacaPriceProvider
    logsafe.install("DEBUG")
    env = {"ALPACA_API_KEY_ID": "TESTKEYID123", "ALPACA_API_SECRET_KEY": "TESTSECRET123"}
    secretstore.register_secret_value("TESTSECRET123")
    secretstore.register_secret_value("TESTKEYID123")
    p = AlpacaPriceProvider(env=env)

    def handler(r: httpx.Request) -> httpx.Response:
        logging.getLogger("test.transport").warning("request %s headers=%s", r.url, dict(r.headers))
        return httpx.Response(500, json={"message": "boom TESTSECRET123"})
    root = logging.getLogger()
    for h in root.handlers:
        h.addFilter(logsafe.RedactingFilter())
    caplog.handler.addFilter(logsafe.RedactingFilter())
    with caplog.at_level(logging.DEBUG):
        async with build_client(set(p.hosts), inner=httpx.MockTransport(handler)) as c:
            with pytest.raises(Exception):
                await p.quotes(c, ["XNAS:AAPL"])
            with pytest.raises(EgressBlocked):
                await c.get("https://evil.example/?apikey=TESTSECRET123")
    text = caplog.text + "".join(str(r.exc_text or "") for r in caplog.records)
    assert caplog.records, "expected some log output"
    assert "TESTSECRET123" not in text and "TESTKEYID123" not in text
    assert logging.getLogger("httpx").level >= logging.WARNING
    assert logging.getLogger("httpcore").level >= logging.WARNING


def test_redacting_filter_on_exceptions():
    rec = logging.LogRecord("x", logging.ERROR, __file__, 1, "failed %s", ("apikey=TESTSECRET123",), None)
    try:
        raise RuntimeError("Authorization: Bearer TESTSECRET123")
    except RuntimeError:
        import sys
        rec.exc_info = sys.exc_info()
    logsafe.RedactingFilter().filter(rec)
    assert "TESTSECRET123" not in rec.getMessage() and "TESTSECRET123" not in rec.exc_text

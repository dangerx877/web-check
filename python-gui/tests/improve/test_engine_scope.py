"""Engine core (10-engine): target parsing, SSRF/scope guard with DNS pinning, request pipeline
(budget, retries, per-host politeness, redirects, proxy, charset detection). Local servers only."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from webcheck_pro.core.context import (BlockedRequest, RequestBudgetExceeded, ScanConfig, ScanContext,
                                       decode_body, detect_encoding, ip_is_non_public)
from webcheck_pro.core.target import Target, canonical_ipv4, homograph_risk

LATIN1_PAGE = "<html><head><meta charset=\"iso-8859-1\"></head><body>caf\u00e9 \u20ac</body></html>"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    counters: dict[str, int] = {}
    lock = threading.Lock()

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _count(self, key):
        with self.lock:
            self.counters[key] = self.counters.get(key, 0) + 1
            return self.counters[key]

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if self.path == "/see-other":
            self._send(303, headers={"Location": "/method"})
        elif self.path.startswith("/flaky"):
            self._send(503, b"busy", {"Retry-After": "0"})
        else:
            self._send(200, b"post")

    def do_GET(self):  # noqa: C901
        p = self.path
        if p == "/method":
            self._send(200, self.command.encode())
        elif p == "/echo":
            body = f"auth={self.headers.get('Authorization')};cookie={self.headers.get('Cookie')};" \
                   f"x={self.headers.get('X-Other')}"
            self._send(200, body.encode())
        elif p.startswith("/to/"):
            self._send(302, headers={"Location": "http://" + p[len("/to/"):]})
        elif p == "/same":
            self._send(302, headers={"Location": "/echo"})
        elif p.startswith("/flaky"):
            key = p
            if self._count(key) <= 2:
                self._send(503, b"busy", {"Retry-After": "0"})
            else:
                self._send(200, b"recovered")
        elif p == "/latin1-meta":
            self._send(200, LATIN1_PAGE.encode("cp1252"), {"Content-Type": "text/html"})
        elif p == "/latin1-header":
            self._send(200, "caf\u00e9".encode("latin-1"), {"Content-Type": "text/plain; charset=ISO-8859-1"})
        elif p == "/utf8-nocharset":
            self._send(200, "\u00fcber \u2713".encode(), {"Content-Type": "text/plain"})
        elif p == "/big":
            self._send(200, b"x" * 5000, {"Content-Type": "text/plain"})
        else:
            self._send(200, b"ok", {"Content-Type": "text/plain"})

    do_HEAD = do_GET


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


def _ctx(url, **kw):
    return ScanContext(Target.parse(url), ScanConfig(**kw))


# ------------------------------------------------------------------------------- Target --
@pytest.mark.parametrize("text,host", [
    ("http://2130706433/", "127.0.0.1"), ("http://0x7f.1/", "127.0.0.1"), ("http://0177.0.0.1/", "127.0.0.1"),
    ("http://127.1/", "127.0.0.1"), ("http://0x7F000001/", "127.0.0.1"), ("169.254.169.254", "169.254.169.254"),
    ("http://0xa9.0xfe.0xa9.0xfe/", "169.254.169.254"), ("3232235521", "192.168.0.1"),
])
def test_numeric_ipv4_forms_are_canonicalised(text, host):
    t = Target.parse(text)
    assert t.host == host and t.is_ip and t.is_private


@pytest.mark.parametrize("text", ["1.2.3.256", "example.1", "1.2.3.4.5", "0x1g.1", "http://[fe80::1%25eth0]/"])
def test_invalid_numeric_hosts_rejected(text):
    with pytest.raises(ValueError):
        Target.parse(text)


def test_canonical_ipv4_unit():
    assert canonical_ipv4("example.com") is None
    assert canonical_ipv4("8.8.8.8") == "8.8.8.8"
    assert canonical_ipv4("134744072") == "8.8.8.8"
    assert canonical_ipv4("1.2.3.4.") == "1.2.3.4"
    with pytest.raises(ValueError):
        canonical_ipv4("09.1.1.1")


def test_mapped_and_cgnat_targets_are_private():
    assert Target.parse("http://[::ffff:127.0.0.1]/").is_private
    assert Target.parse("http://[::ffff:7f00:1]/").is_private
    assert Target.parse("100.64.1.1").is_private
    assert not Target.parse("93.184.216.34").is_private


@pytest.mark.parametrize("ip,bad", [
    ("64:ff9b::7f00:1", True), ("64:ff9b::808:808", False), ("2002:7f00:1::", True),
    ("2002:808:808::", True),   # Python treats all of 6to4 (2002::/16) as not globally reachable: conservative
    ("::127.0.0.1", True), ("2130706433", True), ("0x7f.1", True), ("[::1]", True), ("fe80::1%eth0", True),
    ("198.18.0.1", True), ("192.0.2.1", True), ("255.255.255.255", True), ("1.1.1.1", False),
])
def test_ip_is_non_public_extended(ip, bad):
    assert ip_is_non_public(ip) is bad


def test_idna2008_and_display_host():
    t = Target.parse("faß.de")
    assert t.host == "xn--fa-hia.de"         # UTS #46 non-transitional (IDNA2003 would give fass.de)
    assert t.unicode_host == "faß.de"
    assert Target.parse("BÜCHER.de").host == "xn--bcher-kva.de"


@pytest.mark.parametrize("host,risky", [
    ("аррӏе.com", True), ("xn--80ak6aa92e.com", True), ("paypaӏ.com", True), ("gооgle.com", True),
    ("bücher.de", False), ("例え.jp", False), ("münchen.de", False), ("пример.рф", False), ("example.com", False),
    ("ελληνικά.gr", False),
])
def test_homograph_detection(host, risky):
    assert bool(Target.parse(host).homograph_warning) is risky
    assert bool(homograph_risk(Target.parse(host).host)) is risky


# ------------------------------------------------------------------------- scope guard --
def test_guard_installed_on_direct_pool_only():
    ctx = _ctx("http://127.0.0.1:1/", trust_env=False)
    proxied = _ctx("http://127.0.0.1:1/", proxy="http://127.0.0.1:3128", trust_env=False)
    try:
        assert ctx.pinning_active
        assert not proxied.pinning_active
    finally:
        ctx.close()
        proxied.close()


def test_dns_resolved_once_and_pinned(monkeypatch):
    """DNS rebinding: the first answer is pinned; a later private answer is never used."""
    answers = iter([["93.184.216.34"], ["127.0.0.1"], ["127.0.0.1"]])
    calls = []

    def fake(host):
        calls.append(host)
        return next(answers)

    ctx = _ctx("https://www.example.com/", allow_private_redirects=False)
    monkeypatch.setattr(ScanContext, "_resolve_host", staticmethod(fake))
    try:
        ctx.check_scope("https://rebind.example.net/")       # public at check time
        assert ctx._connect_ips("rebind.example.net") == ["93.184.216.34"]   # still the pinned answer
        assert ctx._connect_ips("REBIND.example.net.") == ["93.184.216.34"]
        assert calls == ["rebind.example.net"]
    finally:
        ctx.close()


def test_mixed_answers_never_dial_private(monkeypatch):
    ctx = _ctx("https://www.example.com/")
    monkeypatch.setattr(ScanContext, "_resolve_host", staticmethod(
        lambda h: ["93.184.216.34", "127.0.0.1"] if h == "www.example.com" else ["10.0.0.1", "8.8.8.8"]))
    try:
        assert ctx._connect_ips("www.example.com") == ["93.184.216.34"]   # target itself: filtered
        assert ctx._connect_ips("other.example.com") == ["8.8.8.8"]
        with pytest.raises(BlockedRequest):
            ctx.check_scope("http://other.example.com/")   # pre-check stays strict (any private -> refuse)
    finally:
        ctx.close()


def test_connect_time_guard_catches_what_precheck_missed(server, monkeypatch):
    """Even if the pre-check is bypassed (TOCTOU), the connection to a private IP is refused."""
    ctx = _ctx(f"http://127.0.0.1:{server}/", allow_private_redirects=False, trust_env=False)
    monkeypatch.setattr(ScanContext, "check_scope", lambda self, url: None)
    try:
        assert ctx.get(f"http://127.0.0.1:{server}/").status == 200        # deliberate internal target
        with pytest.raises(BlockedRequest):
            ctx.get(f"http://localhost:{server}/")
        assert ctx.blocked_count >= 1
    finally:
        ctx.close()


@pytest.mark.parametrize("spelling", ["2130706433", "0x7f.1", "0177.0.0.1", "127.1", "[::ffff:127.0.0.1]"])
def test_numeric_spellings_blocked_for_public_policy(server, spelling):
    ctx = _ctx(f"http://localhost:{server}/", allow_private_redirects=False, trust_env=False)
    try:
        with pytest.raises(BlockedRequest):
            ctx.get(f"http://{spelling}:{server}/")
        # also as a redirect hop (httpx itself rejects some spellings in Location: also BlockedRequest)
        with pytest.raises(BlockedRequest):
            ctx.get(f"http://localhost:{server}/to/{spelling}:{server}/")
    finally:
        ctx.close()


def test_numeric_spelling_reaches_lab_target(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", trust_env=False)    # private target: lab use allowed
    try:
        assert ctx.get(f"http://2130706433:{server}/").status == 200
    finally:
        ctx.close()


# ------------------------------------------------------------------------ request pipeline --
def test_request_budget_counts_target_only(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", max_requests=3, trust_env=False)
    try:
        for _ in range(3):
            ctx.get(ctx.url("/"))
        with pytest.raises(RequestBudgetExceeded):
            ctx.get(ctx.url("/"))
        assert ctx.get(f"http://localhost:{server}/").status == 200      # other host: not budgeted
        assert ctx.target_request_count == 3 and ctx.request_count == 4
    finally:
        ctx.close()


def test_retries_on_503_with_retry_after(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", retries=2, retry_backoff=0.01, trust_env=False)
    try:
        r = ctx.get(ctx.url("/flaky-a"))
        assert r.status == 200 and r.text == "recovered" and ctx.retry_count == 2
    finally:
        ctx.close()
    ctx = _ctx(f"http://127.0.0.1:{server}/", trust_env=False)            # default: no retries
    try:
        assert ctx.get(ctx.url("/flaky-b")).status == 503
        ctx2 = _ctx(f"http://127.0.0.1:{server}/", retries=3, retry_backoff=0.01, trust_env=False)
        assert ctx2.request("POST", ctx.url("/flaky-c")).status == 503    # non-idempotent: never retried
        assert ctx2.retry_count == 0
        ctx2.close()
    finally:
        ctx.close()


def test_retry_on_connection_error(server):
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()                                      # nothing listens there now
    ctx = _ctx(f"http://127.0.0.1:{port}/", retries=2, retry_backoff=0.01, trust_env=False)
    try:
        with pytest.raises(httpx.ConnectError):
            ctx.get(ctx.url("/"))
        assert ctx.retry_count == 2
    finally:
        ctx.close()


def test_cross_origin_redirect_drops_credentials(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", trust_env=False)
    hdrs = {"Authorization": "Bearer s3cret", "Cookie": "sid=1", "X-Other": "kept"}
    try:
        r = ctx.get(ctx.url(f"/to/localhost:{server}/echo"), headers=hdrs)
        assert r.text == "auth=None;cookie=None;x=kept"
        r = ctx.get(ctx.url("/same"), headers=hdrs)                      # same origin: kept
        assert r.text == "auth=Bearer s3cret;cookie=sid=1;x=kept"
    finally:
        ctx.close()


def test_303_switches_to_get(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", trust_env=False)
    try:
        r = ctx.request("POST", ctx.url("/see-other"))
        assert r.text == "GET" and r.history and r.history[0].startswith("303 ")
    finally:
        ctx.close()


def test_per_host_politeness(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", request_delay=0.3, trust_env=False)
    # The test server listens on IPv4 only. Windows resolves localhost to ::1 first and only reports the
    # refused IPv6 connect after ~2 s of SYN retransmits, so pin localhost to 127.0.0.1: the test is about
    # two host *names* having separate politeness clocks, not about dual-stack fallback.
    resolve = ctx._resolve_host
    ctx._resolve_host = lambda h: ["127.0.0.1"] if h == "localhost" else resolve(h)
    try:
        t0 = time.monotonic()
        for _ in range(2):
            ctx.get(f"http://127.0.0.1:{server}/")
            ctx.get(f"http://localhost:{server}/")
        elapsed = time.monotonic() - t0
        assert 0.25 <= elapsed < 0.75          # global throttling would need >= 0.9 s
    finally:
        ctx.close()


def test_truncated_flag(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", trust_env=False)
    try:
        r = ctx.get(ctx.url("/big"), max_body=100)
        assert r.truncated and len(r.content) == 100
        assert not ctx.get(ctx.url("/")).truncated
    finally:
        ctx.close()


def test_cached_get_dedupes_identical_requests(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", trust_env=False)
    try:
        a = ctx.cached_get(ctx.url("/"))
        b = ctx.cached_get(ctx.url("/"))
        c = ctx.cached_get(ctx.url("/"), max_body=10)
        assert a is b and c is not a and ctx.request_count == 2
    finally:
        ctx.close()


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[str] = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.seen.append(self.path)
        body = b"via-proxy"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_explicit_http_proxy():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ctx = _ctx("http://example.invalid/", proxy=f"http://127.0.0.1:{srv.server_address[1]}", trust_env=False)
        try:
            r = ctx.get("http://example.invalid/page")
            assert r.text == "via-proxy" and _ProxyHandler.seen[-1] == "http://example.invalid/page"
        finally:
            ctx.close()
    finally:
        srv.shutdown()


# ------------------------------------------------------------------------------ encodings --
@pytest.mark.parametrize("body,charset,ct,expected", [
    (b"\xef\xbb\xbfhi", "latin-1", "text/html", "utf-8-sig"),          # BOM wins over header
    ("\u00e9".encode("utf-16"), None, "text/plain", "utf-16"),
    (b"caf\xe9", "ISO-8859-1", "text/plain", "cp1252"),                # WHATWG: latin1 label = windows-1252
    (b"<meta charset='shift_jis'>", None, "text/html", "shift_jis"),
    (b'<meta http-equiv="Content-Type" content="text/html; charset=windows-1251">', None, "text/html", "cp1251"),
    ("\u00fc".encode(), None, "text/plain", "utf-8"),
    (b"caf\xe9 au lait", None, "text/plain", "cp1252"),                # not UTF-8 -> windows-1252
    (b"ok", "no-such-charset", "text/plain", "utf-8"),
    (b"ok", "zlib", "text/plain", "utf-8"),                            # bytes-to-bytes codec refused
    (b"ok", "unicode_escape", "text/plain", "utf-8"),
    (b"<meta charset=utf-16>", None, "text/html", "utf-8"),            # <meta> cannot select UTF-16
    ("\u00fc".encode()[:1], None, "text/plain", "utf-8"),              # truncated multi-byte sequence
])
def test_detect_encoding(body, charset, ct, expected):
    assert detect_encoding(body, charset, ct) == expected
    text, enc = decode_body(body, charset, ct)
    assert isinstance(text, str) and enc == expected


def test_encoding_end_to_end(server):
    ctx = _ctx(f"http://127.0.0.1:{server}/", trust_env=False)
    try:
        r = ctx.get(ctx.url("/latin1-meta"))
        assert "caf\u00e9 \u20ac" in r.text and r.encoding == "cp1252"
        r = ctx.get(ctx.url("/latin1-header"))
        assert r.text == "caf\u00e9"
        r = ctx.get(ctx.url("/utf8-nocharset"))
        assert r.text == "\u00fcber \u2713" and r.encoding == "utf-8"
    finally:
        ctx.close()

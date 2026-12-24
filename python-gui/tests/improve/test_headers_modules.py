"""04-headers: module tests against a small local HTTP server (duplicate / malformed headers,
cookie deletion, CORS probe gating, mixed content) plus linear-time checks of the new parsers."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from webcheck_pro.core.context import ScanConfig
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Severity
from webcheck_pro.modules.security import security_headers as sh
from webcheck_pro.modules.security.cookies import analyze_cookies, parse_set_cookie
from webcheck_pro.modules.security.mixed_content_sri import upgrades_insecure_requests

PAGES: dict[str, tuple[list[tuple[str, str]], str]] = {
    # Duplicate-but-identical and conflicting headers, as servers/proxies often emit them
    "/dup": ([("X-Frame-Options", "DENY"), ("X-Frame-Options", "DENY"),
              ("X-Content-Type-Options", "nosniff"), ("X-Content-Type-Options", "nosniff"),
              ("Content-Security-Policy", "default-src 'self'"),
              ("Content-Security-Policy", "script-src * 'unsafe-inline'"),
              ("Referrer-Policy", "unsafe-url"), ("Referrer-Policy", "strict-origin-when-cross-origin"),
              ("Cross-Origin-Opener-Policy", "Same-Origin"),
              ("Permissions-Policy", "geolocation 'none'; camera 'none'"),
              ("X-XSS-Protection", "1; mode=block")],
             "<html><head><title>d</title></head><body>hi</body></html>"),
    # Logout response deleting the session cookie + a CSRF cookie without SameSite
    "/logout": ([("Set-Cookie", "PHPSESSID=deleted; Max-Age=0; Path=/"),
                 ("Set-Cookie", "csrftoken=abc; Path=/")],
                "<html><body>bye</body></html>"),
    # CORS that trusts anything ending in the host name (suffix-match bug)
    "/cors-suffix": ([], "<html><body>api</body></html>"),
    # CSP that allows a known JSONP/Angular host + mixed content + bad SRI
    "/csp-bypass": ([("Content-Security-Policy",
                      ("default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; object-src 'none'; "
                       "base-uri 'none'; frame-ancestors 'none'"))],
                    ('<html><head><script src="https://cdnjs.cloudflare.com/x.js" integrity="sha256-xyz">'
                     '</script><img src="http://img.example/a.png"></head><body></body></html>')),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        headers, body = PAGES.get(path, ([], "<html><body>x</body></html>"))
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in headers:
            self.send_header(k, v)
        origin = self.headers.get("Origin")
        if path == "/cors-suffix" and origin and origin.endswith("127.0.0.1"):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        data = body.encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="module")
def base_url():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def run(url, modules, profile="standard", authorized=False):
    cfg = ScanConfig.for_profile(profile, authorized=authorized, timeout=5)
    rep = Scanner(url, cfg, modules=modules).run()
    out = {r.module: r for r in rep.results}
    for r in out.values():
        assert r.error is None, (r.module, r.error)
    return out


def has(result, text, sev=None):
    return any(text.lower() in f.title.lower() and (sev is None or f.severity == sev) for f in result.findings)


def test_duplicate_headers_handled_like_browsers(base_url):
    r = run(base_url + "/dup", ["security_headers"])["security_headers"]
    t = r.data["tests"]
    assert t["x-frame-options"]["result"] == "x-frame-options-sameorigin-or-deny"   # "DENY, DENY"
    assert t["x-content-type-options"]["pass"]                                        # "nosniff, nosniff"
    assert t["content-security-policy"]["pass"]               # two policies are intersected
    assert t["referrer-policy"]["effective"] == "strict-origin-when-cross-origin"     # last valid wins
    assert t["cross-origin-opener-policy"]["modifier"] == -5
    assert not has(r, "Clickjacking") and not has(r, "X-Content-Type-Options")
    assert has(r, "Cross-Origin-Opener-Policy header is invalid", Severity.LOW)
    assert has(r, "Permissions-Policy header is malformed", Severity.LOW)
    assert has(r, "X-XSS-Protection", Severity.INFO)
    assert r.data["permissions_policy"]["valid"] is False


def test_deleted_cookie_produces_no_findings(base_url):
    res = run(base_url + "/logout", ["cookies", "security_headers"])
    c = res["cookies"]
    assert c.data["deleted"] == ["PHPSESSID"]
    assert not any("PHPSESSID" in f.title for f in c.findings)
    assert has(c, "Anti-CSRF cookie 'csrftoken' without SameSite", Severity.LOW)
    assert res["security_headers"].data["tests"]["cookies"]["result"] == "cookies-anticsrf-without-samesite-flag"


def test_cors_bypass_probes_need_authorisation(base_url):
    std = run(base_url + "/cors-suffix", ["cors"], profile="standard")["cors"]
    assert {p["probe"] for p in std.data["probes"]} == {"arbitrary", "null"}
    assert std.data["bypass_probes"].startswith("skipped")
    assert not any(f.severity >= Severity.MEDIUM for f in std.findings)
    act = run(base_url + "/cors-suffix", ["cors"], profile="active", authorized=True)["cors"]
    assert has(act, "Origin allow-list can be bypassed with credentials", Severity.HIGH)
    assert has(act, "without 'Vary: Origin'", Severity.LOW)
    hit = [p for p in act.data["probes"] if p["classification"] == "reflected"]
    assert [p["probe"] for p in hit] == ["suffix-match-bypass"]


def test_csp_bypass_mixed_content_and_sri_findings(base_url):
    res = run(base_url + "/csp-bypass", ["security_headers", "mixed_content_sri"])
    h = res["security_headers"]
    assert has(h, "JSONP / AngularJS", Severity.MEDIUM)
    assert any(b["host"] == "cdnjs.cloudflare.com" for b in h.data["csp_bypasses"])
    m = res["mixed_content_sri"]
    assert has(m, "without Subresource Integrity", Severity.LOW)       # sha256-xyz is not usable
    assert not has(m, "mixed content")                                  # the page itself is http


def test_new_parsers_are_linear():
    inputs = ["\n" * 200_000, " " * 200_000, ";" * 200_000, "," * 200_000, "(" * 200_000, '"' * 200_000,
              "a." * 100_000, "*." * 100_000, "'" * 200_000, "=" * 200_000]
    for text in inputs:
        t = time.perf_counter()
        sh.analyze_csp(text)
        sh.analyze_csp("script-src " + text)
        sh.source_allows_url(text, "https://a.example/")
        sh.analyze_hsts(text, "https")
        sh.analyze_xfo(text, {"policy": {}, "source": "header"})
        sh.analyze_referrer(text, meta=text)
        sh.analyze_permissions_policy(text)
        sh.analyze_coop([text])
        upgrades_insecure_requests([text])
        analyze_cookies([parse_set_cookie("a=1;" + text) or parse_set_cookie("a=1")], True, "example.com")
        el = time.perf_counter() - t
        assert el < 2.0, f"{el:.2f}s on input starting {text[:12]!r}"

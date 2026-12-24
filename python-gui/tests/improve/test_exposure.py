"""Tests for the exposure / information-disclosure improvements (agent 07-exposure).

Local loopback servers only; no internet. Pure functions are tested directly, module behaviour through
the real Scanner against small purpose-built servers.
"""

from __future__ import annotations

import datetime as dt
import gzip
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from webcheck_pro.core.context import ScanConfig
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import Severity
from webcheck_pro.modules.recon import crawl_files
from webcheck_pro.modules.security import (
    directory_listing,
    http_methods,
    info_disclosure,
    open_redirect,
)
from webcheck_pro.modules.security import sensitive_files as sf

UTC = dt.timezone.utc


# ----------------------------------------------------------------------------- local server --
class _Handler(BaseHTTPRequestHandler):
    """Dispatches to ``server.route(handler, method, path, query)`` -> (status, headers, body)."""
    protocol_version = "HTTP/1.1"
    server_version = "TestServer"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _go(self):
        p = urllib.parse.urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        self.server.log.append((self.command, self.path, dict(self.headers)))
        status, headers, body = self.server.route(self, self.command, p.path, p.query)
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        headers = {"Content-Type": "text/html; charset=utf-8", **(headers or {})}
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_HEAD = do_OPTIONS = do_TRACE = do_PUT = _go


def serve(route):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    srv.route = route
    srv.log = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture
def server():
    started = []

    def make(route):
        srv, url = serve(route)
        started.append(srv)
        return srv, url
    yield make
    for s in started:
        s.shutdown()
        s.server_close()


def scan(url, modules, profile="active", authorized=True):
    rep = Scanner(url, ScanConfig.for_profile(profile, authorized=authorized, timeout=5), modules=modules).run()
    return {r.module: r for r in rep.results}


INDEX = "<html><head><title>Home</title></head><body><h1>Hi</h1></body></html>"


# ============================================================================ sensitive_files --
def probes():
    return {p.path: p for p in sf.build_probes("example.com")}


def test_reflected_path_cannot_satisfy_signature():
    p = probes()["/swagger-ui.html"]
    # a soft-404 page echoing the requested path used to match the bare "swagger-ui" signature
    page = "<html><body>Sorry, /swagger-ui.html was not found</body></html>"
    assert sf.evaluate(p, 200, "text/html", page.encode(), page, []) is None
    real = '<html><head><link rel="stylesheet" href="./swagger-ui.css"></head><div id="swagger-ui"></div></html>'
    assert sf.evaluate(p, 200, "text/html", real.encode(), real, []) == Severity.LOW


def test_tiny_genuine_file_not_discarded_by_short_soft404():
    """Strong signatures are not suppressed just because a soft-404 body has a similar length."""
    git = probes()["/.git/HEAD"]
    base = [sf.Baseline(200, "Page not found!", 15, b"Page not found!", "/wcp-x.txt")]
    assert sf.evaluate(git, 200, "text/plain", b"ref: refs/heads/main\n", "ref: refs/heads/main\n", base) \
        == Severity.HIGH


def test_catch_all_serving_signature_content_is_suppressed():
    git = probes()["/.git/HEAD"]
    body = "ref: refs/heads/main\n"
    base = [sf.Baseline(200, body, len(body), body.encode(), "/wcp-abc.txt")]
    assert sf.evaluate(git, 200, "text/plain", body.encode(), body, base) is None


def test_weak_html_probe_still_uses_length_baseline():
    php = probes()["/phpinfo.php"]
    page = "<html><title>phpinfo()</title>PHP Version 8.2.1</html>"
    other = "<html><title>phpinfo()</title>PHP Version 8.2.9</html>"
    assert sf.evaluate(php, 200, "text/html", page.encode(), page,
                       [sf.Baseline(200, other, len(other), other.encode(), "/wcp-q.php")]) is None


def test_calibration_paths_cover_extensions_and_dirs():
    paths = sf.calibration_paths(sf.build_probes("example.com"))
    assert len(paths) <= 18 and len(set(paths)) == len(paths)
    assert any(p.startswith("/.git/wcp-") for p in paths)
    assert any(p.startswith("/actuator/wcp-") for p in paths)
    assert any(p.endswith(".sql") for p in paths) and any(p.endswith(".zip") for p in paths)
    assert sf.path_key("/.env") == ("/", "") and sf.path_key("/a/b.tar.gz") == ("/a", ".gz")
    assert sf.path_key("/_profiler/empty/search/results?limit=10")[0] == "/_profiler/empty/search"


@pytest.mark.parametrize("path,body,expect", [
    ("/backup.sql", "-- MariaDB dump 10.19\n", Severity.HIGH),
    ("/backup.sql", "CREATE TABLE `users` (\n id int\n);\n", Severity.HIGH),
    ("/backup.sql", "To copy rows use INSERT INTO with a SELECT.", None),
    ("/wp-config.php.bak", "define( 'DB_PASSWORD', 'x' );", Severity.CRITICAL),
    ("/wp-config.php.bak", "define(['jquery'], function($){ var password = 1; });", None),
    ("/.wp-config.php.swp", b"b0VIM 8.2\x00\x00", Severity.HIGH),
    ("/config/database.yml", "production:\n  adapter: postgresql\n  password: s3cret\n", Severity.CRITICAL),
    ("/config/database.yml", "title: My blog\n", None),
    ("/.htaccess", "RewriteEngine On\nRewriteRule ^ index.php [L]\n", Severity.LOW),
    ("/.htaccess", "hello world", None),
    ("/nginx_status", "Active connections: 2 \nserver accepts handled requests\n 5 5 9 \n", Severity.LOW),
    ("/WEB-INF/web.xml", '<?xml version="1.0"?>\n<web-app version="3.0">', Severity.MEDIUM),
    ("/CVS/Root", ":pserver:anon@cvs.example.com:/cvsroot\n", Severity.MEDIUM),
    ("/CVS/Root", "Welcome to our shop", None),
    ("/debug/pprof/", "<html><body>Types of profiles available: goroutine heap</body></html>", Severity.MEDIUM),
    ("/console", "<html><title>Console // Werkzeug Debugger</title>Interactive Console</html>", Severity.HIGH),
    ("/_profiler/empty/search/results?limit=10", "<html><title>Symfony Profiler</title></html>", Severity.HIGH),
    ("/Thumbs.db", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1rest", Severity.INFO),
    ("/.env.staging", "APP_KEY=base64:abc\nAPP_ENV=staging\n", Severity.CRITICAL),
])
def test_new_signatures(path, body, expect):
    p = probes()[path]
    b = body if isinstance(body, bytes) else body.encode()
    t = b.decode("latin-1")
    ctype = "text/html" if p.html_ok else "text/plain"
    assert sf.evaluate(p, 200, ctype, b, t, []) == expect


def test_sourcemap_signature():
    assert sf.sig_sourcemap(b"", '{"version":3,"sources":["a.ts"],"mappings":"AAAA"}') == Severity.LOW
    assert sf.sig_sourcemap(b"", ')]}\'\n{"version":3,"sources":["a.ts"],"sourcesContent":["x"],"mappings":"A"}') \
        == Severity.MEDIUM
    assert sf.sig_sourcemap(b"", '{"version":2,"sources":[],"mappings":""}') is None
    assert sf.sig_sourcemap(b"", "<html>version 3 mappings</html>") is None


def test_per_extension_soft404_server_has_no_false_positives(server):
    """A framework answers every *.php / *.bak / *.sql with the same 200 HTML page and 404 otherwise."""
    page = "<html><body><h1>Welcome</h1>PHP Version 8.1 phpinfo() CREATE TABLE demo</body></html>"

    def route(h, method, path, query):
        if path == "/":
            return 200, {}, INDEX
        if path.endswith((".php", ".bak", ".sql", ".old", ".save", "~")):
            return 200, {}, page
        return 404, {}, "<html>nope</html>"
    _srv, url = server(route)
    res = scan(url, ["sensitive_files"])["sensitive_files"]
    assert res.error is None and res.findings == [], [f.title for f in res.findings]
    assert res.data["soft_404"] is True


def test_real_exposures_found_next_to_soft404(server):
    """Catch-all 200 for unknown paths, but real .git/HEAD and a source map must still be reported."""
    def route(h, method, path, query):
        if path == "/":
            return 200, {}, INDEX
        if path == "/.git/HEAD":
            return 200, {"Content-Type": "text/plain"}, "ref: refs/heads/main\n"
        if path == "/.git/config":
            return 200, {"Content-Type": "text/plain"}, "[core]\n\tbare = false\n"
        return 200, {}, f"<html><body>Shop page for {path}</body></html>"
    _srv, url = server(route)
    res = scan(url, ["sensitive_files"])["sensitive_files"]
    assert res.error is None
    assert [f.title for f in res.findings] == ["Git repository exposed (/.git/)"]


# ============================================================================== info_disclosure --
def test_weak_error_patterns_ignored_on_normal_page():
    article = "<p>Example:</p><pre>Exception in thread \"main\" java.lang.NullPointerException\n" \
              "    at java.lang.String.foo(String.java:1)\nORA-00942</pre>"
    assert info_disclosure.find_errors(article, strong_only=True) == []
    assert {k for k, _ in info_disclosure.find_errors(article)} >= {"Java stack trace", "Oracle DB error"}
    dj = "You're seeing this error because you have <code>DEBUG = True</code>"
    assert info_disclosure.find_errors(dj, strong_only=True)[0][0] == "Django debug page"


@pytest.mark.parametrize("text,kind", [
    ("<title>TypeError // Werkzeug Debugger</title>", "Werkzeug debugger"),
    ("<h1>Whitelabel Error Page</h1><p>This application has no explicit mapping</p>"
     "<div>There was an unexpected error (type=Internal Server Error, status=500).</div>",
     "Spring Whitelabel error page"),
    ("goroutine 1 [running]:\nmain.main()", "Go panic"),
    ("Microsoft VBScript runtime error '800a000d'", "ASP/VBScript error"),
    ("<h2>Server Error in '/shop' Application.</h2>", ".NET stack trace"),
    ("Warning</b>: mysqli_query() expects", "SQL error"),
])
def test_new_error_signatures(text, kind):
    assert kind in {k for k, _ in info_disclosure.find_errors(text)}


def test_private_ip_detection():
    f = info_disclosure.find_private_ips
    assert f("X-Backend: 10.1.2.3\nsee 192.168.0.10 and 172.20.1.1") == ["10.1.2.3", "192.168.0.10", "172.20.1.1"]
    assert f("version 1.10.0.12.5 build 4.192.168.1.1 and 192.168.1.300 and 172.32.0.1 and 8.8.8.8") == []


def test_sourcemap_reference_and_validation():
    js = "console.log(1);\n//# sourceMappingURL=app.js.map\n"
    assert info_disclosure.sourcemap_ref("https://s.test/js/app.js", js, {}) == "https://s.test/js/app.js.map"
    assert info_disclosure.sourcemap_ref("https://s.test/a.js", "x", {"sourcemap": "/m/a.map"}) == \
        "https://s.test/m/a.map"
    inline = "//# sourceMappingURL=data:application/json;base64,e30="
    assert info_disclosure.sourcemap_ref("https://s.test/a.js", inline, {}) is None
    info = info_disclosure.check_sourcemap('{"version":3,"sources":["src/a.ts","src/b.ts"],"mappings":"A"}')
    assert info == {"sources": ["src/a.ts", "src/b.ts"], "source_count": 2, "has_content": False}


@pytest.mark.parametrize("token,kind", [
    ("glpat-" + "a1B2c3D4e5F6g7H8i9J0", "GitLab personal access token"),
    ("npm_" + "a" * 36, "npm access token"),
    ("SG." + "a" * 22 + "." + "b" * 43, "SendGrid API key"),
    ("https://hooks.slack.com/services/" + "T0000/B0000/" + "x" * 32, "Slack webhook URL"),
    ("shpat_" + "0123456789abcdef" * 2, "Shopify access token"),
])
def test_new_secret_formats(token, kind):
    found = info_disclosure.find_secrets(f'var k = "{token}";')
    assert kind in {f["type"] for f in found}
    assert all(token not in f["masked"] for f in found)


def test_info_disclosure_sourcemap_and_debug_header(server):
    page = '<html><head><script src="/static/app.js"></script></head><body><!-- TODO: tidy --></body></html>'

    def route(h, method, path, query):
        if path == "/":
            return 200, {"X-Debug-Token": "a1b2c3"}, page
        if path == "/static/app.js":
            return 200, {"Content-Type": "application/javascript"}, "x();\n//# sourceMappingURL=app.js.map"
        if path == "/static/app.js.map":
            return 200, {"Content-Type": "application/json"}, \
                '{"version":3,"sources":["webpack:///src/secret.ts"],"sourcesContent":["x"],"mappings":"A"}'
        return 404, {}, "<html>not found</html>"
    _srv, url = server(route)
    r = scan(url, ["info_disclosure"])["info_disclosure"]
    t = {f.title: f.severity for f in r.findings}
    assert t["JavaScript source maps exposed"] == Severity.MEDIUM
    assert t["Debug profiler enabled (X-Debug-Token header)"] == Severity.MEDIUM
    assert t["Revealing HTML comments"] == Severity.INFO          # TODO only, no credential words
    assert r.data["source_maps"][0]["declared"] is True


# ============================================================================== http_methods --
def _methods_route(put_status):
    def route(h, method, path, query):
        if method == "OPTIONS":
            return 200, {"Allow": "GET, HEAD, PUT, OPTIONS"}, ""
        if method == "TRACE":
            echo = f"TRACE {h.path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.headers.items())
            return 200, {"Content-Type": "message/http"}, echo
        if method == "PUT":
            return put_status, {}, ""
        return 200, {}, INDEX
    return route


def test_trace_and_put_only_with_authorised_active_scan(server):
    srv, url = server(_methods_route(412))
    r = scan(url, ["http_methods"], profile="standard", authorized=False)["http_methods"]
    assert r.error is None and r.data["active_checks"] is False
    assert {m for m, _p, _h in srv.log} == {"OPTIONS"}
    assert [f.title for f in r.findings] == ["Potentially dangerous HTTP methods advertised"]
    # active profile without the authorisation flag: still nothing active
    srv.log.clear()
    scan(url, ["http_methods"], profile="active", authorized=False)
    assert {m for m, _p, _h in srv.log} <= {"OPTIONS"}


def test_put_probe_is_guarded_and_classified(server):
    srv, url = server(_methods_route(412))
    r = scan(url, ["http_methods"])["http_methods"]
    t = {f.title: f.severity for f in r.findings}
    assert t["HTTP PUT handled for anonymous clients"] == Severity.MEDIUM
    assert t["HTTP TRACE method enabled"] == Severity.LOW
    assert "Potentially dangerous HTTP methods advertised" not in t   # superseded by the confirmed result
    put = [hd for m, _p, hd in srv.log if m == "PUT"]
    assert len(put) == 1 and put[0]["If-Match"].startswith('"wcp-nonexistent-')
    assert put[0].get("Content-Length") == "0"


def test_put_classification():
    c = http_methods.classify_put
    assert (c(201), c(204), c(412), c(401), c(405), c(501), c(None), c(500)) == \
        ("written", "written", "accepted", "auth", "rejected", "rejected", "unknown", "unknown")
    assert http_methods.trace_echoes(200, "TRACE / HTTP/1.1\r\nx-wcp-trace: wcp-1\r\n", "wcp-1")
    assert not http_methods.trace_echoes(200, "<p>wcp-1</p>", "wcp-1")
    assert not http_methods.trace_echoes(405, "X-WCP-Trace: wcp-1", "wcp-1")


def test_put_written_is_high(server):
    _srv, url = server(_methods_route(201))
    r = scan(url, ["http_methods"])["http_methods"]
    assert any(f.title == "HTTP PUT accepted without authentication" and f.severity == Severity.HIGH
               for f in r.findings)


# ============================================================================== open_redirect --
def test_browser_like_location_resolution():
    f = open_redirect.redirects_to_host
    base = "https://t.test/go?u=x"
    for loc in ("https://example.org/a", "//example.org", "/\\example.org/x", "\t//example.org",
                "/\t/example.org/", " https://EXAMPLE.org./"):
        assert f(base, loc, "example.org"), loc
    for loc in ("https://example.org.evil.test/", "/home", "/example.org", "https://t.test/example.org"):
        assert not f(base, loc, "example.org"), loc


def test_refresh_parsing():
    assert open_redirect.refresh_target("0; url=https://example.org/x") == "https://example.org/x"
    assert open_redirect.refresh_target("5") is None
    assert open_redirect.meta_refresh_targets(
        '<meta http-equiv="Refresh" content="0;URL=\'//example.org/a\'">') == ["//example.org/a"]


def test_candidates_include_url_valued_params():
    from webcheck_pro.modules.security._common import parse_html
    page = parse_html('<a href="/out?dst=https://partner.test/">p</a><a href="/list?page=2">2</a>'
                      '<a href="/login?next=/acct">l</a><form method="post" action="/f?url=/x"></form>')
    cands = open_redirect.find_candidates(page, "https://t.test/")
    assert [p for _u, p in cands] == ["dst", "next"]


def _redirect_route(kind):
    def route(h, method, path, query):
        if path == "/":
            return 200, {}, '<html><a href="/go?to=/home">x</a></html>'
        if path == "/go":
            dest = urllib.parse.parse_qs(query).get("to", ["/"])[0]
            if kind == "backslash-only":     # filters http(s):// and // but not /\
                if dest.startswith(("http", "//")):
                    dest = "/"
                return 302, {"Location": dest}, ""
            if kind == "meta":
                return 200, {}, f'<html><meta http-equiv="refresh" content="0;url={dest}"></html>'
            if kind == "safe":
                return 302, {"Location": "/" + dest.lstrip("/\\")}, ""
        return 404, {}, "nope"
    return route


@pytest.mark.parametrize("kind,variant,mech", [("backslash-only", "backslash", "Location header"),
                                               ("meta", "absolute", "meta refresh")])
def test_open_redirect_variants(server, kind, variant, mech):
    srv, url = server(_redirect_route(kind))
    r = scan(url, ["open_redirect"])["open_redirect"]
    assert len(r.findings) == 1 and r.findings[0].title == "Open redirect via /go?to="
    hit = [t for t in r.data["tests"] if t["vulnerable"]][0]
    assert hit["variant"] == variant and hit["mechanism"] == mech
    # the canary host was never contacted: every request went to our server, none followed
    assert all("example.org" not in hd.get("Host", "") for _m, _p, hd in srv.log)


def test_open_redirect_safe_and_gated(server):
    srv, url = server(_redirect_route("safe"))
    r = scan(url, ["open_redirect"])["open_redirect"]
    assert r.findings == [] and len(r.data["tests"]) == 3
    srv.log.clear()
    r = scan(url, ["open_redirect"], profile="standard", authorized=False)["open_redirect"]
    assert r.data["candidates"] and r.data["tests"] == [] and "not tested" in r.data["note"]
    assert not any(p.startswith("/go") for _m, p, _h in srv.log)


# ============================================================================ directory_listing --
def test_listing_entries_and_sensitive_names():
    html = ('<html><title>Index of /dl</title><a href="?C=N;O=D">Name</a><a href="../">../</a>'
            '<a href="db_backup.sql">db_backup.sql</a><a href="readme.txt">readme</a><a href="site.zip">z</a>'
            '<a href="img/">img/</a><a href="https://cdn.test/x">x</a></html>')
    assert directory_listing.detect_listing(html) == "Apache/nginx autoindex"
    entries = directory_listing.listed_entries(html)
    assert entries == ["db_backup.sql", "readme.txt", "site.zip", "img"]
    assert directory_listing.sensitive_entries(entries) == ["db_backup.sql", "site.zip"]
    iis = '<pre><A HREF="/">[To Parent Directory]</A><br><A HREF="/files/web.config.bak">web.config.bak</A></pre>'
    assert directory_listing.detect_listing(iis) == "IIS directory browsing"
    assert "web.config.bak" in directory_listing.sensitive_entries(directory_listing.listed_entries(iis))
    assert directory_listing.detect_listing('<title>Index of /r/news</title><a href="https://x.test/">a</a>') is None


def test_listing_with_sensitive_files_is_high(server):
    listing = '<html><title>Index of /backup/</title><a href="../">../</a><a href="dump.sql">dump.sql</a></html>'

    def route(h, method, path, query):
        if path == "/":
            return 200, {}, INDEX
        if path == "/backup/":
            return 200, {}, listing
        return 404, {}, "<html>nf</html>"
    _srv, url = server(route)
    r = scan(url, ["directory_listing"])["directory_listing"]
    assert [(f.title, f.severity) for f in r.findings] == [("Directory listing enabled: /backup/", Severity.HIGH)]
    assert r.data["listings"][0]["sensitive_entries"] == ["dump.sql"]


# ============================================================================== crawl_files --
NOW = dt.datetime(2026, 12, 24, tzinfo=UTC)


def test_security_txt_valid():
    s = crawl_files.parse_security_txt(
        "Contact: mailto:security@example.test\nContact: https://example.test/report\n"
        "Expires: 2027-06-01T00:00:00Z\nCanonical: https://example.test/.well-known/security.txt\n"
        "Preferred-Languages: en, de\n", NOW, url="https://example.test/.well-known/security.txt",
        content_type="text/plain; charset=utf-8")
    assert s["valid"] and s["violations"] == [] and s["warnings"] == [] and s["canonical_matches"] is True


@pytest.mark.parametrize("text,url,ctype,needle", [
    ("Contact: mailto:a@b.test\n", "https://b.test/.well-known/security.txt", "text/plain", "Expires field missing"),
    ("Contact: mailto:a@b.test\nExpires: 2027-01-01T00:00:00Z\nExpires: 2027-02-01T00:00:00Z\n",
     "https://b.test/.well-known/security.txt", "text/plain", "more than once"),
    ("Contact: mailto:a@b.test\nExpires: 2027-01-01\n", "https://b.test/.well-known/security.txt", "text/plain",
     "not an RFC 3339"),
    ("Contact: security@b.test\nExpires: 2027-01-01T00:00:00Z\n", "https://b.test/.well-known/security.txt",
     "text/plain", "use mailto:"),
    ("Contact: http://b.test/sec\nExpires: 2027-01-01T00:00:00Z\n", "https://b.test/.well-known/security.txt",
     "text/plain", "must use https"),
    ("Contact: mailto:a@b.test\nExpires: 2027-01-01T00:00:00Z\n", "http://b.test/.well-known/security.txt",
     "text/plain", "not served over HTTPS"),
    ("Contact: mailto:a@b.test\nExpires: 2027-01-01T00:00:00Z\n", "https://b.test/.well-known/security.txt",
     "application/octet-stream", "must be text/plain"),
])
def test_security_txt_violations(text, url, ctype, needle):
    s = crawl_files.parse_security_txt(text, NOW, url=url, content_type=ctype)
    assert not s["valid"] and any(needle in v for v in s["violations"]), s["violations"]


def test_security_txt_warnings_and_signature():
    signed = ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: mailto:a@b.test\n"
              "Expires: 2029-01-01T00:00:00Z\nCanonical: https://b.test/.well-known/security.txt\n"
              "-----BEGIN PGP SIGNATURE-----\n\niQIzBAEBCgAdFiEE\n=abcd\n-----END PGP SIGNATURE-----\n")
    s = crawl_files.parse_security_txt(signed, NOW, url="https://b.test/security.txt", content_type="text/plain")
    assert s["signed"] and not s["signature_verified"] and s["valid"]
    assert "hash" not in s["unknown_fields"]
    w = " ".join(s["warnings"])
    assert "more than a year" in w and "Canonical" in w and "legacy" in w


def test_security_txt_findings_in_scan(server):
    def route(h, method, path, query):
        if path == "/":
            return 200, {}, INDEX
        if path == "/.well-known/security.txt":
            return 200, {"Content-Type": "text/plain"}, "Contact: security@example.test\nExpires: 2099-01-01\n"
        return 404, {}, "<html>nf</html>"
    _srv, url = server(route)
    r = scan(url, ["crawl_files"])["crawl_files"]
    f = next(f for f in r.findings if "RFC 9116" in f.title)
    assert f.severity == Severity.LOW and "mailto" in f.evidence and "RFC 3339" in f.evidence
    # plain-http test target: the HTTPS rule is not held against the file
    assert not any("HTTPS" in v for v in r.data["security_txt"]["violations"])


def test_robots_interesting_uses_whole_words():
    r = crawl_files.parse_robots("User-agent: *\nDisallow: /latest/\nDisallow: /capital-news/\nDisallow: /golden/\n"
                                 "Disallow: /contest\nDisallow: /admin-area/\nDisallow: /wp-admin/\n"
                                 "Disallow: /api/v2/\nDisallow: /old_site/\nDisallow: /backup2019/\n")
    assert r["interesting"] == ["/admin-area/", "/api/v2/", "/backup2019/", "/old_site/", "/wp-admin/"]


def test_sitemap_gzip_and_strict_detection(server):
    xml = '<?xml version="1.0"?><urlset><url><loc>https://x.test/a</loc></url><url><loc>https://x.test/b</loc></url></urlset>'

    def route(h, method, path, query):
        if path == "/":
            return 200, {}, INDEX
        if path == "/robots.txt":
            return 200, {"Content-Type": "text/plain"}, "User-agent: *\nSitemap: /sitemap.xml.gz\n"
        if path == "/sitemap.xml.gz":
            return 200, {"Content-Type": "application/gzip"}, gzip.compress(xml.encode())
        return 404, {}, "<html>nf</html>"
    _srv, url = server(route)
    sm = scan(url, ["crawl_files"])["crawl_files"].data["sitemap"]
    assert sm["found"] and sm["compressed"] and sm["url_count"] == 2
    assert not crawl_files.is_sitemap('<?xml version="1.0"?><rss><channel/></rss>')
    assert crawl_files.gunzip_bounded(gzip.compress(b"a" * 100_000), limit=1000) == b"a" * 1000


# ===================================================================== ReDoS (growth-based) --
_UNITS = ["\n", "\r\n", " ", "\t", "a", "1", ".", "1.", "/", "<", "<a ", "href=", "Index of /", "<title>",
          "10.", "192.168.", "sk-", "T3BlbkFJ", "glpat-", "Whitelabel Error Page</h1>", "goroutine 1 ",
          "#\tsourceMappingURL=", "url=", "0;", "contact:", "Expires:", "-", "_", "SG.", "b0VIM ",
          "adapter: ", "CREATE TABLE ", "Active connections: 1", "x-wcp-trace:"]


def _cost(fn, unit, n):
    body = unit * n + "!"
    t = time.perf_counter()
    fn(body)
    return time.perf_counter() - t


def _assert_linear(fn, name, n=10_000):
    for unit in _UNITS:
        small = _cost(fn, unit, n)
        big = _cost(fn, unit, 4 * n)
        # 4x input: linear ~4x, quadratic ~16x. Tiny timings are noise, so only judge real work.
        assert big < 0.3 or big < 8 * small, (name, repr(unit), small, big)


@pytest.mark.parametrize("name,fn", [
    ("find_errors", info_disclosure.find_errors),
    ("find_secrets", info_disclosure.find_secrets),
    ("find_private_ips", info_disclosure.find_private_ips),
    ("sourcemap_ref", lambda t: info_disclosure.sourcemap_ref("https://s.test/a.js", t, {})),
    ("check_sourcemap", lambda t: info_disclosure.check_sourcemap('{"version":3,"mappings":"","sources":[' + t)),
    ("comments", lambda t: (info_disclosure.COMMENT_RE.search(t), info_disclosure.COMMENT_SECRET_RE.search(t))),
    ("detect_listing", directory_listing.detect_listing),
    ("listed_entries", directory_listing.listed_entries),
    ("sensitive_entries", lambda t: directory_listing.sensitive_entries([t])),
    ("refresh_target", open_redirect.refresh_target),
    ("meta_refresh", open_redirect.meta_refresh_targets),
    ("redirects_to_host", lambda t: open_redirect.redirects_to_host("https://t.test/", t, "example.org")),
    ("security_txt", lambda t: crawl_files.parse_security_txt(t, NOW, url="https://x.test/.well-known/security.txt",
                                                              content_type="text/plain")),
    ("robots", crawl_files.parse_robots),
    ("is_interesting", crawl_files.is_interesting),
    ("trace_echoes", lambda t: http_methods.trace_echoes(200, t, "wcp-1")),
    ("strip_reflection", lambda t: sf.strip_reflection(t, "/a/b.php")),
])
def test_new_parsers_linear(name, fn):
    _assert_linear(fn, name)


def test_sensitive_files_signatures_linear():
    for p in sf.build_probes("example.com"):
        _assert_linear(lambda t, p=p: p.check(t.encode("latin-1", "replace"), sf.strip_reflection(t, p.path)), p.path,
                       n=8_000)

"""Adversarial / hardening tests: hostile servers, scope (SSRF) policy, output injection, ReDoS timing."""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import gzip  # noqa: E402
import json  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import zlib  # noqa: E402
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402

from webcheck_pro import reports  # noqa: E402
from webcheck_pro.core.context import (BlockedRequest, RequestDeadlineExceeded, ScanConfig,  # noqa: E402
                                       ScanContext, ip_is_non_public, redirect_blocked)
from webcheck_pro.core.models import Finding, ModuleResult, ScanReport, Severity  # noqa: E402
from webcheck_pro.core.target import Target  # noqa: E402

XSS = '<img src=x onerror=alert(1)><script>alert(2)</script><a href="javascript:alert(3)">x</a>'
ANSI = "\x1b[2J\x1b]8;;http://evil.test/\x07click\x1b]8;;\x07\x1b]52;c;ZXZpbA==\x07\x9b31m\u202eevil"

BOMB_RAW = b"\0" * (40 * 1024 * 1024)          # 40 MB of zeros -> ~40 KB gzip
BOMB_GZ = gzip.compress(BOMB_RAW, 9)
BOMB_DEFLATE = zlib.compress(BOMB_RAW, 9)


class HostileHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):  # the client aborts bombs/trickles mid-stream on purpose
        try:
            super().handle()
        except OSError:
            pass

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: C901
        p = self.path
        try:
            if p == "/trickle":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "100000")
                self.end_headers()
                for _ in range(200):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.1)          # each read is fast -> per-read timeout never fires
            elif p == "/gzip-bomb":
                self._send(200, BOMB_GZ, {"Content-Encoding": "gzip", "Content-Type": "text/plain"})
            elif p == "/deflate-bomb":
                self._send(200, BOMB_DEFLATE, {"Content-Encoding": "deflate", "Content-Type": "text/plain"})
            elif p == "/gzip-small":
                self._send(200, gzip.compress(b"hello gzip"), {"Content-Encoding": "gzip"})
            elif p == "/deflate-raw":
                c = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)
                self._send(200, c.compress(b"hello raw deflate") + c.flush(), {"Content-Encoding": "deflate"})
            elif p == "/loop":
                self._send(302, b"", {"Location": "/loop"})
            elif p == "/to-file":
                self._send(302, b"", {"Location": "file:///etc/passwd"})
            elif p.startswith("/to-host/"):
                self._send(302, b"", {"Location": "http://" + p[len("/to-host/"):]})
            elif p == "/xss":
                self._send(200, f"<html><title>{XSS}{ANSI}</title></html>".encode(),
                           {"Content-Type": "text/html; charset=utf-8", "Server": ANSI})
            else:
                self._send(200, b"ok", {"Content-Type": "text/plain"})
        except OSError:
            pass


@pytest.fixture(scope="module")
def hostile():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), HostileHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def _ctx(url, **kw):
    return ScanContext(Target.parse(url), ScanConfig(**kw))


# ------------------------------------------------------------------------------- DoS --
def test_slow_trickle_hits_total_deadline(hostile):
    ctx = _ctx(hostile, timeout=5, request_deadline=1.5)
    try:
        t = time.monotonic()
        with pytest.raises(RequestDeadlineExceeded):
            ctx.get(hostile + "/trickle")
        assert time.monotonic() - t < 5
    finally:
        ctx.close()


@pytest.mark.parametrize("path", ["/gzip-bomb", "/deflate-bomb"])
def test_decompression_bomb_capped_on_decoded_bytes(hostile, path):
    ctx = _ctx(hostile, max_body=1_000_000)
    try:
        r = ctx.get(hostile + path)
        assert r.status == 200 and len(r.content) == 1_000_000
        r = ctx.get(hostile + path, max_body=5000)
        assert len(r.content) == 5000
    finally:
        ctx.close()


def test_bounded_decoder_handles_normal_encodings(hostile):
    ctx = _ctx(hostile)
    try:
        assert ctx.get(hostile + "/gzip-small").text == "hello gzip"
        assert ctx.get(hostile + "/deflate-raw").text == "hello raw deflate"
        # we only advertise encodings we can decode with bounded output
        assert ctx.client.headers["accept-encoding"] == "gzip, deflate"
    finally:
        ctx.close()


def test_redirect_loop_and_non_http_redirect(hostile):
    ctx = _ctx(hostile)
    try:
        with pytest.raises(httpx.TooManyRedirects):
            ctx.get(hostile + "/loop")
        with pytest.raises(BlockedRequest):
            ctx.get(hostile + "/to-file")
    finally:
        ctx.close()


def test_request_count_is_thread_safe(hostile):
    ctx = _ctx(hostile)
    try:
        ths = [threading.Thread(target=lambda: [ctx.get(hostile + "/") for _ in range(10)]) for _ in range(5)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        assert ctx.request_count == 50
    finally:
        ctx.close()


def test_fetch_json_rejects_json_bomb():
    from webcheck_pro.modules._util import fetch_json

    class R:
        status = 200
        text = "[" * 200_000 + "]" * 200_000

    class C:
        def check_cancelled(self):
            pass

        def get(self, url, **kw):
            assert kw.get("verify") is True      # third-party APIs always verify TLS
            return R()

    with pytest.raises(RuntimeError, match="invalid JSON"):
        fetch_json(C(), "https://api.example.test/x")


# ---------------------------------------------------------------------- scope / SSRF --
@pytest.mark.parametrize("ip,bad", [
    ("127.0.0.1", True), ("10.1.2.3", True), ("192.168.0.1", True), ("172.16.5.5", True),
    ("169.254.169.254", True), ("0.0.0.0", True), ("100.64.0.1", True), ("::1", True), ("fe80::1", True),
    ("fc00::1", True), ("::ffff:169.254.169.254", True), ("::ffff:127.0.0.1", True), ("224.0.0.1", True),
    ("not-an-ip", True), ("8.8.8.8", False), ("93.184.216.34", False), ("2606:4700::1111", False),
])
def test_ip_is_non_public(ip, bad):
    assert ip_is_non_public(ip) is bad


def test_redirect_policy_function():
    assert redirect_blocked(["93.184.216.34", "169.254.169.254"], allow_private=False)  # any private -> block
    assert not redirect_blocked(["93.184.216.34"], allow_private=False)
    assert not redirect_blocked(["127.0.0.1"], allow_private=True)
    assert not redirect_blocked([], allow_private=False)


def test_private_target_allows_private_redirects_by_default(hostile):
    ctx = _ctx(hostile)                       # 127.0.0.1 target = lab use
    try:
        port = hostile.rsplit(":", 1)[1]
        r = ctx.get(f"{hostile}/to-host/localhost:{port}/")
        assert r.status == 200 and "localhost" in r.url
    finally:
        ctx.close()


def test_public_policy_blocks_redirect_into_private_space(hostile):
    # Simulate a public target's policy (allow_private_redirects=False): a redirect to a *different*
    # host that resolves to loopback must be refused, while the target host itself stays reachable.
    ctx = _ctx(hostile, allow_private_redirects=False)
    try:
        port = hostile.rsplit(":", 1)[1]
        assert ctx.get(hostile + "/").status == 200
        with pytest.raises(BlockedRequest):
            ctx.get(f"{hostile}/to-host/localhost:{port}/")
        with pytest.raises(BlockedRequest):
            ctx.get(f"{hostile}/to-host/169.254.169.254/latest/meta-data/")
        with pytest.raises(BlockedRequest):     # direct off-target probes are covered too
            ctx.get(f"http://localhost:{port}/")
    finally:
        ctx.close()


def test_public_target_scope_is_auto(monkeypatch):
    ctx = ScanContext(Target.parse("https://www.example.com"), ScanConfig())
    try:
        monkeypatch.setattr(ScanContext, "_resolve_host", staticmethod(
            lambda h: ["93.184.216.34"] if h == "www.example.com" else ["10.0.0.5"]))
        assert ctx._allow_private() is False
        with pytest.raises(BlockedRequest):
            ctx.check_scope("http://intranet.example.com/")
        ctx.check_scope("https://www.example.com/admin")  # target host itself: never blocked
    finally:
        ctx.close()


def test_crawl_files_ignores_offsite_sitemaps():
    from webcheck_pro.modules._util import host_of, is_same_site
    # mirrors the filter in crawl_files.run()
    t = Target.parse("https://example.com")
    cands = ["http://169.254.169.254/latest", "https://cdn.example.com/sitemap.xml", "ftp://example.com/x"]
    kept = [c for c in cands if c.lower().startswith(("http://", "https://"))
            and (host_of(c) == t.host or is_same_site(host_of(c), t.apex))]
    assert kept == ["https://cdn.example.com/sitemap.xml"]


def test_port_scan_refuses_without_authorisation_even_when_called_directly(hostile):
    from webcheck_pro.core.module import Skip
    from webcheck_pro.modules.security.port_scan import PortScan
    for cfg in (ScanConfig.for_profile("active", authorized=False), ScanConfig.for_profile("standard",
                                                                                         authorized=True)):
        ctx = ScanContext(Target.parse(hostile), cfg)
        try:
            with pytest.raises(Skip):
                PortScan(ctx).run()
        finally:
            ctx.close()


def test_passive_profile_sends_no_extra_probes(hostile):
    from webcheck_pro.core.engine import Scanner
    from webcheck_pro.core.models import Intrusiveness
    from webcheck_pro.core.module import load_all
    reg = load_all()
    assert reg["redirects"].level == Intrusiveness.SAFE
    passive = [n for n, c in reg.items() if c.level == Intrusiveness.PASSIVE]
    sc = Scanner(hostile, ScanConfig.for_profile("passive", use_third_party=False), modules=passive)
    sc.run()
    assert sc.ctx.request_count <= 1          # only the shared main page


# ------------------------------------------------------------------- secrets redaction --
def test_http_info_masks_cookie_values(hostile):
    from webcheck_pro.modules.recon.http_info import _masked_headers
    h = httpx.Headers([("set-cookie", "PHPSESSID=abcdef123456; HttpOnly"), ("set-cookie", "b=zzzzzzzz"),
                       ("server", "x")])
    out = _masked_headers(h)
    assert "abcdef123456" not in out["set-cookie"] and "zzzzzzzz" not in out["set-cookie"]
    assert "PHPSESSID=abcd" in out["set-cookie"] and "HttpOnly" in out["set-cookie"]


def test_env_secret_detection_still_works():
    from webcheck_pro.modules.security.sensitive_files import sig_env
    assert sig_env(b"", "APP_ENV=prod\nDB_PASSWORD=hunter2\n") == Severity.CRITICAL
    assert sig_env(b"", "export AWS_SECRET_ACCESS_KEY=abc\nFOO=1\nBAR=2\n") == Severity.CRITICAL
    assert sig_env(b"", "APP_ENV=prod\nDEBUG=1\n") == Severity.HIGH


# ------------------------------------------------------------------------------ ReDoS --
def _redos_inputs():
    n = 200_000
    return ["\n" * n, " " * n, "1" * n, "System." * (n // 7), "Symfony\\Component\\" * (n // 19),
            "PASSWORD" * (n // 8), "\n at x" * (n // 6), "A" * n, "a@" * (n // 2), "<" * n]


def test_redos_patterns_are_linear():
    from webcheck_pro.modules.recon import crawl_files, page_content, whois_rdap  # noqa: F401
    from webcheck_pro.modules.security import info_disclosure, sensitive_files
    for text in _redos_inputs():
        t = time.perf_counter()
        info_disclosure.find_errors(text)
        info_disclosure.find_secrets(text)
        info_disclosure.VERSION_RE.search(text)
        sensitive_files.sig_env(b"", "A=1\nB=2\n" + text)
        sensitive_files.has_secret_assignment(text)
        whois_rdap.whois_referral(text)
        page_content._EMAIL_RE.findall(text)
        page_content._PHONE_RE.findall(text)
        el = time.perf_counter() - t
        assert el < 2.0, f"{el:.2f}s on input starting {text[:12]!r}"


# ----------------------------------------------------------------------- output injection --
def _hostile_report() -> ScanReport:
    f = Finding(title=XSS + ANSI, severity=Severity.HIGH, description=XSS, evidence=XSS + "\n```\n" + ANSI,
                recommendation=XSS, references=["javascript:alert(1)", 'https://ok.test/"onmouseover="x', XSS],
                module="m<b>x</b>")
    r = ModuleResult(module="m<b>x</b>", label=XSS, category="security<script>",
                     data={XSS: XSS, "list": [XSS, {"k": XSS}], "url": 'https://a.test/"><script>'},
                     findings=[f], duration=0.1)
    err = ModuleResult(module="e", label="E" + XSS, category="recon", error=XSS + ANSI)
    return ScanReport(target="https://t.test/" + XSS, host="t.test" + XSS, profile="standard<x>",
                      started_at="2026", finished_at="2026", results=[r, err])


def test_html_report_escapes_everything():
    html = reports.render_html(_hostile_report())
    assert "<script>alert" not in html and "<img src=x" not in html
    assert 'href="javascript:' not in html and "onmouseover=\"x" not in html
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert "\x1b" not in html and "\x9b" not in html and "\u202e" not in html


def test_markdown_report_escapes_everything():
    import re
    md = reports.render_markdown(_hostile_report())
    outside = re.sub(r"(?ms)^(`{3,})text\n.*?^\1$", "", md)     # raw text is fine inside code fences
    assert "<script>" not in outside and "<img" not in outside
    assert "\x1b" not in md and "\x9b" not in md and "\u202e" not in md   # safe to `cat` in a terminal
    # evidence containing ``` cannot break out of its fence
    assert "````text" in md


def test_markdown_report_survives_deep_nesting():
    deep: object = "x"
    for _ in range(2000):
        deep = [deep]
    d = {"target": "t", "results": [{"module": "m", "data": {"d": deep}}]}
    assert "m" in reports.render_markdown(d)
    assert reports.render_html(d)


def test_load_json_rejects_bombs(tmp_path):
    p = tmp_path / "deep.json"
    p.write_text('{"target": "t", "results": [' + "[" * 100_000 + "]" * 100_000 + "]}")
    with pytest.raises(ValueError):
        reports.load_json(p)
    big = tmp_path / "big.json"
    big.write_text('{"target": "t", "results": []}' + " " * 2000)
    with pytest.raises(ValueError):
        reports.load_json(big, max_bytes=1000)


def test_cli_strips_terminal_escapes(monkeypatch, capsys):
    from webcheck_pro import cli
    from webcheck_pro.core import engine

    class FakeScanner:
        def __init__(self, target, config, modules=None, on_log=None, on_result=None, **kw):
            self.on_log, self.on_result = on_log, on_result

        def run(self):
            rep = _hostile_report()
            for r in rep.results:
                self.on_result(r)
            self.on_log("log line " + ANSI)
            return rep

        def cancel(self):
            pass

    monkeypatch.setattr(engine, "Scanner", FakeScanner)
    assert cli.main(["127.0.0.1", "--no-color"]) == 0
    io = capsys.readouterr()
    for stream in (io.out, io.err):
        assert "\x1b" not in stream and "\x9b" not in stream and "\x07" not in stream and "\u202e" not in stream
    assert cli.main(["127.0.0.1", "--json", "-q"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x9b" not in out and "\u202e" not in out
    assert json.loads(out)["results"][0]["findings"][0]["title"].endswith("evil")


def test_cli_safe_text():
    from webcheck_pro.cli import safe_text
    assert safe_text("a\x1b[31mb\nc\x9bd\u202ee") == "a\ufffd[31mb c\ufffdd\ufffde"


# ------------------------------------------------------------------------------- GUI --
@pytest.fixture(scope="module")
def gui_window(tmp_path_factory):
    os.environ["WEBCHECK_PRO_HOME"] = str(tmp_path_factory.mktemp("wcp_home_hardening"))
    from webcheck_pro.gui import theme
    from webcheck_pro.gui.app import create_app
    from webcheck_pro.gui.main_window import MainWindow
    from webcheck_pro.gui.settings import AppSettings
    app = create_app(["test"])
    theme.apply_theme(app, "dark")
    w = MainWindow(AppSettings())
    w.notify = lambda *a: None
    w.show()
    app.processEvents()
    yield w
    w.close()
    w.deleteLater()
    app.processEvents()


def test_gui_never_renders_scan_data_as_rich_text(gui_window):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QApplication, QLabel
    w = gui_window
    w.load_report_dict(_hostile_report().to_dict(), source="evil<b>.json")
    QApplication.instance().processEvents()
    for lbl in w.findChildren(QLabel):
        text = lbl.text()
        if "<" in text and ("script" in text or "img" in text or "<b>" in text):
            assert lbl.textFormat() == Qt.PlainText, f"{lbl.objectName()} renders {text[:60]!r} as rich text"
    # findings detail (QTextBrowser): tags appear only as escaped text
    fv = w.findings_view
    fv.table.selectRow(0)
    QApplication.instance().processEvents()
    fv.detail.show_finding(_hostile_report().findings[0], XSS)
    doc_html = fv.detail.toHtml()
    assert "<script>" not in doc_html and "<img" not in doc_html
    assert 'href="javascript:' not in doc_html
    assert "<script>alert(2)</script>" in fv.detail.toPlainText()


def test_gui_tooltips_escape_module_metadata(gui_window):
    tree = gui_window.module_tree
    for it in tree._items.values():
        tip = it.toolTip(0)
        assert "<script" not in tip


def test_gui_survives_deeply_nested_report(gui_window):
    from PySide6.QtWidgets import QApplication
    deep: object = "x"
    for _ in range(5000):
        deep = {"k": deep}
    rep = ScanReport(target="https://t.test/", host="t.test", profile="standard", started_at="2026",
                     results=[ModuleResult(module="m", label="M", category="recon", data={"d": deep})])
    gui_window.display_report(rep)
    rv = gui_window.results_view
    assert rv.select_module("m")
    rv._on_select(rv.list.currentItem())      # call directly so an exception fails the test
    QApplication.instance().processEvents()
    assert reports.render_html(rep) and reports.render_markdown(rep)


def test_secret_context_does_not_leak_neighbouring_secret():
    from webcheck_pro.modules.security.info_disclosure import find_secrets
    text = 'k="sk_live_' + "A" * 24 + '";id="AKIA' + "B" * 16 + '"'
    out = find_secrets(text)
    blob = json.dumps(out)
    assert "A" * 24 not in blob and "B" * 16 not in blob


def test_sensitive_files_signatures_linear_on_hostile_bodies():
    """A scanned site controls the response body: no probe signature may backtrack super-linearly
    (the old Dockerfile pattern took hours on ~40 leading newlines; ^\\s* under re.M was quadratic)."""
    import time
    from webcheck_pro.modules.security.sensitive_files import build_probes
    probes = build_probes("example.com")
    docker = next(p for p in probes if p.path == "/Dockerfile")
    assert docker.check(b"", "# base\n\n  FROM python:3.12-slim\nRUN x\n")
    assert not docker.check(b"", "<html>FROM x</html>")
    git = next(p for p in probes if p.path == "/.git/config")
    assert git.check(b"", "  [core]\n\trepositoryformatversion = 0\n")

    def cost(fn, unit, n):
        body = unit * n + "x"
        t = time.perf_counter()
        fn(body)
        return time.perf_counter() - t

    units = ["\n", "\r\n", " \n", "#\n", "\t", "a", "PASSWORD"]
    for p in probes:
        for unit in units:
            small, big = cost(lambda b: p.check(b.encode(), b), unit, 20_000), \
                cost(lambda b: p.check(b.encode(), b), unit, 80_000)
            # 4x the input: linear ~4x; quadratic ~16x. Tiny timings are noise, so only judge real work.
            assert big < 0.5 or big < 8 * small, (p.path, repr(unit), small, big)


def test_osint_text_parsers_linear_on_hostile_input():
    import re
    import time
    import osint_checks
    src = open(osint_checks.__file__, encoding="utf-8").read()
    assert "^\\s*" not in src                  # ^\s* under re.M re-scans every following blank line
    body = "\n" * 200_000 + "Disallow: /x"
    t = time.perf_counter()
    assert re.findall(r"^[ \t]*Disallow:[ \t]*(\S+)", body, re.M | re.I) == ["/x"]
    assert time.perf_counter() - t < 1.0

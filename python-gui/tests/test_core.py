"""Core tests: target parsing, report scoring, engine behaviour, context helpers. No internet."""

from __future__ import annotations

import contextlib
import threading
import time
import uuid

import pytest

from webcheck_pro.core.context import ScanCancelled, ScanConfig, ScanContext
from webcheck_pro.core.engine import Scanner
from webcheck_pro.core.models import (Category, Finding, Intrusiveness, ModuleResult, ScanReport,
                                      Severity)
from webcheck_pro.core.module import REGISTRY, BaseModule, Skip, register
from webcheck_pro.core.target import Target


# --------------------------------------------------------------- helpers --
@contextlib.contextmanager
def dummy_modules(*specs):
    """Register throw-away modules; each spec is (run_fn, level, extra_attrs). Yields their names."""
    names = []
    try:
        for run_fn, level, extra in specs:
            name = f"zz_test_{uuid.uuid4().hex[:10]}"
            attrs = {"name": name, "label": name, "category": Category.SECURITY, "level": level,
                     "description": "test dummy", "run": run_fn, **(extra or {})}
            register(type(name, (BaseModule,), attrs))
            names.append(name)
        yield names
    finally:
        for n in names:
            REGISTRY.pop(n, None)


def _ok(self):
    return {"ok": True}


def _results(report):
    return {r.module: r for r in report.results}


# ---------------------------------------------------------------- Target --
@pytest.mark.parametrize("text,host,scheme,port,url", [
    ("example.com", "example.com", "https", 443, "https://example.com/"),
    ("  Example.COM.  ", "example.com", "https", 443, "https://example.com/"),
    ("http://example.com", "example.com", "http", 80, "http://example.com/"),
    ("https://sub.example.co.uk:8443/path?q=1#frag", "sub.example.co.uk", "https", 8443,
     "https://sub.example.co.uk:8443/path?q=1"),
    ("bücher.de", "xn--bcher-kva.de", "https", 443, "https://xn--bcher-kva.de/"),
    ("1.2.3.4", "1.2.3.4", "https", 443, "https://1.2.3.4/"),
    ("http://127.0.0.1:8080", "127.0.0.1", "http", 8080, "http://127.0.0.1:8080/"),
    ("http://[::1]:8080/x", "::1", "http", 8080, "http://[::1]:8080/x"),
    ("https://[2001:db8::1]", "2001:db8::1", "https", 443, "https://[2001:db8::1]/"),
])
def test_target_parse_valid(text, host, scheme, port, url):
    t = Target.parse(text)
    assert (t.host, t.scheme, t.port, t.url) == (host, scheme, port, url)


def test_target_userinfo_is_dropped_and_real_host_used():
    t = Target.parse("http://evil.com@good.com/")
    assert t.host == "good.com"
    assert "evil.com" not in t.url and "@" not in t.url
    t2 = Target.parse("https://user:pass@good.com:444/")
    assert t2.host == "good.com" and t2.port == 444 and "pass" not in t2.url


@pytest.mark.parametrize("text", [
    "", "   ", None, "javascript:alert(1)", "javascript://example.com/%0aalert(1)", "file:///etc/passwd",
    "ftp://example.com", "data:text/html,<script>", "exa mple.com", "example.com /x",
    "a" * 64 + ".com", "-bad.com", "bad-.com", "ex_ample.com", "http://", "https://example.com:99999",
    "https://example.com:0", "http://<script>.com", ("a" * 60 + ".") * 5 + "com",
])
def test_target_parse_rejects(text):
    with pytest.raises(ValueError):
        Target.parse(text)


@pytest.mark.parametrize("host,apex", [
    ("www.example.com", "example.com"), ("example.com", "example.com"),
    ("a.b.example.co.uk", "example.co.uk"), ("shop.example.com.au", "example.com.au"),
    ("foo.bar.org", "bar.org"), ("1.2.3.4", "1.2.3.4"),
])
def test_target_apex(host, apex):
    assert Target.parse(host).apex == apex


def test_target_properties():
    assert Target.parse("http://127.0.0.1:1").is_private
    assert Target.parse("http://10.0.0.1").is_private
    assert Target.parse("localhost").is_private
    assert not Target.parse("8.8.8.8").is_private
    assert Target.parse("8.8.8.8").is_ip and not Target.parse("example.com").is_ip
    assert Target.parse("https://example.com").origin == "https://example.com"
    assert Target.parse("http://example.com:8080/x").origin == "http://example.com:8080"
    assert Target.parse("http://[::1]:81").origin == "http://[::1]:81"


# ------------------------------------------------------------ ScanReport --
def _report(*sevs):
    r = ModuleResult("m", "M", Category.SECURITY,
                     findings=[Finding(f"f{i}", s, module="m") for i, s in enumerate(sevs)])
    return ScanReport("https://x/", "x", "standard", "now", results=[r])


def test_report_score_and_grade():
    assert _report().score() == 100 and _report().grade() == "A"
    assert _report(Severity.INFO, Severity.INFO).score() == 100
    assert _report(Severity.CRITICAL).score() == 75 and _report(Severity.CRITICAL).grade() == "C"
    assert _report(Severity.HIGH, Severity.HIGH).score() == 78
    assert _report(Severity.LOW).grade() == "A"
    assert _report(*[Severity.CRITICAL] * 10).score() == 0
    assert _report(*[Severity.CRITICAL] * 10).grade() == "F"
    # more severe always scores lower
    assert _report(Severity.HIGH).score() < _report(Severity.MEDIUM).score() < _report(Severity.LOW).score()


def test_report_severity_ordering_and_counts():
    rep = _report(Severity.LOW, Severity.CRITICAL, Severity.INFO, Severity.HIGH, Severity.MEDIUM)
    assert [f.severity for f in rep.findings] == sorted(Severity, reverse=True)
    counts = rep.severity_counts()
    assert counts == {"INFO": 1, "LOW": 1, "MEDIUM": 1, "HIGH": 1, "CRITICAL": 1}
    d = rep.to_dict()
    assert d["findings"][0]["severity"] == "CRITICAL" and d["grade"] == rep.grade()


def test_config_profiles():
    assert ScanConfig.for_profile("passive").max_level == Intrusiveness.PASSIVE
    assert ScanConfig.for_profile("active").max_level == Intrusiveness.ACTIVE
    with pytest.raises(ValueError):
        ScanConfig.for_profile("nuclear")


# ---------------------------------------------------------------- engine --
LOCAL = "http://127.0.0.1:9"   # never contacted by dummy modules


def test_engine_profile_gating():
    with dummy_modules((_ok, Intrusiveness.ACTIVE, None), (_ok, Intrusiveness.SAFE, None),
                       (_ok, Intrusiveness.PASSIVE, {"third_party": True})) as (act, safe, tp):
        names = [act, safe, tp]
        res = _results(Scanner(LOCAL, ScanConfig.for_profile("standard"), modules=names).run())
        assert "requires 'active'" in res[act].skipped
        assert res[safe].ok and res[safe].data == {"ok": True}

        res = _results(Scanner(LOCAL, ScanConfig.for_profile("active"), modules=names).run())
        assert "authori" in res[act].skipped
        assert res[safe].ok

        res = _results(Scanner(LOCAL, ScanConfig.for_profile("active", authorized=True), modules=names).run())
        assert res[act].ok

        res = _results(Scanner(LOCAL, ScanConfig.for_profile("passive", use_third_party=False),
                               modules=names).run())
        assert res[safe].skipped and "third-party" in res[tp].skipped


def test_engine_unknown_module():
    with pytest.raises(ValueError):
        Scanner(LOCAL, modules=["definitely_not_a_module"])


def test_engine_error_skip_and_findings():
    def boom(self):
        raise RuntimeError("kaboom")

    def skip(self):
        raise Skip("not applicable here")

    def finds(self):
        self.add("Bad thing", Severity.HIGH, evidence="x" * 5000)
        return {"n": 1}

    with dummy_modules((boom, Intrusiveness.PASSIVE, None), (skip, Intrusiveness.PASSIVE, None),
                       (finds, Intrusiveness.PASSIVE, None)) as (b, s, f):
        seen = []
        rep = Scanner(LOCAL, modules=[b, s, f], on_result=seen.append).run()
        res = _results(rep)
        assert res[b].error.startswith("RuntimeError: kaboom")
        assert res[s].skipped == "not applicable here"
        assert res[f].ok and res[f].findings[0].module == f
        assert len(res[f].findings[0].evidence) <= 2000
        assert {r.module for r in seen} == {b, s, f}
        assert rep.finished_at and rep.findings[0].title == "Bad thing"


def test_engine_module_timeout():
    stop = threading.Event()

    def slow(self):
        stop.wait(5)
        return {}

    with dummy_modules((slow, Intrusiveness.PASSIVE, None), (_ok, Intrusiveness.PASSIVE, None)) as (sl, ok):
        cfg = ScanConfig(module_timeout=0.6, workers=2)
        t0 = time.monotonic()
        res = _results(Scanner(LOCAL, cfg, modules=[sl, ok]).run())
        elapsed = time.monotonic() - t0
        stop.set()
        assert "timed out" in res[sl].error
        assert res[ok].ok
        assert elapsed < 3


def test_engine_cancel_running_and_queued():
    started = threading.Event()

    def loop(self):
        started.set()
        for _ in range(200):
            self.ctx.check_cancelled()
            time.sleep(0.02)
        return {"finished": True}

    with dummy_modules((loop, Intrusiveness.PASSIVE, None), (_ok, Intrusiveness.PASSIVE, None),
                       (_ok, Intrusiveness.PASSIVE, None)) as names:
        sc = Scanner(LOCAL, ScanConfig(workers=1), modules=names)
        threading.Thread(target=lambda: (started.wait(3), sc.cancel()), daemon=True).start()
        t0 = time.monotonic()
        rep = sc.run()
        assert time.monotonic() - t0 < 3
        res = _results(rep)
        assert len(rep.results) == 3
        assert all(r.skipped == "cancelled" for r in res.values())


def test_engine_cancel_before_run():
    with dummy_modules((_ok, Intrusiveness.PASSIVE, None)) as (n,):
        sc = Scanner(LOCAL, modules=[n])
        sc.cancel()
        assert _results(sc.run())[n].skipped == "cancelled"


# --------------------------------------------------------------- context --
def test_memo_thread_safe_single_computation():
    ctx = ScanContext(Target.parse(LOCAL))
    calls = []

    def factory():
        calls.append(1)
        time.sleep(0.1)
        return object()

    out = []
    threads = [threading.Thread(target=lambda: out.append(ctx.memo("k", factory))) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ctx.close()
    assert len(calls) == 1 and len(out) == 16 and all(o is out[0] for o in out)


def test_memo_caches_exceptions():
    ctx = ScanContext(Target.parse(LOCAL))
    calls = []

    def factory():
        calls.append(1)
        raise KeyError("nope")

    for _ in range(3):
        with pytest.raises(KeyError):
            ctx.memo("bad", factory)
    assert len(calls) == 1
    assert ctx.memo("other", lambda: 5) == 5
    ctx.close()


def test_context_cancel_raises():
    ctx = ScanContext(Target.parse(LOCAL))
    ctx.cancel_event.set()
    with pytest.raises(ScanCancelled):
        ctx.check_cancelled()
    with pytest.raises(ScanCancelled):
        ctx.get(ctx.url("/"))
    ctx.close()


def test_request_redirect_history_and_body_cap(vuln_url):
    ctx = ScanContext(Target.parse(vuln_url))
    try:
        assert ctx.url("robots.txt") == vuln_url + "/robots.txt"
        r = ctx.get(ctx.url("/redirect?url=/"))
        assert r.status == 200 and r.url.rstrip("/") == vuln_url
        assert len(r.history) == 1 and r.history[0].startswith("302 ") and "/redirect" in r.history[0]
        assert "Vulnerable Test Site" in r.text
        assert r.cookies_raw and any("PHPSESSID" in c for c in r.cookies_raw)

        r2 = ctx.get(ctx.url("/redirect?url=/"), follow_redirects=False)
        assert r2.status == 302 and r2.history == [] and r2.headers["location"] == "/"

        r3 = ctx.get(vuln_url + "/", max_body=100)
        assert len(r3.content) <= 100 and len(r3.text) <= 100

        head = ctx.request("HEAD", vuln_url + "/")
        assert head.status == 200 and head.content == b""

        main = ctx.main_page()
        assert main is ctx.main_page()
        assert ctx.request_count >= 5
    finally:
        ctx.close()


def test_request_max_redirects_enforced(vuln_url):
    import httpx
    ctx = ScanContext(Target.parse(vuln_url))
    try:
        with pytest.raises(httpx.TooManyRedirects):
            ctx.get(ctx.url("/redirect?url=/redirect%3Furl%3D%2Fredirect"), max_redirects=0)
    finally:
        ctx.close()


def test_politeness_delay(vuln_url):
    ctx = ScanContext(Target.parse(vuln_url), ScanConfig(request_delay=0.25))
    try:
        t0 = time.monotonic()
        for _ in range(4):
            ctx.get(vuln_url + "/robots.txt")
        assert time.monotonic() - t0 >= 0.7
    finally:
        ctx.close()

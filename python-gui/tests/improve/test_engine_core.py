"""Engine core (10-engine): scheduler, timeouts, cancellation, severity normalisation, deterministic
scoring, SARIF 2.1.0 output, CLI exit codes, shared module helpers. No network beyond 127.0.0.1."""

from __future__ import annotations

import contextlib
import itertools
import json
import pathlib
import threading
import time
import uuid

import pytest

from webcheck_pro import cli
from webcheck_pro.core.context import ScanCancelled, ScanConfig, ScanContext
from webcheck_pro.core.engine import Scanner, dedupe_findings
from webcheck_pro.core.models import Category, Finding, Intrusiveness, ModuleResult, ScanReport, Severity
from webcheck_pro.core.module import REGISTRY, BaseModule, register
from webcheck_pro.core.sarif import FINGERPRINT_KEY, to_sarif
from webcheck_pro.core.target import Target

LOCAL = "http://127.0.0.1:9"
SCHEMA = pathlib.Path(__file__).parent / "engine" / "sarif-2.1.0.json"


@contextlib.contextmanager
def modules(*fns, level=Intrusiveness.PASSIVE):
    names = []
    try:
        for fn in fns:
            name = f"zz_eng_{uuid.uuid4().hex[:10]}"
            register(type(name, (BaseModule,), {"name": name, "label": name, "category": Category.SECURITY,
                                                "level": level, "description": "dummy", "run": fn}))
            names.append(name)
        yield names
    finally:
        for n in names:
            REGISTRY.pop(n, None)


def _res(report):
    return {r.module: r for r in report.results}


def _ok(self):
    return {"ok": True}


# ------------------------------------------------------------------------------ scheduler --
def test_queued_module_not_charged_for_hung_predecessor():
    """module_timeout counts from the module's own start, and a hung module frees its slot."""
    stop = threading.Event()

    def hung(self):
        stop.wait(3)          # ignores cancellation (blocking call)
        return {}

    with modules(hung, _ok) as (h, ok):
        t0 = time.monotonic()
        rep = Scanner(LOCAL, ScanConfig(module_timeout=0.5, workers=1), modules=[h, ok]).run()
        stop.set()
        res = _res(rep)
        assert "timed out" in res[h].error
        assert res[ok].ok, res[ok].error
        assert time.monotonic() - t0 < 2.0


def test_timed_out_module_is_cancelled():
    seen = {}

    def loop(self):
        try:
            for _ in range(500):
                self.ctx.check_cancelled()
                time.sleep(0.01)
        except ScanCancelled:
            seen["cancelled_at"] = time.monotonic()
            raise
        return {}

    with modules(loop) as (n,):
        rep = Scanner(LOCAL, ScanConfig(module_timeout=0.4), modules=[n]).run()
        end = time.monotonic()
        assert "timed out" in _res(rep)[n].error
        time.sleep(0.5)
        assert "cancelled_at" in seen and seen["cancelled_at"] - end < 0.6


def test_scan_timeout_stops_running_and_queued():
    def loop(self):
        for _ in range(500):
            self.ctx.check_cancelled()
            time.sleep(0.01)
        return {}

    with modules(loop, _ok, _ok) as names:
        t0 = time.monotonic()
        rep = Scanner(LOCAL, ScanConfig(workers=1, scan_timeout=0.5), modules=names).run()
        assert time.monotonic() - t0 < 2.5
        res = _res(rep)
        assert all("scan time limit" in (r.skipped or "") for r in res.values()), [r.skipped for r in res.values()]


def test_module_threads_are_daemons():
    info = {}

    def probe(self):
        info["daemon"] = threading.current_thread().daemon
        info["name"] = threading.current_thread().name
        return {}

    with modules(probe) as (n,):
        Scanner(LOCAL, modules=[n]).run()
    assert info["daemon"] is True and info["name"].startswith("wcp-")


def test_failing_callback_does_not_abort_scan():
    def bad(r):
        raise RuntimeError("ui broke")

    with modules(_ok, _ok) as names:
        rep = Scanner(LOCAL, modules=names, on_result=bad).run()
        assert all(r.ok for r in rep.results)


def test_duplicate_findings_merged_within_module():
    def dup(self):
        for _ in range(3):
            self.add("Missing header", Severity.LOW, evidence="x-frame-options")
        self.add("Missing header", Severity.LOW, evidence="  X-Frame-Options ")   # same after normalising
        self.add("Missing header", Severity.LOW, evidence="csp")
        return {}

    with modules(dup) as (n,):
        rep = Scanner(LOCAL, modules=[n]).run()
        assert len(_res(rep)[n].findings) == 2


def test_duplicate_selection_runs_once():
    with modules(_ok) as (n,):
        rep = Scanner(LOCAL, modules=[n, n]).run()
        assert len(rep.results) == 1


def test_memo_does_not_cache_cancellation():
    ctx = ScanContext(Target.parse(LOCAL))
    token = threading.Event()
    token.set()

    def factory():
        ctx.check_cancelled()
        return 42

    with ctx.module_scope(token):
        with pytest.raises(ScanCancelled):
            ctx.memo("shared", factory)
    assert ctx.memo("shared", factory) == 42       # another module computes it normally
    ctx.close()


# --------------------------------------------------------------------------- models --
@pytest.mark.parametrize("value,expected", [
    (Severity.HIGH, Severity.HIGH), (3, Severity.HIGH), ("high", Severity.HIGH), ("CRITICAL", Severity.CRITICAL),
    (" Moderate ", Severity.MEDIUM), ("informational", Severity.INFO), ("warning", Severity.MEDIUM),
    ("error", Severity.HIGH), (9.8, Severity.CRITICAL), (7.0, Severity.HIGH), (6.9, Severity.MEDIUM),
    (0.1, Severity.LOW), (0.0, Severity.INFO), ("5.3", Severity.MEDIUM),
])
def test_severity_coerce(value, expected):
    assert Severity.coerce(value) is expected


@pytest.mark.parametrize("value", [None, 5, -1, True, "bogus", 11.0, float("nan"), [], "nan"])
def test_severity_coerce_rejects(value):
    with pytest.raises(ValueError):
        Severity.coerce(value)


def test_finding_normalisation_and_fingerprint():
    f = Finding("Title", "high", evidence=None, references="https://owasp.org/")
    assert f.severity is Severity.HIGH and f.evidence == "" and f.references == ["https://owasp.org/"]
    a = Finding("Missing  HSTS", Severity.MEDIUM, evidence="Header absent", module="m")
    b = Finding("missing hsts", Severity.LOW, evidence=" header   absent ", module="m")
    c = Finding("Missing HSTS", Severity.MEDIUM, evidence="other", module="m")
    assert a.fingerprint == b.fingerprint != c.fingerprint and len(a.fingerprint) == 32
    assert a.to_dict()["fingerprint"] == a.fingerprint and a.to_dict()["severity"] == "MEDIUM"
    assert dedupe_findings([a, a, c]) == [a, c]


def test_module_add_accepts_string_severity():
    with modules(lambda self: (self.add("x", "critical"), {})[1]) as (n,):
        rep = Scanner(LOCAL, modules=[n]).run()
        assert rep.findings[0].severity is Severity.CRITICAL


def test_score_and_order_deterministic():
    fs = [Finding(f"t{i % 3}", s, evidence=str(i), module=f"m{i % 2}")
          for i, s in enumerate([Severity.HIGH, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL])]
    outs = set()
    for perm in itertools.permutations(fs):
        rep = ScanReport("https://x/", "x", "standard", "now",
                         results=[ModuleResult("m", "M", Category.SECURITY, findings=list(perm))])
        outs.add((rep.score(), rep.grade(), tuple(f.fingerprint for f in rep.findings)))
    assert len(outs) == 1


# ---------------------------------------------------------------------------- SARIF --
def _sample_report() -> ScanReport:
    r1 = ModuleResult("security_headers", "Security headers", Category.SECURITY, findings=[
        Finding("Missing Content-Security-Policy", Severity.MEDIUM, "No CSP header.", "content-security-policy: -",
                "Add a CSP.", ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", "not a uri"],
                "security_headers"),
        Finding("Server banner: nginx/1.18", Severity.LOW, module="security_headers"),
        Finding("Server banner: nginx/1.18", Severity.LOW, evidence="other", module="security_headers"),
    ])
    r2 = ModuleResult("tls", "TLS", Category.SECURITY, findings=[
        Finding("Certificate expired", Severity.CRITICAL, evidence="notAfter=2020", module="tls"),
        Finding("Note \u202e with bidi & <html>", Severity.INFO, module="tls")])
    r3 = ModuleResult("dns", "DNS", Category.RECON, error="TimeoutError: lookup timed out")
    return ScanReport("https://example.com/", "example.com", "standard", "2026-01-02T03:04:05",
                      "2026-01-02T03:05:00", [r1, r2, r3])


def _validate(doc):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    jsonschema.validators.validator_for(schema)(schema).validate(doc)


def test_sarif_valid_against_schema():
    doc = to_sarif(_sample_report(), tool_version="3.0.0")
    _validate(json.loads(json.dumps(doc)))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0" and run["tool"]["driver"]["semanticVersion"] == "3.0.0"
    levels = {r["message"]["text"].split(":")[0]: r["level"] for r in run["results"]}
    assert levels["Certificate expired"] == "error" and levels["Missing Content-Security-Policy"] == "warning"
    assert levels["Server banner"] == "note"
    # two findings with the same title share one rule; ruleIndex points at it
    ids = [r["ruleId"] for r in run["results"]]
    assert ids.count("security-headers/server-banner-nginx-1-18") == 2
    for res in run["results"]:
        assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert len(res["partialFingerprints"][FINGERPRINT_KEY]) == 32
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "https://example.com/"
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"].startswith("tls/certificate-expired"))
    assert rule["properties"]["security-severity"] == "9.5"
    csp = next(r for r in run["tool"]["driver"]["rules"] if "content-security" in r["id"])
    assert csp["helpUri"].startswith("https://developer.mozilla.org/")
    inv = run["invocations"][0]
    assert inv["executionSuccessful"] is False and inv["toolExecutionNotifications"][0]["descriptor"]["id"] == "dns"
    assert inv["startTimeUtc"].endswith("Z")
    assert [r["level"] for r in run["results"]][0] == "error"     # most severe first (deterministic)


def test_sarif_from_dict_and_empty():
    d = _sample_report().to_dict()
    assert to_sarif(d, "3.0.0")["runs"][0]["results"] == to_sarif(_sample_report(), "3.0.0")["runs"][0]["results"]
    empty = to_sarif(ScanReport("https://e.com/", "e.com", "passive", "now"), "3.0.0-dev")
    _validate(empty)
    assert empty["runs"][0]["results"] == [] and empty["runs"][0]["invocations"][0]["executionSuccessful"]
    junk = to_sarif({"target": "javascript:alert(1)", "results": [{"findings": [{"severity": "??"}, 5]}, "x"]},
                    "weird version")
    _validate(junk)
    assert "locations" not in junk["runs"][0]["results"][0]
    assert "semanticVersion" not in junk["runs"][0]["tool"]["driver"]


# ------------------------------------------------------------------------------ CLI --
@pytest.fixture
def finding_module():
    def run(self):
        self.add("Something high", Severity.HIGH, evidence="e", references=["https://cwe.mitre.org/"])
        return {}
    with modules(run) as (n,):
        yield n


def test_cli_sarif_file(finding_module, tmp_path):
    out = tmp_path / "scan.sarif"
    assert cli.main([LOCAL, "-m", finding_module, "-o", str(out), "-q"]) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    _validate(doc)
    assert doc["runs"][0]["results"][0]["level"] == "error"
    assert not list(tmp_path.glob(".wcp-*"))                     # atomic write leaves no temp files


def test_cli_stdout_formats(finding_module, capsys):
    assert cli.main([LOCAL, "-m", finding_module, "-o", "-", "--format", "sarif", "--no-color"]) == 0
    cap = capsys.readouterr()
    assert json.loads(cap.out)["version"] == "2.1.0" and "Grade" in cap.err
    assert cli.main([LOCAL, "-m", finding_module, "-o", "-", "-q"]) == 0
    assert json.loads(capsys.readouterr().out)["host"] == "127.0.0.1"
    assert cli.main([LOCAL, "-m", finding_module, "-o", "-", "--json"]) == 1


def test_cli_exit_codes(finding_module):
    def boom(self):
        raise RuntimeError("x")
    base = [LOCAL, "-q"]
    assert cli.main(base + ["-m", finding_module, "--fail-on", "info"]) == cli.EXIT_FINDINGS
    assert cli.main(base + ["-m", finding_module, "--fail-on", "critical"]) == cli.EXIT_OK
    with modules(boom) as (b,):
        assert cli.main(base + ["-m", b]) == cli.EXIT_OK
        assert cli.main(base + ["-m", b, "--fail-on-error"]) == cli.EXIT_INCOMPLETE
        # findings take precedence over incompleteness
        assert cli.main(base + ["-m", f"{b},{finding_module}", "--fail-on-error", "--fail-on", "high"]) == 2


@pytest.mark.parametrize("args", [
    ["--max-requests", "0"], ["--retries", "-1"], ["--retries", "99"], ["--scan-timeout", "0"],
    ["--proxy", "ftp://proxy:21"], ["--proxy", "http://:8080"], ["--timeout", "nan"], ["--proxy", "http://h:99999"],
])
def test_cli_rejects_bad_options(args, capsys):
    assert cli.main(["example.com"] + args) == cli.EXIT_ERROR
    assert "error" in capsys.readouterr().err


def test_cli_passes_engine_options(monkeypatch, finding_module):
    seen = {}
    real = Scanner.__init__

    def spy(self, target, config=None, **kw):
        seen["config"] = config
        real(self, target, config, **kw)

    monkeypatch.setattr(Scanner, "__init__", spy)
    assert cli.main([LOCAL, "-m", finding_module, "-q", "--max-requests", "50", "--retries", "2",
                     "--scan-timeout", "30", "--proxy", "http://127.0.0.1:3128", "--no-env-proxy"]) == 0
    c = seen["config"]
    assert (c.max_requests, c.retries, c.scan_timeout, c.proxy, c.trust_env) == (50, 2, 30.0,
                                                                                 "http://127.0.0.1:3128", False)


def test_cli_homograph_warning(capsys):
    with modules(_ok) as (n,):
        assert cli.main(["https://аррӏе.com", "-m", n, "--no-color", "-q"]) == 0
    err = capsys.readouterr().err
    assert "homograph" in err and "xn--80ak6aa92e.com" in err


def test_cli_help_documents_exit_codes(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--help"])
    out = capsys.readouterr().out
    assert "exit codes" in out and "130" in out and "sarif" in out


# -------------------------------------------------------------------- module helpers --
def test_parse_json_body():
    from webcheck_pro.modules._util import parse_json_body
    assert parse_json_body(b"\xef\xbb\xbf{\"a\": 1}") == {"a": 1}
    assert parse_json_body('{"a": "\u00e9"}'.encode("latin-1"), "application/json; charset=iso-8859-1") == {"a": "\u00e9"}
    assert parse_json_body(b"  ") is None
    with pytest.raises(RuntimeError):
        parse_json_body(b"[" * 100_000)
    with pytest.raises(RuntimeError):
        parse_json_body(b"{nope")


def test_retry_after():
    from webcheck_pro.modules._util import retry_after
    assert retry_after("5") == 5 and retry_after("999", cap=30) == 30 and retry_after(None) is None
    assert retry_after("Wed, 21 Oct 2015 07:28:00 GMT") == 0.0          # in the past
    assert retry_after("garbage") is None


class _FakeResp:
    def __init__(self, status, body=b"{}", headers=None):
        import httpx
        self.status, self.content = status, body
        self.text = body.decode()
        self.headers = httpx.Headers(headers or {})


class _FakeCtx:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def check_cancelled(self):
        pass

    def get(self, url, **kw):
        self.calls += 1
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def test_fetch_json_retry_after_and_no_retry_on_scope_block():
    from webcheck_pro.core.context import BlockedRequest
    from webcheck_pro.modules._util import fetch_json
    ctx = _FakeCtx([_FakeResp(429, headers={"Retry-After": "0"}), _FakeResp(200, b'{"ok": true}')])
    t0 = time.monotonic()
    assert fetch_json(ctx, "https://api.example/x", tries=2, backoff=5.0) == {"ok": True}
    assert time.monotonic() - t0 < 1.0                                  # Retry-After: 0 beats 5 s backoff
    ctx = _FakeCtx([BlockedRequest("private"), _FakeResp(200)])
    with pytest.raises(RuntimeError, match="private"):
        fetch_json(ctx, "https://api.example/x", tries=3, backoff=0.01)
    assert ctx.calls == 1


def test_origin_helpers_tolerate_malformed_urls():
    from webcheck_pro.modules.security._common import origin_of, same_origin
    assert origin_of("http://x:99999/") == "" and origin_of("http://[::1/") == ""
    assert not same_origin("http://x:99999/", "http://x:99999/")
    assert same_origin("https://Example.com./a", "https://example.com:443/b")

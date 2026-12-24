"""03-tls: HSTS header parsing (RFC 6797 / chromium hstspreload rules) and the hsts_preload module."""

from __future__ import annotations

import httpx
import pytest

from webcheck_pro.core.context import Response, ScanConfig, ScanContext
from webcheck_pro.core.models import Severity
from webcheck_pro.core.target import Target
from webcheck_pro.modules.recon import hsts_preload as hp

GOOD = "max-age=63072000; includeSubDomains; preload"


def codes(h):
    return {i["code"] for i in h["issues"]}


def test_good_header_eligible():
    h = hp.parse_hsts(GOOD)
    assert h["valid"] and h["preload_eligible"] and not hp.preload_requirements(h)


@pytest.mark.parametrize("value,valid,code", [
    ("max-age=31536000; max-age=1", False, "header.parse.repeated.max_age"),
    ("max-age=31536000; preload; preload", False, "header.parse.repeated.preload"),
    ('max-age="31536000"', True, "header.parse.max_age.quoted"),
    ("max-age=0031536000", True, "header.parse.max_age.leading_zero"),
    ("max-age=²", False, "header.parse.max_age.non_digit_characters"),     # unicode digit: no crash
    ("max-age=1e9", False, "header.parse.max_age.non_digit_characters"),
    ("max-age=", False, "header.parse.invalid.max_age.no_value"),
    ("includeSubDomains", False, "header.preloadable.max_age.missing"),
    ("max-age=100; foo=bar", True, "header.parse.unknown_directive"),
    ("max-age=100;;", True, "header.parse.empty_directive"),
    ("max-age=0", True, "header.max_age.zero"),
    ("", False, "header.parse.empty"),
])
def test_parse_issues(value, valid, code):
    h = hp.parse_hsts(value)
    assert h["valid"] is valid and code in codes(h), h


def test_multiple_headers_use_first_only():
    h = hp.parse_hsts("max-age=300, " + GOOD, header_count=2)
    assert h["max_age"] == 300 and not h["preload_eligible"] and "header.multiple" in codes(h)


def test_long_and_hostile_values_are_bounded():
    h = hp.parse_hsts("max-age=1;" + ";" * 100_000 + "x" * 100_000)
    assert len(h["raw"]) <= 500 and h["max_age"] == 1
    assert hp.parse_hsts("max-age=" + "9" * 5000)["valid"] is False


def test_requirements_and_http_redirect():
    assert hp.preload_requirements(hp.parse_hsts("max-age=300")) == [
        "max-age >= 31536000", "includeSubDomains", "preload"]
    assert hp.preload_requirements(None) == ["a Strict-Transport-Security header"]
    assert hp.check_http_redirect("https://example.com/", 301, "example.com") is None
    assert "before any other host" in hp.check_http_redirect("https://www.example.com/", 301, "example.com")
    assert "non-HTTPS" in hp.check_http_redirect("http://www.example.com/", 301, "example.com")
    assert "does not redirect" in hp.check_http_redirect(None, 200, "example.com")


# --------------------------------------------------------------------------------- module (stubbed) --
def _resp(url, status=200, headers=None):
    return Response(url=url, status=status, headers=httpx.Headers(headers or {}), text="", content=b"",
                    elapsed_ms=1.0)


def _run(monkeypatch, target, pages, status_json):
    ctx = ScanContext(Target.parse(target), ScanConfig.for_profile("passive", timeout=2))

    def get(url, **kw):
        if url not in pages:
            raise httpx.ConnectError("refused")
        return pages[url]
    monkeypatch.setattr(ctx, "get", get)
    monkeypatch.setattr(ctx, "main_page", lambda: pages[target])
    monkeypatch.setattr(hp, "fetch_json", lambda *a, **k: status_json)
    mod = hp.HstsPreload(ctx)
    data = mod.run()
    return data, {f.title: f.severity for f in mod.findings}


def test_subdomain_target_checks_apex_header(monkeypatch):
    """www has an imperfect header but the apex is eligible and preloaded: no finding (old false positive)."""
    pages = {
        "https://www.example.com/": _resp("https://www.example.com/", headers={
            "strict-transport-security": "max-age=31536000; preload"}),
        "https://example.com/": _resp("https://example.com/", 301, {
            "location": "https://www.example.com/", "strict-transport-security": GOOD}),
        "http://example.com/": _resp("http://example.com/", 301, {"location": "https://example.com/"}),
    }
    data, f = _run(monkeypatch, "https://www.example.com/", pages, {"name": "example.com", "status": "preloaded"})
    assert data["preload_eligible"] is True and data["preloaded"] and not f


def test_preload_directive_without_requirements(monkeypatch):
    pages = {
        "https://example.com/": _resp("https://example.com/", headers={
            "strict-transport-security": "max-age=300; preload"}),
        "http://example.com/": _resp("http://example.com/", 301, {"location": "https://www.example.com/"}),
    }
    data, f = _run(monkeypatch, "https://example.com/", pages, {"name": "example.com", "status": "unknown"})
    assert f["HSTS preload directive does not meet preload requirements"] == Severity.LOW
    assert data["apex"]["http_redirect_problem"] and data["preload_eligible"] is False


def test_redirect_without_header_on_apex(monkeypatch):
    pages = {
        "https://example.com/": _resp("https://example.com/", 301, {"location": "https://www.example.com/"}),
        "https://www.example.com/": _resp("https://www.example.com/", headers={"strict-transport-security": GOOD}),
        "http://example.com/": _resp("http://example.com/", 301, {"location": "https://example.com/"}),
    }
    data, f = _run(monkeypatch, "https://www.example.com/", pages, {"name": "example.com", "status": "pending"})
    assert data["preload_eligible"] is False
    assert f["Pending HSTS preload submission does not meet requirements"] == Severity.LOW


def test_repeated_directive_header_ignored(monkeypatch):
    pages = {"https://example.com/": _resp("https://example.com/", headers={
        "strict-transport-security": "max-age=31536000; max-age=31536000"})}
    data, f = _run(monkeypatch, "https://example.com/", pages, {"status": "bogus"})
    assert data["preload_status"]["status"] == "unknown"
    assert f["Strict-Transport-Security header is ignored by browsers (repeated directive)"] == Severity.LOW


def test_manual_preload_entry_not_flagged(monkeypatch):
    pages = {"https://example.com/": _resp("https://example.com/", headers={"strict-transport-security": "max-age=1"}),
             "http://example.com/": _resp("http://example.com/", 301, {"location": "https://example.com/"})}
    _, f = _run(monkeypatch, "https://example.com/", pages, {"status": "preloaded", "bulk": False})
    assert not f
    _, f = _run(monkeypatch, "https://example.com/", pages, {"status": "preloaded"})
    assert f["Preloaded domain no longer meets HSTS preload requirements"] == Severity.INFO

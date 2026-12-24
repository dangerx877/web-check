"""04-headers: pure-function tests for CSP / HSTS / XFO / XCTO / Referrer / COOP-COEP-CORP /
Permissions-Policy / cookies / CORS / mixed content / SRI (no network)."""

from __future__ import annotations

import time

import httpx
import pytest

from webcheck_pro.modules.security import _headers_util as hu
from webcheck_pro.modules.security import security_headers as sh
from webcheck_pro.modules.security._common import parse_html
from webcheck_pro.modules.security.cookies import (
    analyze_cookies,
    cookie_lifetime,
    parse_set_cookie,
)
from webcheck_pro.modules.security.cors import build_probes, classify_cors
from webcheck_pro.modules.security.mixed_content_sri import (
    analyze_page,
    upgrades_insecure_requests,
)


# ------------------------------------------------------------------------------- CSP parsing --
def test_parse_policy_like_browsers():
    d, warn = sh.parse_policy("Script-SRC 'self'; script-src *; default-src 'none'; bad_name! x; ;")
    assert d == {"script-src": ["'self'"], "default-src": ["'none'"]}
    assert any("repeated" in w for w in warn) and any("bad_name!" in w for w in warn)


def test_split_policies_on_commas_and_multiple_headers():
    assert sh.split_policies(["default-src 'self', script-src 'none'", "img-src *"]) == [
        "default-src 'self'", "script-src 'none'", "img-src *"]


def test_multiple_policies_are_intersected_not_merged():
    # Policy 1 restricts scripts to 'self'; policy 2 alone would be unsafe. Both are enforced -> safe.
    r = sh.analyze_csp(["default-src 'self'", "script-src * 'unsafe-inline'"])
    assert r["pass"] and r["modifier"] == 5
    # Old first-wins merging of "a, b" would have used the unsafe script-src from policy 2 too
    r = sh.analyze_csp("default-src 'self', script-src * 'unsafe-inline'")
    assert r["pass"]
    # Unsafe in every policy -> unsafe
    r = sh.analyze_csp(["script-src 'unsafe-inline'", "default-src 'unsafe-inline'"])
    assert r["result"] == "csp-implemented-with-unsafe-inline"


def test_repeated_directive_is_not_invalid_and_first_wins():
    r = sh.analyze_csp("default-src 'self'; script-src 'self'; script-src * 'unsafe-inline'")
    assert r["pass"] and any("repeated" in i for i in r["issues"])


def test_strict_dynamic_semantics():
    assert sh.analyze_csp("default-src 'self'; script-src 'nonce-abcdefgh12' 'strict-dynamic' "
                          "'unsafe-inline' https: http:")["pass"]
    # strict-dynamic without nonce/hash blocks scripts (not unsafe)
    assert sh.analyze_csp("default-src 'self'; script-src 'strict-dynamic' https:")["pass"]
    # data: in script-src is like unsafe-inline unless strict-dynamic neutralises scheme sources
    assert sh.analyze_csp("default-src 'self'; script-src 'self' data:")["modifier"] == -20
    # hashes disable 'unsafe-inline'
    assert sh.analyze_csp("default-src 'self'; script-src 'sha256-" + "A" * 43 + "=' 'unsafe-inline'")["pass"]


def test_empty_source_list_means_none():
    r = sh.analyze_csp("default-src; script-src 'self'")
    assert r["result"] == "csp-implemented-with-no-unsafe-default-src-none"


def test_insecure_scheme_active_and_passive_only_on_https():
    r = sh.analyze_csp("default-src 'self'; connect-src http://api.example", https=True)
    assert r["result"] == "csp-implemented-with-insecure-scheme" and r["modifier"] == -20
    assert sh.analyze_csp("default-src 'self'; connect-src http://api.example", https=False)["pass"]
    r = sh.analyze_csp("default-src 'self'; img-src http://x.example", https=True)
    assert r["result"] == "csp-implemented-with-insecure-scheme-in-passive-content-only"
    assert sh.analyze_csp("default-src 'self'; img-src http://x.example", https=False)["pass"]


def test_style_unsafe_variants():
    for pol in ("default-src 'self'; style-src data:", "script-src 'self'; object-src 'none'"):
        assert sh.analyze_csp(pol)["result"] == "csp-implemented-with-unsafe-inline-in-style-src-only"
    assert sh.analyze_csp("default-src 'self'; style-src 'nonce-abcdefghij' 'unsafe-inline'")["modifier"] == 5


def test_meta_policy_ignores_header_only_directives():
    r = sh.analyze_csp("default-src 'self'; frame-ancestors 'none'", from_meta=True)
    assert r["frame_ancestors"] is None and any("ignored in <meta>" in i for i in r["issues"])
    assert sh.analyze_xfo(None, r)["result"] == "x-frame-options-not-implemented"


def test_report_only_and_invalid():
    assert sh.analyze_csp(None, report_only=True)["result"] == "csp-not-implemented-but-reporting-enabled"
    assert sh.analyze_csp("!!!; ???")["result"] == "csp-header-invalid"


def test_missing_directives():
    m = sh.analyze_csp("default-src 'self'")["missing"]
    assert "object-src" not in m          # default-src restricts objects
    assert {"base-uri", "frame-ancestors", "form-action"} <= set(m)
    assert "object-src" in sh.analyze_csp("default-src *; script-src 'self'")["missing"]


def test_allowlist_bypass_detection():
    r = sh.analyze_csp("default-src 'self'; script-src 'self' https://ajax.googleapis.com; object-src 'none'")
    hosts = {b["host"] for b in r["bypasses"]}
    assert "ajax.googleapis.com" in hosts
    # path-restricted source that does not cover a known bypass path
    r = sh.analyze_csp("default-src 'self'; script-src https://ajax.googleapis.com/ajax/libs/jquery/")
    assert r["bypasses"] == []
    # NEEDS_EVAL host only counts with 'unsafe-eval'
    assert sh.analyze_csp("default-src 'self'; script-src www.googletagmanager.com")["bypasses"] == []
    r = sh.analyze_csp("default-src 'self'; script-src www.googletagmanager.com 'unsafe-eval'")
    assert any(b["host"] == "www.googletagmanager.com" for b in r["bypasses"])
    # strict-dynamic ignores host allowlists -> no bypass
    assert sh.analyze_csp("script-src 'nonce-abcdefghij' 'strict-dynamic' https://ajax.googleapis.com; "
                          "object-src 'none'")["bypasses"] == []
    # wildcard host source
    assert sh.analyze_csp("default-src 'self'; script-src *.googleapis.com")["bypasses"]


def test_source_matching():
    m = sh.source_allows_url
    assert m("https://cdn.example/js/", "https://cdn.example/js/a.js")
    assert not m("https://cdn.example/js/a.js", "https://cdn.example/js/b.js")
    assert m("*.example", "https://a.b.example/x") and not m("*.example", "https://example/x")
    assert m("http://cdn.example", "https://cdn.example/")         # http source allows https upgrade
    assert not m("https://cdn.example:8443", "https://cdn.example/")
    assert not m("'self'", "https://cdn.example/")


def test_short_nonce_flagged():
    r = sh.analyze_csp("default-src 'self'; script-src 'nonce-abc'")
    assert r["short_nonces"] == ["abc"]


def test_csp_parser_bounded_on_huge_input():
    big = "script-src " + "a " * 200_000
    t = time.perf_counter()
    sh.analyze_csp(big + "; " + "x;" * 50_000)
    assert time.perf_counter() - t < 2


# ---------------------------------------------------------------------------------- HSTS --
@pytest.mark.parametrize("value", ["max-age=31536000, includeSubDomains", "max-age=1; max-age=2",
                                   "max-age=abc", "includeSubDomains", "", "x-max-age=31536000"])
def test_hsts_invalid(value):
    assert sh.analyze_hsts(value, "https")["result"] == "hsts-header-invalid"


def test_hsts_valid_and_duplicates():
    r = sh.analyze_hsts('max-age="63072000"; INCLUDESUBDOMAINS; preload', "https")
    assert r["pass"] and r["include_subdomains"] and r["preload"] and r["max_age"] == 63072000
    r = sh.analyze_hsts(["max-age=63072000", "max-age=0"], "https")      # first header wins
    assert r["pass"] and any("2 times" in i for i in r["issues"])
    r = sh.analyze_hsts("max-age=15552000; preload", "https")
    assert r["pass"] and any("preload" in i for i in r["issues"])
    assert sh.analyze_hsts("max-age=0", "https")["modifier"] == -10


# --------------------------------------------------------------------------------- XFO etc --
NOCSP = {"policy": {}, "source": "header"}


def test_xfo_browser_semantics():
    assert sh.analyze_xfo("DENY, DENY", NOCSP)["result"] == "x-frame-options-sameorigin-or-deny"
    assert sh.analyze_xfo("sameorigin", NOCSP)["modifier"] == 5
    conflicting = sh.analyze_xfo("DENY, SAMEORIGIN", NOCSP)
    assert conflicting["pass"] and conflicting["modifier"] == 0
    assert sh.analyze_xfo("ALLOW-FROM https://a.example", NOCSP)["result"] == "x-frame-options-allow-from-origin"
    assert sh.analyze_xfo("ALLOWALL", NOCSP)["result"] == "x-frame-options-header-invalid"
    assert sh.analyze_xfo("", NOCSP)["result"] == "x-frame-options-header-invalid"
    assert sh.analyze_xfo(None, NOCSP)["result"] == "x-frame-options-not-implemented"


def test_frame_ancestors_precedence():
    csp = sh.analyze_csp("default-src 'self'; frame-ancestors 'self'")
    assert sh.analyze_xfo(None, csp)["result"] == "x-frame-options-implemented-via-csp"
    csp = sh.analyze_csp("default-src 'self'; frame-ancestors *")
    r = sh.analyze_xfo("DENY", csp)           # XFO is ignored when frame-ancestors is present
    assert not r["pass"] and r["permissive"]
    csp = sh.analyze_csp(["frame-ancestors *", "frame-ancestors 'none'"])   # both enforced
    assert sh.analyze_xfo(None, csp)["pass"]


def test_xcto_first_value():
    assert sh.analyze_xcto("nosniff, nosniff")["pass"]
    assert sh.analyze_xcto("NoSniff")["pass"]
    assert not sh.analyze_xcto("sniff, nosniff")["pass"]
    assert sh.analyze_xcto(None)["result"] == "x-content-type-options-not-implemented"


def test_referrer_policy():
    assert sh.analyze_referrer("no-referrer-when-downgrade")["modifier"] == -5      # Observatory v6
    assert sh.analyze_referrer("no-referrer", meta="unsafe-url")["result"] == "referrer-policy-unsafe"
    assert sh.analyze_referrer(None, meta="never")["effective"] == "no-referrer"
    assert sh.analyze_referrer("unsafe-url", meta="bogus")["effective"] == "unsafe-url"
    assert sh.analyze_referrer(None)["pass"]


def test_coop_coep_corp():
    assert sh.analyze_coop(["same-origin"])["modifier"] == 10
    assert sh.analyze_coop(['same-origin; report-to="x"'])["modifier"] == 10
    assert sh.analyze_coop(["Same-Origin"])["result"].endswith("header-invalid")     # case-sensitive token
    assert sh.analyze_coop(["same-origin", "unsafe-none"])["modifier"] == -5
    assert sh.analyze_coop([])["result"] == "cross-origin-opener-policy-not-implemented"
    assert sh.analyze_coep(["credentialless"])["modifier"] == 10
    assert sh.analyze_coep(["unsafe-none"])["modifier"] == 0
    assert sh.analyze_corp(["same-site"])["modifier"] == 10
    assert sh.analyze_corp(["same-site", "same-site"])["modifier"] == -5


def test_permissions_policy():
    ok = sh.analyze_permissions_policy('camera=(), geolocation=(self "https://a.example"), fullscreen=*')
    assert ok["valid"] and ok["features"]["camera"] == [] and ok["features"]["fullscreen"] == ["*"]
    bad = sh.analyze_permissions_policy("geolocation 'none'; camera 'self'")
    assert bad["valid"] is False and "Feature-Policy" in bad["error"]
    assert sh.analyze_permissions_policy("camera=(self")["valid"] is False
    assert sh.analyze_permissions_policy("camera=*")["allow_all_origins"] == ["camera"]
    assert sh.analyze_permissions_policy(None) == {"implemented": False}


def test_total_score_has_no_upper_cap():
    tests = {k: {"modifier": 10} for k in "abcdefghij"}
    assert sh.total_score(tests) == 200


def test_redirection_classification():
    c = sh.classify_redirection
    assert c("http://a.example/", "https://a.example/", ["301 http://a.example/ -> https://a.example/"])["pass"]
    r = c("http://a.example/", "https://www.a.example/",
          ["301 http://a.example/ -> http://www.a.example/", "301 http://www.a.example/ -> https://www.a.example/"])
    assert r["result"] == "redirection-not-to-https-on-initial-redirection"
    r = c("http://a.example/", "https://www.a.example/", ["301 http://a.example/ -> https://www.a.example/"])
    assert r["result"] == "redirection-off-host-from-http"
    # substring trick: notexample.com is a different host from example.com
    r = c("http://example.com/", "https://example.com.evil/", ["302 http://example.com/ -> https://example.com.evil/"])
    assert r["result"] == "redirection-off-host-from-http"
    assert c("http://a.example/", "http://a.example/", [])["modifier"] == -20


def test_header_values_keeps_duplicates():
    h = httpx.Headers([("X-Frame-Options", "DENY"), ("x-frame-options", "SAMEORIGIN")])
    assert hu.header_values(h, "x-frame-options") == ["DENY", "SAMEORIGIN"]
    assert hu.header_values({"A": ["1", "2"]}, "a") == ["1", "2"]
    assert hu.header_values(None, "a") == []


def test_registrable_domain_and_same_site():
    assert hu.registrable_domain("www.example.co.uk") == "example.co.uk"
    assert hu.registrable_domain("a.b.example.com") == "example.com"
    assert hu.registrable_domain("me.github.io") == "me.github.io"
    assert not hu.same_site("https://a.github.io/x.js", "https://b.github.io/")
    assert hu.same_site("https://cdn.example.com/x.js", "https://www.example.com/")
    assert hu.is_potentially_trustworthy_http("http://127.0.0.1:8080/x")
    assert hu.is_potentially_trustworthy_http("http://app.localhost/")
    assert not hu.is_potentially_trustworthy_http("http://example.com/")


def test_valid_integrity():
    assert hu.valid_integrity("sha384-" + "A" * 64)
    assert hu.valid_integrity("sha1-abc sha256-" + "b" * 43 + "=")
    assert not hu.valid_integrity("sha1-" + "A" * 28)
    assert not hu.valid_integrity("abc")
    assert not hu.valid_integrity("")


# ------------------------------------------------------------------------------- cookies --
def test_cookie_flags_with_values_and_last_attribute_wins():
    c = parse_set_cookie("sid=1; Secure=true; HttpOnly=1; SameSite=None; samesite=Lax")
    a = analyze_cookies([c], True, "example.com")[0]
    assert a["secure"] and a["httponly"] and a["samesite"] == "lax"


def test_deleted_cookie_is_not_scored():
    c = parse_set_cookie("PHPSESSID=deleted; Max-Age=0; Path=/")
    a = analyze_cookies([c], True, "example.com")
    assert a[0]["deleted"]
    assert sh.analyze_cookie_score(a, False)["result"] == "cookies-not-found"
    past = parse_set_cookie("sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
    assert analyze_cookies([past], True)[0]["deleted"]


def test_invalid_max_age_falls_back_to_expires():
    c = parse_set_cookie("a=1; Max-Age=abc; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
    assert cookie_lifetime(c) < 0


def test_domain_attribute_equal_to_host_is_still_shared():
    a = analyze_cookies([parse_set_cookie("sid=1; Domain=example.com; Secure; HttpOnly")], True, "example.com")[0]
    assert a["broad_domain"]
    m = analyze_cookies([parse_set_cookie("sid=1; Domain=other.example")], True, "example.com")[0]
    assert not m["broad_domain"] and any("does not match" in i for i in m["issues"])


def test_cookie_prefixes_case_insensitive_and_http():
    a = analyze_cookies([parse_set_cookie("__host-sid=1; Path=/")], True)[0]
    assert any("__Host-" in i for i in a["issues"])
    b = analyze_cookies([parse_set_cookie("__Secure-x=1; Secure")], False)[0]
    assert any("only accepted from https" in i for i in b["issues"])
    p = analyze_cookies([parse_set_cookie("x=1; Partitioned")], True)[0]
    assert any("Partitioned" in i for i in p["issues"])


def test_anticsrf_cookie_score():
    a = analyze_cookies([parse_set_cookie("csrftoken=1; Secure")], True)
    assert a[0]["anticsrf"] and not a[0]["session"]
    assert sh.analyze_cookie_score(a, False)["result"] == "cookies-anticsrf-without-samesite-flag"
    assert analyze_cookies([parse_set_cookie("login_token=1")], True)[0]["session"]


def test_samesite_without_value_invalid():
    a = analyze_cookies([parse_set_cookie("x=1; Secure; SameSite")], True)[0]
    assert a["samesite_invalid"]


# ---------------------------------------------------------------------------------- CORS --
def test_classify_cors_edge_cases():
    assert classify_cors("https://e.example", "https://e.example, https://e.example", "true") == "invalid"
    assert classify_cors("https://e.example", "HTTPS://E.EXAMPLE", "true") == "restricted"   # byte compare
    assert classify_cors("https://e.example", "", None) == "none"
    assert classify_cors("null", "null", "true") == "null"


def test_build_probes_gating():
    passive = dict(build_probes("www.example.com", "https", "tok", active=False))
    assert set(passive) == {"arbitrary", "null", "http-origin"}
    active = dict(build_probes("www.example.com", "https", "tok", active=True))
    assert active["prefix-match-bypass"] == "https://www.example.com.evil-tok.example"
    assert active["suffix-match-bypass"] == "https://eviltokwww.example.com"
    assert active["unescaped-dot-bypass"] == "https://wwwxexample.com"
    assert active["any-subdomain"] == "https://wcptok.www.example.com"
    assert "unescaped-dot-bypass" not in dict(build_probes("example.com", "http", "t", active=True))


# ------------------------------------------------------------------------- mixed content --
def _page(html):
    return parse_html(html)


def test_mixed_content_level2_classification():
    html = ('<img src="http://a.example/i.png"><video src="http://a.example/v.mp4"></video>'
            '<track src="http://a.example/t.vtt"><script src="http://a.example/s.js"></script>'
            '<img src="http://127.0.0.1/local.png"><iframe src="http://localhost/x"></iframe>')
    a = analyze_page(_page(html), "https://site.example/")
    assert {x["tag"] for x in a["active"]} == {"track", "script"}
    assert {x["tag"] for x in a["passive"]} == {"img", "video"}
    assert not any("127.0.0.1" in x["url"] or "localhost" in x["url"] for x in a["http_resources"])


def test_upgrade_insecure_requests_suppresses_mixed_content():
    assert upgrades_insecure_requests(["default-src 'self'; Upgrade-Insecure-Requests"])
    assert not upgrades_insecure_requests(["default-src 'self'"])
    a = analyze_page(_page('<script src="http://a.example/s.js"></script>'
                           '<form action="http://site.example/login"><input type=password></form>'),
                     "https://site.example/", upgrade=True)
    assert a["active"] == [] and len(a["upgraded"]) == 1 and not a["forms"][0]["insecure"]


def test_sri_same_site_and_integrity_validation():
    html = ('<script src="https://cdn.site.example/a.js"></script>'
            '<script src="https://cdn.other.example/b.js" integrity="sha384-abc"></script>'
            '<script src="https://cdn.other.example/c.js" integrity="sha384-' + "A" * 64 + '"></script>'
            '<link rel=stylesheet href="https://cdn.other.example/d.css" integrity="sha256-' + "B" * 43
            + '=" crossorigin="anonymous">')
    a = analyze_page(_page(html), "https://www.site.example/")
    urls = {x["url"].rsplit("/", 1)[1] for x in a["no_sri"]}
    assert urls == {"b.js"}
    assert [x["url"].rsplit("/", 1)[1] for x in a["bad_integrity"]] == ["b.js"]
    assert [x["url"].rsplit("/", 1)[1] for x in a["crossorigin_missing"]] == ["c.js"]


def test_observatory_sri_same_site():
    res = [{"kind": "script", "url": "https://static.site.example/x.js", "integrity": ""}]
    assert sh.analyze_sri(res, "https://www.site.example/")["result"] == \
        "sri-not-implemented-but-all-scripts-loaded-from-secure-origin"
    res = [{"kind": "script", "url": "https://cdn.example/x.js", "integrity": "sha384-short"}]
    assert sh.analyze_sri(res, "https://www.site.example/")["modifier"] == -5


def test_build_probes_ip_target():
    kinds = [k for k, _ in build_probes("10.0.0.5", "https", "t", active=True)]
    assert "any-subdomain" not in kinds and "unescaped-dot-bypass" not in kinds
    assert "suffix-match-bypass" in kinds

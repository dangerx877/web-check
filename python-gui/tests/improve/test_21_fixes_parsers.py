"""Regression tests for docs/improvements/21-fixes-parsers.md (parser / regex robustness fixes)."""

from __future__ import annotations

import datetime as dt
import random
import time

import pytest

from webcheck_pro.crawler.urls import (
    MAX_URL_LENGTH,
    CrawlScope,
    InvalidUrl,
    UnsafeRegex,
    canonicalize,
    compile_safe_regex,
    safe_search,
    try_canonicalize,
)

# ------------------------------------------------------------------ compile_safe_regex --
LEGIT = [r"/blog/", r"\.html$", r"/private/", r"^https?://[^/]+/blog/.*", r".*\.pdf$", r"/page/\d+",
         r"^/products/[^/]+/reviews/.*", r"(?i)/LOGIN", r"\?(?:sort|order)=", r"/\d{4}/\d{2}/",
         r"/tag/[a-z0-9-]+/?$", r"^https://example\.com/docs/.*\.html$", r"/(en|de|fr)/", r".*/admin/.*",
         r"/blog/.*/comments/", r"[?&]page=\d+", r"\.(jpe?g|png|gif|css|js)$", r"/wp-(admin|json)/",
         r"^https://[a-z0-9.-]+\.example\.com/", r"/\d+-[a-z-]+$", r"/user/[^/]+/(?:edit|delete)"]

UNSAFE = [r".*.*.*x", r"\d*\d*\d*x", r"a*b?a*b?a*x", r".*.*x", r"a*a*$", r".*\d+x", r"[a-z]+\w+$",
          r"(?:a|b)*(?:a|c)*x", r"(?=.*.*x)", r"(?:x|.*.*y)", r"a{0,99}a{0,99}x", r".*a{0,50}x",
          r"(?i)A*a*x", r"(a)\1", "a" * 400]


@pytest.mark.parametrize("pattern", LEGIT)
def test_legitimate_filters_still_compile(pattern):
    compile_safe_regex(pattern)


@pytest.mark.parametrize("pattern", UNSAFE)
def test_polynomial_and_unsafe_patterns_refused(pattern):
    with pytest.raises(UnsafeRegex):
        compile_safe_regex(pattern)


def test_filters_still_match():
    scope = CrawlScope.build(["https://www.example.com/"], include_patterns=[r"/blog/.*\.html$"],
                             exclude_patterns=[r"/private/"])
    assert scope.allows("https://www.example.com/blog/a/b.html")
    assert not scope.allows("https://www.example.com/blog/private/b.html")
    assert not scope.allows("https://www.example.com/shop/")


def test_safe_search_caps_subject():
    rx = compile_safe_regex(r"x$")
    assert safe_search(rx, "a" * 10 + "x")
    assert not safe_search(rx, "a" * (MAX_URL_LENGTH + 5) + "x")


def _random_pattern(r):
    atoms = ["a", "b", ".", r"\d", r"\w", "[a-z]", "[^/]", "x", "/", r"\.", "(?:ab)", "(?:a|b)", "-", "[0-9]"]
    quants = ["", "", "*", "+", "?", "{2}", "{1,3}", "*?", "+?", "{0,20}"]
    return "".join(r.choice(atoms) + r.choice(quants) for _ in range(r.randint(1, 7))) + r.choice(["", "$", "x"])


def test_every_accepted_random_pattern_is_fast_at_url_length():
    """Accepted patterns must stay fast on adversarial subjects as long as a URL can be."""
    r = random.Random(2121)
    slow, accepted = [], 0
    subjects = ["a" * MAX_URL_LENGTH, "1" * MAX_URL_LENGTH, "ab" * (MAX_URL_LENGTH // 2), "/" * MAX_URL_LENGTH,
                "a1/" * (MAX_URL_LENGTH // 3)]
    for _ in range(400):
        pat = _random_pattern(r)
        try:
            rx = compile_safe_regex(pat)
        except UnsafeRegex:
            continue
        accepted += 1
        for subj in subjects:
            t = time.perf_counter()
            safe_search(rx, subj)
            if time.perf_counter() - t > 0.25:
                slow.append((pat, subj[:3]))
    assert accepted > 100
    assert not slow, slow


# ------------------------------------------------------------------------ canonicalize --
def test_canonicalize_with_base_raises_invalid_url_only():
    with pytest.raises(InvalidUrl):
        canonicalize("https://[2001:db8:x:1]/", base="https://example.com/")
    with pytest.raises(InvalidUrl):
        canonicalize("//[::1", base="https://example.com/")
    assert try_canonicalize("https://[2001:db8:x:1]/", base="https://example.com/") is None
    assert canonicalize("../b", base="https://example.com/a/c") == "https://example.com/b"


# ------------------------------------------------------------------------------ robots --
def test_robots_can_fetch_malformed_url():
    from webcheck_pro.crawler.robots import RobotsRules
    rules = RobotsRules.parse("User-agent: *\nDisallow: /x\n")
    assert rules.can_fetch("ua", "http://[::1/x") is False
    assert rules.can_fetch("ua", "http://e/y") is True


# ---------------------------------------------------------------------------- sitemaps --
@pytest.mark.parametrize("decl", [b'encoding="x-bogus"', b'encoding="utf-32"'])
def test_sitemap_bad_encoding(decl):
    from webcheck_pro.crawler.sitemaps import parse_sitemap
    sm = parse_sitemap(b'<?xml version="1.0" ' + decl + b'?><urlset><url><loc>http://e/</loc></url></urlset>')
    assert any("parse error" in p for p in sm.problems)


# ----------------------------------------------------------------------------- txt_join --
@pytest.mark.parametrize("raw,joined", [
    ('"v=spf1 " "-all"', "v=spf1 -all"),
    ("v=spf1 -all", "v=spf1 -all"),
    ('"a\\"b" "c"', 'a"bc'),
    ('"\\065\\066"', "AB"),
    ('"a" "unterminated', "a"),
    ('"', '"'),
])
def test_txt_join_semantics(raw, joined):
    from webcheck_pro.modules.security.email_security import txt_join
    assert txt_join(raw) == joined


def test_txt_join_hostile_is_fast():
    from webcheck_pro.modules.security.email_security import txt_join
    t = time.perf_counter()
    for unit in ('"\\', '"', '\\', '""\\'):
        txt_join(unit * 40_000)
    assert time.perf_counter() - t < 1.0


# --------------------------------------------------------------------- non-ASCII digits --
def test_dns_parsers_ascii_digits_only():
    from webcheck_pro.modules.recon.dns_records import (
        parse_caa,
        parse_mx,
        parse_soa,
        unquote_txt,
    )
    assert parse_mx(["² mx.example.com.", "10 mx2.example.com."]) == [{"priority": 10, "host": "mx2.example.com"}]
    soa = parse_soa("ns. host. ² 1 2 3 4")
    assert soa["serial"] == "²" and soa["refresh"] == 1
    assert unquote_txt('"a\\²²²b"')
    assert parse_caa(['① issue "ca.example"']) == []


# ------------------------------------------------------------------------------- X.509 --
def test_parse_x509_unknown_curve_degrades():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    from webcheck_pro.modules._util import parse_x509
    from webcheck_pro.modules.recon.ssl_certificate import assess_cert
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    der = cert.public_bytes(serialization.Encoding.DER)
    bogus = der.replace(bytes.fromhex("06082a8648ce3d030107"), bytes.fromhex("06082a8648ce3d03017f"), 1)
    info = parse_x509(bogus, now=now + dt.timedelta(days=1))
    assert info["common_name"] == "example.com"
    assert info["key_type"] == "unsupported (1.2.840.10045.2.1)" and info["key_size"] is None
    assess_cert(info, None)


# ------------------------------------------------------------------- same site via PSL --
def test_headers_util_uses_public_suffix_list():
    from webcheck_pro.modules.security import _headers_util as hu
    assert hu.registrable_domain("www.example.co.uk") == "example.co.uk"
    assert hu.registrable_domain("shop.example.com.au") == "example.com.au"
    assert hu.registrable_domain("a.b.example.co.jp") == "example.co.jp"
    assert hu.registrable_domain("x.city.kawasaki.jp") == "city.kawasaki.jp"     # PSL exception rule
    assert hu.registrable_domain("me.github.io") == "me.github.io"
    assert hu.registrable_domain("github.io") == "github.io"
    assert hu.registrable_domain("10.0.0.1") == "10.0.0.1"
    assert not hu.same_site("https://a.herokuapp.com/", "https://b.herokuapp.com/")
    assert not hu.same_site("https://a.pages.dev/", "https://b.pages.dev/")
    assert hu.same_site("https://cdn.example.org.uk/x.js", "https://www.example.org.uk/")
    assert not hu.same_site("https://evil.org.uk/x.js", "https://www.example.org.uk/")
    assert not hasattr(hu, "_TWO_LEVEL")


# ------------------------------------------------------------- page resources / mixed --
PAGE = """<html><head>
<link rel="icon" href="http://e.example/favicon.ico">
<link rel="shortcut icon" href="http://e.example/f2.ico">
<link rel="manifest" href="http://e.example/site.webmanifest">
<link rel="preload" as="font" href="http://e.example/f.woff2">
<link rel="preload" as="image" href="http://e.example/hero.jpg" imagesrcset="http://e.example/h1.jpg 1x, http://e.example/h2.jpg 2x">
<link rel="stylesheet" href="https://e.example/s.css">
</head><body>
<img src="https://e.example/a.png" srcset="http://e.example/a-480.png 480w, http://e.example/a,800.png 800w,
 data:image/png;base64,AAAA 1x">
<picture><source srcset="http://e.example/p.webp" type="image/webp"></picture>
<video src="https://e.example/v.mp4" poster="http://e.example/poster.jpg"></video>
<form><input type="image" src="http://e.example/go.png"><input type="text"></form>
</body></html>"""


def test_srcset_urls():
    from webcheck_pro.modules.security._common import srcset_urls
    assert srcset_urls("a.png 1x, b.png 2x") == ["a.png", "b.png"]
    assert srcset_urls("a.png,b.png") == ["a.png,b.png"]          # a comma inside a URL is part of it
    assert srcset_urls("a.png, b.png") == ["a.png", "b.png"]
    assert srcset_urls("a.png 100w,b.png 200w") == ["a.png", "b.png"]
    assert srcset_urls("") == []
    assert len(srcset_urls("x.png 1x, " * 5000)) == 32


def test_page_resources_cover_srcset_icons_manifest_poster_input_image():
    from webcheck_pro.modules.security._common import page_resources, parse_html
    res = page_resources(parse_html(PAGE), "https://e.example/")
    by_url = {x["url"]: x["kind"] for x in res}
    assert by_url["http://e.example/favicon.ico"] == "icon"
    assert by_url["http://e.example/f2.ico"] == "icon"
    assert by_url["http://e.example/site.webmanifest"] == "manifest"
    assert by_url["http://e.example/f.woff2"] == "preload"
    assert by_url["http://e.example/hero.jpg"] == "img"
    assert by_url["http://e.example/h2.jpg"] == "srcset"
    assert by_url["http://e.example/a-480.png"] == "srcset"
    assert by_url["http://e.example/a,800.png"] == "srcset"
    assert by_url["http://e.example/p.webp"] == "srcset"
    assert by_url["http://e.example/poster.jpg"] == "poster"
    assert by_url["http://e.example/go.png"] == "input-image"
    assert not any(u.startswith("data:") for u in by_url)


def test_mixed_content_classifies_new_resources():
    from webcheck_pro.modules.security._common import parse_html
    from webcheck_pro.modules.security.mixed_content_sri import analyze_page
    a = analyze_page(parse_html(PAGE), "https://e.example/")
    active = {x["url"] for x in a["active"]}
    passive = {x["url"] for x in a["passive"]}
    assert {"http://e.example/site.webmanifest", "http://e.example/f.woff2", "http://e.example/a-480.png",
            "http://e.example/p.webp"} <= active
    assert {"http://e.example/favicon.ico", "http://e.example/poster.jpg", "http://e.example/go.png",
            "http://e.example/hero.jpg"} <= passive


# -------------------------------------------------------------------------- cors_probe --
class _FakeCtx:
    class target:
        url = "https://e.example/"

    def __init__(self):
        self.cache, self.calls = {}, []

    def memo(self, key, factory):
        if key not in self.cache:
            self.cache[key] = factory()
        return self.cache[key]


def test_cors_probe_memo_keyed_by_url_and_origin(monkeypatch):
    from webcheck_pro.modules.security import _common
    ctx = _FakeCtx()

    def fake(c, method, url, **kw):
        c.calls.append((url, kw["headers"]["Origin"]))
        return (url, kw["headers"]["Origin"])
    monkeypatch.setattr(_common, "safe_request", fake)
    assert _common.cors_probe(ctx, "https://o.example") == ("https://e.example/", "https://o.example")
    assert _common.cors_probe(ctx, "https://o.example", "https://e.example/api") == \
        ("https://e.example/api", "https://o.example")
    _common.cors_probe(ctx, "https://o.example")
    _common.cors_probe(ctx, "https://p.example")
    assert ctx.calls == [("https://e.example/", "https://o.example"), ("https://e.example/api", "https://o.example"),
                         ("https://e.example/", "https://p.example")]

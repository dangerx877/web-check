"""Pure unit tests: canonicalisation, regex safety, robots parsing, sitemap parsing, simhash, extraction."""

from __future__ import annotations

import gzip
import time
import urllib.robotparser
from pathlib import Path

import pytest

from webcheck_pro.crawler.config import CrawlConfig, CrawlConfigError
from webcheck_pro.crawler.dedupe import (content_hash, from_signed64, group_pairs, hamming, near_duplicate_pairs,
                                         simhash, to_signed64)
from webcheck_pro.crawler.extract import extract_page
from webcheck_pro.crawler.fetcher import HostPacer, classify_exception
from webcheck_pro.crawler.robots import RobotsRules, parse_robots_directives, product_token
from webcheck_pro.crawler.sitemaps import SitemapError, gunzip_bounded, parse_sitemap, valid_w3c_datetime
from webcheck_pro.crawler.urls import (CrawlScope, InvalidUrl, UnsafeRegex, canonicalize, compile_safe_regex,
                                       remove_dot_segments, try_canonicalize)

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "crawler"
UA = "WebCheckPro/3.0 (+https://example.org/contact)"


# ------------------------------------------------------------------ urls --
@pytest.mark.parametrize("raw,expected", [
    ("HTTP://Example.COM:80/a/./b/../c?b=2&a=1#frag", "http://example.com/a/c?a=1&b=2"),
    ("https://example.com:443", "https://example.com/"),
    ("https://example.com:8443/x", "https://example.com:8443/x"),
    ("https://user:pw@example.com/p", "https://example.com/p"),
    ("https://bücher.de/%7euser/%2f", "https://xn--bcher-kva.de/~user/%2F"),
    ("http://example.com/p?utm_source=x&fbclid=1&gclid=2&id=5", "http://example.com/p?id=5"),
    ("http://example.com/a b", "http://example.com/a%20b"),
    ("http://example.com./", "http://example.com/"),
    ("http://[::1]:8080/a", "http://[::1]:8080/a"),
])
def test_canonicalize(raw, expected):
    assert canonicalize(raw) == expected


def test_canonicalize_relative_and_invalid():
    assert canonicalize("../x?y=1", "https://a.example/b/c/d") == "https://a.example/b/x?y=1"
    for bad in ("mailto:a@b.c", "javascript:alert(1)", "ftp://x", "", "http://", "http://exa mple.com/"):
        assert try_canonicalize(bad) is None
    with pytest.raises(InvalidUrl):
        canonicalize("http://example.com/" + "a" * 5000)
    assert canonicalize("http://e.com/?b=1&a=2", sort_query=False) == "http://e.com/?b=1&a=2"
    assert canonicalize("http://e.com/?b=1", drop_query=True) == "http://e.com/"
    assert canonicalize("http://e.com/?utm_x=1&ref=2", extra_tracking=["ref"]) == "http://e.com/"


def test_remove_dot_segments():
    assert remove_dot_segments("/a/b/c/./../../g") == "/a/g"
    assert remove_dot_segments("/../a") == "/a"


@pytest.mark.parametrize("pat", [r"(a+)+$", r"(a|aa)*", r"(\w+)\1", r"(?:x*)*y", r"(.*a){12}", "a" * 400])
def test_unsafe_regex_rejected(pat):
    with pytest.raises(UnsafeRegex):
        compile_safe_regex(pat)


def test_safe_regex_and_scope():
    assert compile_safe_regex(r"^https?://[^/]+/blog/.*").search("https://x/blog/1")
    sc = CrawlScope.build(["https://www.acme.example/"], ["docs.other.example"], include_subdomains=True,
                          exclude_patterns=[r"/private/"])
    assert sc.allows("https://acme.example/x") and sc.allows("https://shop.acme.example/")
    assert sc.allows("https://docs.other.example/a") and not sc.allows("https://evil.example/")
    assert not sc.allows("https://acme.example/private/a")
    assert not CrawlScope.build(["https://acme.example/"], include_subdomains=False).allows("https://a.acme.example/")


def test_config_validation():
    with pytest.raises(CrawlConfigError) as ei:
        CrawlConfig(seeds=["https://a.example"], respect_robots=False).validate()
    assert "authorized_owner" in str(ei.value)
    with pytest.raises(CrawlConfigError) as ei:
        CrawlConfig(seeds=["https://a.example"], max_depth=999, rate=0, include_patterns=["(a+)+"]).validate()
    assert len(ei.value.problems) == 3
    with pytest.raises(CrawlConfigError):
        CrawlConfig.from_dict({"seeds": ["x.example"], "login_password": "x"})
    c = CrawlConfig(seeds=["acme.example/path?utm_source=1"]).validate()
    assert c.seeds == ["https://acme.example/path"]
    assert CrawlConfig.from_dict(c.to_dict()) == c


# ---------------------------------------------------------------- robots --
def test_robots_fixture_rfc9309():
    r = RobotsRules.parse((FIX / "robots_google_style.txt").read_bytes())
    assert r.sitemaps == ["https://www.example.com/sitemap.xml", "https://www.example.com/news-sitemap.xml"]
    # our own group applies (not "*")
    assert not r.can_fetch(UA, "https://www.example.com/no-wcp/x")
    assert r.can_fetch(UA, "https://www.example.com/no-wcp/public/y")          # longest match: allow
    assert r.can_fetch(UA, "https://www.example.com/search")                    # "*" rules don't apply to us
    assert r.crawl_delay(UA) == 5.0                                             # Request-rate 1/5s
    other = "SomeCrawler/1.0"
    assert not r.can_fetch(other, "https://www.example.com/search?q=1")
    assert r.can_fetch(other, "https://www.example.com/search/about")
    assert not r.can_fetch(other, "https://www.example.com/data.json")
    assert r.can_fetch(other, "https://www.example.com/data.json?x=1")         # $ anchors the end
    assert not r.can_fetch(other, "https://www.example.com/tmp/a/b/cache/z")
    assert r.crawl_delay(other) == 2.0
    assert not r.can_fetch("OtherBot2/2", "https://www.example.com/")
    assert r.can_fetch(other, "https://www.example.com/robots.txt")


def test_robots_agrees_with_stdlib_on_simple_rules():
    txt = "User-agent: *\nDisallow: /private/\nDisallow: /tmp\nCrawl-delay: 3\n"
    mine = RobotsRules.parse(txt)
    std = urllib.robotparser.RobotFileParser()
    std.parse(txt.splitlines())
    for path in ("/", "/private/x", "/private", "/tmp", "/tmpfile", "/public/tmp"):
        url = "https://e.example" + path
        assert mine.can_fetch(UA, url) == std.can_fetch(UA, url), path
    assert mine.crawl_delay(UA) == float(std.crawl_delay(UA))


def test_robots_modes_and_pathological_patterns():
    assert RobotsRules.allow_all(404).can_fetch(UA, "https://e/x")
    assert not RobotsRules.disallow_all(503).can_fetch(UA, "https://e/x")
    evil = "User-agent: *\nDisallow: /" + "*a" * 400 + "b\n"
    r = RobotsRules.parse(evil)
    t = time.perf_counter()
    assert r.can_fetch(UA, "https://e/" + "a" * 2000)
    assert time.perf_counter() - t < 2.0
    assert product_token(UA) == "webcheckpro"


def test_robots_directives():
    assert parse_robots_directives(["noindex, nofollow"]) == {"noindex": True, "nofollow": True,
                                                               "noarchive": False, "nosnippet": False}
    assert parse_robots_directives(["none"])["nofollow"]
    assert not parse_robots_directives(["googlebot: noindex"], UA)["noindex"]
    assert parse_robots_directives(["webcheckpro: noindex"], UA)["noindex"]
    assert not parse_robots_directives(["index, follow"])["noindex"]


# -------------------------------------------------------------- sitemaps --
def test_sitemap_index_fixture():
    sm = parse_sitemap((FIX / "sitemap_index.xml").read_bytes(), "http://www.example.com/sitemap_index.xml")
    assert sm.kind == "index" and [e.loc for e in sm.sitemaps] == [
        "http://www.example.com/sitemap1.xml.gz", "http://www.example.com/sitemap2.xml.gz"]
    assert all(e.valid for e in sm.sitemaps)


def test_sitemap_urlset_fixture_gzip_and_validation():
    raw = (FIX / "sitemap_urlset.xml").read_bytes()
    for data in (raw, gzip.compress(raw)):
        sm = parse_sitemap(data)
        assert sm.kind == "urlset" and sm.compressed == (data is not raw)
        assert len(sm.entries) == 6
        good = [e for e in sm.entries if e.valid]
        assert len(good) == 4
        assert good[1].loc == "http://www.example.com/catalog?item=12&desc=vacation_hawaii"
        assert good[0].priority == 0.8 and good[0].changefreq == "monthly"
        bad = sm.entries[4]
        assert len(bad.problems) == 4
        assert sm.entries[5].problems == ["missing <loc>"]


def test_sitemap_hostile_inputs():
    bomb = gzip.compress(b"<" + b"a" * 10_000_000)
    with pytest.raises(SitemapError):
        gunzip_bounded(bomb, 1_000_000)
    assert parse_sitemap(bomb, max_bytes=1_000_000).kind == "invalid"
    xxe = (b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
           b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>&e;</loc></url></urlset>')
    sm = parse_sitemap(xxe)
    assert sm.kind == "invalid" and "DTD" in sm.problems[0]
    padded = b'<?xml version="1.0"?>' + b"<!-- pad -->" * 20_000 + xxe[21:]
    assert parse_sitemap(padded).kind == "invalid"
    assert parse_sitemap(b"<html><body>hi</body></html>").kind == "invalid"
    txt = parse_sitemap(b"https://a.example/1\r\nhttps://a.example/2\n\n")
    assert txt.kind == "text" and [e.loc for e in txt.entries] == ["https://a.example/1", "https://a.example/2"]
    many = b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + b"<url><loc>http://a.example/</loc></url>" * 30 + b"</urlset>"
    sm = parse_sitemap(many, max_entries=10)
    assert len(sm.entries) == 10 and sm.truncated
    broken = parse_sitemap(b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>http://a.example/</loc></url><url>')
    assert len(broken.entries) == 1 and broken.problems


def test_w3c_dates():
    for ok in ("2005", "2005-01", "2005-01-01", "2004-10-01T18:23:17+00:00", "2004-10-01T18:23Z"):
        assert valid_w3c_datetime(ok), ok
    for bad in ("2005-13-01", "2005-02-30", "yesterday", "01/02/2005"):
        assert not valid_w3c_datetime(bad), bad


# ------------------------------------------------------------- dedupe --
def test_simhash_properties():
    base = " ".join(f"word{i} common text block" for i in range(120))
    near = base.replace("word50 ", "changed50 ")
    other = " ".join(f"different{i} unrelated content" for i in range(120))
    assert hamming(simhash(base), simhash(base)) == 0
    assert hamming(simhash(base), simhash(near)) <= 3
    assert hamming(simhash(base), simhash(other)) > 10
    assert content_hash("Hello,  World") == content_hash("hello world")
    for v in (0, 1, (1 << 64) - 1, 1 << 63):
        assert from_signed64(to_signed64(v)) == v
        assert -(1 << 63) <= to_signed64(v) < (1 << 63)


def test_near_duplicate_banding_matches_bruteforce():
    import random
    rnd = random.Random(7)
    items = []
    for i in range(300):
        h = rnd.getrandbits(64)
        items.append((f"u{i}", h))
        if i % 10 == 0:   # plant near duplicates
            flip = h
            for b in rnd.sample(range(64), rnd.randint(0, 3)):
                flip ^= 1 << b
            items.append((f"n{i}", flip))
    got = {(a, b) for a, b, _ in near_duplicate_pairs(items, 3)}
    brute = {(min(a[0], b[0]), max(a[0], b[0])) for i, a in enumerate(items) for b in items[i + 1:]
             if hamming(a[1], b[1]) <= 3}
    assert {(min(a, b), max(a, b)) for a, b in got} == brute
    assert len(group_pairs([("a", "b", 1), ("b", "c", 2), ("x", "y", 0)])) == 2


# ------------------------------------------------------------- extract --
def test_extract_page_everything():
    html = """<!doctype html><html lang="de"><head><title> Hallo  Welt </title>
    <meta name="description" content="Beschreibung"><meta name="robots" content="noindex">
    <meta property="og:title" content="OG"><meta name="twitter:card" content="summary">
    <link rel="canonical" href="/kanon"><link rel="alternate" hreflang="en" href="/en/">
    <link rel="stylesheet" href="/s.css"><script src="/a.js"></script>
    <script type="application/ld+json">{"@context":"https://schema.org","@type":["Organization","Thing"],"name":"A"}</script>
    <script type="application/ld+json">[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]</script>
    </head><body><nav><a href="/menu">Menu</a></nav><div class="cookie-banner">Cookies!</div>
    <main><h1>Titel</h1><h2>Unter</h2><p>Haupttext hier mit Inhalt.</p>
    <div itemscope itemtype="https://schema.org/Person"><span itemprop="name">Erika</span>
      <time itemprop="birthDate" datetime="1970-01-01">1. Jan</time></div>
    <div vocab="https://schema.org/" typeof="Event"><span property="name">Fest</span></div>
    <img src="/a.png"><img src="/b.png" alt=""><a href="/x" rel="nofollow ugc">X</a>
    <iframe src="https://video.example/e"></iframe></main><footer>Impressum</footer></body></html>"""
    p = extract_page(html, "webcheckpro")
    assert p.title == "Hallo Welt" and p.lang == "de" and p.meta_description == "Beschreibung"
    assert p.meta_robots == "noindex" and p.canonical == "/kanon"
    assert p.hreflang == [{"hreflang": "en", "href": "/en/"}]
    assert [h["text"] for h in p.headings] == ["Titel", "Unter"]
    assert p.opengraph == {"og:title": "OG"} and p.twitter == {"twitter:card": "summary"}
    assert p.jsonld[0]["name"] == "A" and len(p.jsonld_errors) == 1
    assert p.microdata[0]["properties"] == {"name": "Erika", "birthDate": "1970-01-01"}
    assert p.rdfa[0]["type"] == ["https://schema.org/Event"]
    assert set(p.structured_types()) == {"Organization", "Thing", "Person", "Event"}
    assert [i["has_alt"] for i in p.images] == [False, True]
    kinds = {(l.kind, l.url) for l in p.links}
    assert {("css", "/s.css"), ("script", "/a.js"), ("a", "/menu"), ("img", "/a.png"),
            ("iframe", "https://video.example/e"), ("canonical", "/kanon")} <= kinds
    assert [l for l in p.links if l.url == "/x"][0].nofollow
    assert "Haupttext" in p.main_text and "Menu" not in p.main_text and "Impressum" not in p.main_text
    assert "Cookies" not in p.main_text and "Menu" in p.text


def test_extract_is_bounded_on_hostile_markup():
    html = "<div>" * 100_000 + "x" + "<a href='/l'>" * 20_000
    t = time.perf_counter()
    p = extract_page(html)
    assert time.perf_counter() - t < 20
    assert len(p.links) <= 5000


def test_classify_and_pacer():
    from webcheck_pro.platform.http import DeadlineExceeded, ScopeError, TransportError
    assert classify_exception(ScopeError("x")) == "scope_blocked"
    assert classify_exception(DeadlineExceeded("x")) == "timeout"
    assert classify_exception(TransportError("ConnectError: [Errno -2] Name or service not known")) == "dns_error"
    assert classify_exception(TransportError("ConnectError: [Errno 111] Connection refused")) == "connection_error"
    assert classify_exception(TransportError("ReadTimeout: timed out")) == "timeout"
    pacer = HostPacer(0.1)
    t = time.monotonic()
    for _ in range(4):
        assert pacer.wait("h")
    assert time.monotonic() - t >= 0.28
    pacer.cancel.set()
    pacer.set_interval("h", 30)
    t = time.monotonic()
    pacer.wait("h")
    pacer.wait("h")
    assert time.monotonic() - t < 1

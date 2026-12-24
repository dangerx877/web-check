"""Unit tests for the crawler deep-dive fixes (docs/improvements/11-crawler.md): RFC 9309 robots.txt,
URL canonicalisation, sitemaps (image/hreflang/RSS/Atom), charset + MIME sniffing, traps, pacing."""

from __future__ import annotations

import gzip
import time

import pytest

from webcheck_pro.crawler.config import CrawlConfig, CrawlConfigError
from webcheck_pro.crawler.dedupe import hamming, simhash
from webcheck_pro.crawler.engine import (
    decode_body,
    detect_encoding,
    meta_refresh_target,
    sniff_html,
)
from webcheck_pro.crawler.fetcher import HostPacer, classify_status, parse_retry_after
from webcheck_pro.crawler.robots import RobotsRules, _wildcard_match
from webcheck_pro.crawler.sitemaps import parse_sitemap
from webcheck_pro.crawler.urls import canonicalize, trap_reason, url_template

UA = "WebCheckPro/3.0 (+https://example.invalid/bot)"


# ------------------------------------------------------------------ robots.txt --
def test_user_agent_line_reduced_to_product_token():
    r = RobotsRules.parse("User-agent: WebCheckPro/3.0\nDisallow: /a\n\nUser-agent: *\nDisallow: /\n")
    assert r.can_fetch(UA, "https://x.test/b")          # our group (versioned UA line) applies, not "*"
    assert not r.can_fetch(UA, "https://x.test/a")
    assert not r.can_fetch("Other/1", "https://x.test/b")


def test_directive_typos_and_missing_colon_accepted():
    r = RobotsRules.parse("useragent: *\ndissallow: /x\nDisallow /y\nuser agent: foo\nAllow: /\n")
    assert not r.can_fetch(UA, "https://x.test/x")
    assert not r.can_fetch(UA, "https://x.test/y")


def test_crawl_delay_between_agent_lines_does_not_split_group():
    # Google merges both agents into one group; only allow/disallow end the user-agent list
    r = RobotsRules.parse("User-agent: a\nCrawl-delay: 4\nUser-agent: webcheckpro\nDisallow: /p\n")
    assert not r.can_fetch(UA, "https://x.test/p")
    assert r.crawl_delay(UA) == 4.0


def test_percent_encoded_unreserved_characters_match_literal():
    # RFC 9309 §2.2.2 table: /foo/bar/%62%61%7A matches /foo/bar/baz
    r = RobotsRules.parse("User-agent: *\nDisallow: /foo/bar/%62%61%7A\nDisallow: /%7euser\n")
    assert not r.can_fetch(UA, "https://x.test/foo/bar/baz")
    assert not r.can_fetch(UA, "https://x.test/~user/x")
    # an encoded reserved character stays distinct from the literal one
    r2 = RobotsRules.parse("User-agent: *\nDisallow: /a%2Fb\n")
    assert r2.can_fetch(UA, "https://x.test/a/b")
    assert not r2.can_fetch(UA, "https://x.test/a%2fb")


def test_longest_match_and_allow_wins_tie():
    r = RobotsRules.parse("User-agent: *\nDisallow: /page\nAllow: /page\nDisallow: /a/b\nAllow: /a\n"
                          "Allow: /$\nDisallow: /\n")
    assert r.can_fetch(UA, "https://x.test/page")       # equal length: allow
    assert not r.can_fetch(UA, "https://x.test/a/b/c")  # longer disallow wins
    assert r.can_fetch(UA, "https://x.test/a/c")
    assert r.can_fetch(UA, "https://x.test/")           # "/$" (2 chars) beats "/" (1 char)
    assert not r.can_fetch(UA, "https://x.test/other")


@pytest.mark.parametrize("pat,path,ok", [
    ("/fish*", "/fish.html", True), ("/fish*", "/Fish", False), ("/*.php", "/x/y.php?a", True),
    ("/*.php$", "/x/y.php?a", False), ("/*.php$", "/x/y.php", True), ("/fish*.php", "/fishheads/c.php", True),
    ("/a*b*c", "/aXbYc", True), ("/a*b*c", "/aXcYb", False), ("/a*b$", "/ab", True), ("/a*b$", "/abab", True),
    ("/a*ba$", "/aba", True), ("/a**b", "/ab", True), ("*", "/anything", True), ("/x$", "/x", True),
    ("/x$", "/xy", False),
])
def test_wildcard_match_semantics(pat, path, ok):
    assert _wildcard_match(pat, path) is ok


def test_wildcard_matcher_is_fast_on_hostile_patterns():
    pat = "/" + "*a" * 400 + "b"
    path = "/" + "a" * 2000
    t = time.perf_counter()
    for _ in range(200):
        assert not _wildcard_match(pat, path)
    assert time.perf_counter() - t < 2.0


def test_hostile_robots_file_matches_quickly():
    body = "User-agent: *\n" + "".join(f"Disallow: /*a*a*a*a*a*{i}b$\n" for i in range(5000))
    r = RobotsRules.parse(body)
    t = time.perf_counter()
    assert r.can_fetch(UA, "https://x.test/" + "a" * 1500)
    assert time.perf_counter() - t < 2.0


# ------------------------------------------------------------------- canonical URLs --
def test_query_plus_and_encoded_plus_stay_distinct():
    # was: %2B (literal plus) silently became + (space) -> a different resource was requested
    assert canonicalize("http://a.test/s?q=a%2Bb") == "http://a.test/s?q=a%2Bb"
    assert canonicalize("http://a.test/s?q=a+b") == "http://a.test/s?q=a+b"
    assert canonicalize("http://a.test/s?q=a%2bb") == "http://a.test/s?q=a%2Bb"


def test_query_shape_preserved():
    assert canonicalize("http://a.test/?flag&b=") == "http://a.test/?b=&flag"
    assert canonicalize("http://a.test/?x=a=b") == "http://a.test/?x=a=b"
    assert canonicalize("http://a.test/?q=%7e%41") == "http://a.test/?q=~A"
    assert canonicalize("http://a.test/?b=2&a=1&a=0", sort_query=False) == "http://a.test/?b=2&a=1&a=0"


def test_session_ids_stripped():
    assert canonicalize("http://a.test/p;jsessionid=0AB12?x=1") == "http://a.test/p?x=1"
    assert canonicalize("http://a.test/p?PHPSESSID=abc&x=1") == "http://a.test/p?x=1"
    assert canonicalize("http://a.test/p?ASPSESSIONIDQSTCADBR=GLKLDJDCMKKF&x=1") == "http://a.test/p?x=1"
    sid = "0123456789abcdef0123456789ABCDEF"
    assert canonicalize(f"http://a.test/p?sid={sid}") == "http://a.test/p"
    assert canonicalize("http://a.test/p?sid=42") == "http://a.test/p?sid=42"     # not session-like
    assert canonicalize("http://a.test/p;jsessionid=1", strip_tracking=False) == "http://a.test/p;jsessionid=1"


def test_backslashes_and_idn():
    assert canonicalize("http://a.test\\b\\c?q=\\") == "http://a.test/b/c?q=%5C"
    assert canonicalize("..\\x", "http://a.test/a/b/c") == "http://a.test/a/x"
    assert canonicalize("https://faß.de/") == "https://xn--fa-hia.de/"            # UTS-46 non-transitional
    assert canonicalize("HTTP://A.TEST:80/a/./b/../c#frag") == "http://a.test/a/c"
    assert canonicalize("https://a.test:443") == "https://a.test/"


def test_too_many_query_params_rejected():
    from webcheck_pro.crawler.urls import try_canonicalize
    assert try_canonicalize("http://a.test/?" + "&".join(f"k{i}=1" for i in range(600))) is None


# ---------------------------------------------------------------------- crawl traps --
def test_trap_reason_and_template():
    assert trap_reason("http://a.test/a/b/a/b/a/b/")
    assert trap_reason("http://a.test/" + "/".join(str(i) for i in range(25)))
    assert trap_reason("http://a.test/?" + "&".join(f"f{i}=1" for i in range(30)))
    assert trap_reason("http://a.test/blog/2024/01/01/post") == ""
    assert trap_reason("http://a.test/a/a/a/a", max_segment_repeats=0) == ""
    assert url_template("http://a.test/cal?y=2031&m=4") == url_template("http://a.test/cal?m=5&y=2032")
    assert url_template("http://a.test/p/1") != url_template("http://a.test/q/1")


def test_config_validates_trap_options():
    cfg = CrawlConfig(seeds=["https://a.test/"], max_urls_per_template=-1)
    with pytest.raises(CrawlConfigError):
        cfg.validate()
    assert CrawlConfig(seeds=["https://a.test/"]).validate().auto_throttle is True


# ------------------------------------------------------------------------- sitemaps --
SM = b"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:image="http://www.google.com/schemas/sitemap-image/1.1"
        xmlns:video="http://www.google.com/schemas/sitemap-video/1.1"
        xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <url>
    <loc>https://a.test/p</loc>
    <image:image><image:loc>https://cdn.test/x.jpg</image:loc></image:image>
    <xhtml:link rel="alternate" hreflang="de" href="https://a.test/de/p"/>
    <xhtml:link rel="alternate" hreflang="x-default" href="https://a.test/p"/>
    <xhtml:link rel="alternate" hreflang="english" href="https://a.test/en/p"/>
  </url>
  <url>
    <video:video><video:content_loc>https://cdn.test/v.mp4</video:content_loc>
      <video:player_loc>https://cdn.test/player</video:player_loc></video:video>
    <loc>https://a.test/q</loc>
  </url>
  <url><image:image><image:loc>https://cdn.test/only-image.jpg</image:loc></image:image></url>
</urlset>"""


def test_image_and_video_extension_locs_do_not_replace_page_url():
    sm = parse_sitemap(SM)
    assert sm.kind == "urlset"
    assert [e.loc for e in sm.entries] == ["https://a.test/p", "https://a.test/q", ""]
    assert sm.entries[2].problems == ["missing <loc>"]


def test_hreflang_alternates_parsed_and_validated():
    e = parse_sitemap(SM).entries[0]
    assert e.alternates == [{"hreflang": "de", "href": "https://a.test/de/p"},
                            {"hreflang": "x-default", "href": "https://a.test/p"}]
    assert any("english" in w for w in e.warnings) and e.valid


def test_gzipped_sitemap_with_extensions():
    sm = parse_sitemap(gzip.compress(SM))
    assert sm.compressed and [e.loc for e in sm.entries][:2] == ["https://a.test/p", "https://a.test/q"]


def test_rss_and_atom_feeds_accepted_as_sitemaps():
    rss = (b'<?xml version="1.0"?><rss version="2.0"><channel><title>t</title><link>https://a.test/</link>'
           b"<item><title>One</title><link>https://a.test/1</link><pubDate>Mon, 01 Jan 2024 00:00:00 GMT"
           b"</pubDate></item><item><link>https://a.test/2</link></item></channel></rss>")
    sm = parse_sitemap(rss)
    assert sm.kind == "rss" and [e.loc for e in sm.entries] == ["https://a.test/1", "https://a.test/2"]
    assert all(e.valid for e in sm.entries)
    atom = (b'<feed xmlns="http://www.w3.org/2005/Atom"><link href="https://a.test/"/><entry><title>x</title>'
            b'<link rel="edit" href="https://a.test/edit/1"/><link href="https://a.test/1"/>'
            b"<updated>2024-01-01T00:00:00Z</updated></entry></feed>")
    sm = parse_sitemap(atom)
    assert sm.kind == "atom" and sm.entries[0].loc == "https://a.test/1"
    assert sm.entries[0].lastmod == "2024-01-01T00:00:00Z"


def test_sitemap_index_ignores_nested_foreign_loc():
    idx = (b'<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:x="urn:x">'
           b"<sitemap><x:meta><x:loc>https://evil.test/</x:loc></x:meta><loc>https://a.test/s1.xml</loc>"
           b"</sitemap></sitemapindex>")
    sm = parse_sitemap(idx)
    assert sm.kind == "index" and [s.loc for s in sm.sitemaps] == ["https://a.test/s1.xml"]


def test_sitemap_dtd_still_refused():
    bad = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><urlset><url><loc>&a;</loc></url></urlset>'
    assert parse_sitemap(bad).kind == "invalid"


# ------------------------------------------------------------ charset / MIME sniffing --
def test_encoding_detection_order():
    assert detect_encoding(b"\xef\xbb\xbfhi", {"content-type": "text/html; charset=iso-8859-2"}) == ("utf-8", "bom")
    assert detect_encoding(b"\xff\xfeh\x00", {})[0] == "utf-16le"
    assert detect_encoding(b"x", {"content-type": "text/html; charset=ISO-8859-1"}) == ("cp1252", "http")
    assert detect_encoding(b'<meta charset="shift_jis">', {})[0] == "cp932"
    assert detect_encoding(b'<meta http-equiv="Content-Type" content="text/html; charset=windows-1251">',
                           {})[0] == "cp1251"
    assert detect_encoding(b'<meta charset="utf-16">', {})[0] == "utf-8"
    assert detect_encoding(b'<?xml version="1.0" encoding="ISO-8859-15"?><html>', {})[0] == "iso8859-15"
    assert detect_encoding("caf\u00e9".encode("utf-8"), {}) == ("utf-8", "default")
    assert detect_encoding(b"caf\xe9", {}) == ("cp1252", "fallback")
    assert detect_encoding(b"x", {"content-type": "text/html; charset=bogus-enc"})[1] == "default"


def test_decode_body_windows_1252_for_latin1_label():
    # 0x93/0x94 are curly quotes in windows-1252 (control characters in real ISO-8859-1)
    assert decode_body(b"\x93hi\x94", {"content-type": "text/html; charset=iso-8859-1"}) == "\u201chi\u201d"
    assert decode_body(b"\xef\xbb\xbfhello", {}) == "hello"


def test_sniff_html():
    assert sniff_html(b"  <!DOCTYPE html><html>")
    assert sniff_html(b"\xef\xbb\xbf<html lang=en>")
    assert sniff_html(b"<!-- c --><p>x")
    assert not sniff_html(b"%PDF-1.7")
    assert not sniff_html(b'{"a": "<html>"}')


@pytest.mark.parametrize("content,url", [
    ("0; url=/next", "/next"), ("5;URL='https://x.test/a'", "https://x.test/a"), ("3, /b", "/b"),
    ('0;url="c d"', "c d"), ("10", ""), ("url=/x", ""), ("", ""), (" 1.5 ; url = /y ", "/y"),
])
def test_meta_refresh_target(content, url):
    assert meta_refresh_target(content) == url


# ------------------------------------------------------------------ fetch politeness --
def test_classify_status_rate_limited_not_broken():
    from webcheck_pro.crawler.engine import BROKEN
    assert classify_status(429) == "rate_limited" and "rate_limited" not in BROKEN
    assert classify_status(404) == "http_4xx" and classify_status(503) == "http_5xx"
    assert classify_status(999) == "error"


def test_parse_retry_after():
    assert parse_retry_after("120") == 120.0
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT", now=1445412480.0 - 60) == 60.0
    assert parse_retry_after("Wed, 21 Oct 2015 07:28:00 -0000", now=1445412480.0) == 0.0
    assert parse_retry_after("soon") is None and parse_retry_after("") is None


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_pacer_auto_throttle_follows_latency_and_never_speeds_up_on_errors():
    clk = FakeClock()
    p = HostPacer(0.1, clock=clk, auto_throttle=True, max_delay=10)
    p.observe("h", 2.0, 200)
    assert p.interval("h") == pytest.approx(1.0)
    p.observe("h", 0.0, 500)                  # fast error must not lower the delay
    assert p.interval("h") == pytest.approx(1.0)
    p.observe("h", 0.0, 200)
    assert p.interval("h") == pytest.approx(0.5)
    p.observe("h", 100.0, 200)
    assert p.interval("h") == 10              # capped
    q = HostPacer(0.1, clock=clk)              # disabled: no change
    q.observe("h", 5.0, 200)
    assert q.interval("h") == 0.1


def test_pacer_backoff_honours_retry_after_with_cap():
    clk = FakeClock()
    p = HostPacer(1.0, clock=clk, max_delay=30)
    assert p.backoff("h", 12.0) == 12.0
    assert p._next["h"] == pytest.approx(clk.t + 12.0)
    assert p.interval("h") == 2.0             # slowed down for the rest of the crawl
    assert p.backoff("h", 3600.0) == 30       # hostile Retry-After capped
    assert p.backoffs["h"] == 2


# ---------------------------------------------------------------- dedupe sanity --
def test_simhash_small_edit_is_near():
    base = " ".join(f"word{i}" for i in range(300))
    assert hamming(simhash(base), simhash(base + " updated 2024")) <= 6
    assert hamming(simhash(base), simhash(" ".join(f"other{i}" for i in range(300)))) > 10


# --------------------------------------------------------------------- ReDoS growth --
def test_new_regexes_are_linear():
    from webcheck_pro.crawler import engine, urls
    for text in ("\n" * 200_000, " " * 200_000, "<meta " * 40_000, ";jsessionid=" * 20_000, "1" * 200_000):
        t = time.perf_counter()
        engine.detect_encoding(text.encode(), {"content-type": "text/html; charset=" + text[:400]})
        engine.sniff_html(text.encode())
        engine.meta_refresh_target(text)
        urls.trap_reason("http://a.test/" + text[:3000])
        urls.url_template("http://a.test/" + text[:3000])
        urls.try_canonicalize("http://a.test/p" + text[:1500])
        assert time.perf_counter() - t < 2.0

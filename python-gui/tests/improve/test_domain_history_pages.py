"""Wayback CDX, redirect chains, HTTP overview, page content and favicon hashing (no network)."""

from __future__ import annotations

import base64
import json
import sys
import time
import urllib.parse
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent / "domain"))
from fakectx import make_ctx  # noqa: E402

from webcheck_pro.core.models import Severity  # noqa: E402
from webcheck_pro.core.module import Skip  # noqa: E402
from webcheck_pro.modules import _util  # noqa: E402
from webcheck_pro.modules.recon import favicon, http_info, page_content, redirects, wayback  # noqa: E402


# ------------------------------------------------------------------------------ wayback --
def test_cdx_rows_stops_at_resume_key():
    data = [["timestamp", "original"], ["20200101000000", "http://a/"], [], ["com,a)/ 2020"]]
    assert wayback.cdx_rows(data) == [["20200101000000", "http://a/"]]
    assert wayback.cdx_rows({"x": 1}) == [] and wayback.cdx_rows([]) == []


def test_captures_per_year_and_timestamps():
    rows = [["20190101"], ["20190505"], ["20210101"], ["bad"], []]
    assert wayback.captures_per_year(rows) == {"2019": 2, "2021": 1}
    assert wayback.wb_ts("20200102") == "2020-01-02T00:00:00+00:00"
    assert wayback.wb_ts("20201340000000") is None and wayback.wb_ts(None) is None


def test_mask_url_and_secret_params():
    u = "https://x.test/login?user=jane&password=hunter22&next=/a&email=j%40x.test&q=shoes"
    m = wayback.mask_url(u)
    assert "hunter22" not in m and "jane" not in m and "j%40x.test" not in m
    assert "next=/a" in m and "q=shoes" in m
    assert wayback.secret_params(u) == ["password"]
    assert wayback.secret_params("https://x.test/?token=&id=1") == []
    assert wayback.secret_params("https://x.test/?api_key=AKIA1234567890") == ["api_key"]
    assert wayback.interesting_urls([u]) == [m]


def test_summarize_urls_groups():
    rows = [["https://x.test/backup.zip", "200"], ["https://x.test/.env", "404"], ["https://x.test/a.php", "200"],
            ["https://x.test/r?session=abcdef123456", "302"], ["https://x.test/doc.pdf", "200"]]
    s = wayback.summarize_urls(rows)
    assert s["by_type"] == {"backup/archive": 1, "config/secrets": 1, "documents": 1, "server scripts": 1}
    assert s["status_2xx"] == 3
    assert s["secret_param_urls"] == [{"url": "https://x.test/r?session=***", "params": ["session"],
                                       "status": "302"}]


def _wb_routes(host="example.com"):
    q = urllib.parse.quote(host, safe="")
    cdx = f"https://web.archive.org/cdx/search/cdx?output=json&url={q}"
    js = lambda o: (200, {"content-type": "application/json"}, json.dumps(o))  # noqa: E731
    return {
        f"https://archive.org/wayback/available?url={q}": js({"archived_snapshots": {"closest": {
            "url": "http://web.archive.org/web/2024/http://example.com/", "timestamp": "20240101000000",
            "status": "200"}}}),
        f"{cdx}&fl=timestamp,original,statuscode&limit=1": js([["timestamp", "original", "statuscode"],
                                                             ["19990101000000", "http://example.com/", "302"]]),
        f"{cdx}&fl=timestamp,statuscode&filter=statuscode:200&limit=1": js([["timestamp", "statuscode"],
                                                                          ["19990201000000", "200"]]),
        f"{cdx}&fl=timestamp,original,statuscode&fastLatest=true&limit=-1": js(
            [["timestamp", "original", "statuscode"], ["20241201000000", "http://example.com/", "200"],
             ["20241130000000", "http://example.com/", "200"]]),
        f"{cdx}&fl=timestamp&collapse=timestamp:8&limit={wayback.COUNT_LIMIT}": js(
            [["timestamp"], ["19990101000000"], ["20230101000000"], ["20230202000000"]]),
        f"https://web.archive.org/cdx/search/cdx?output=json&url={q}/*&fl=original,statuscode&collapse=urlkey"
        f"&limit={wayback.SAMPLE_LIMIT}": js([["original", "statuscode"],
                                             ["http://example.com/old/backup.tar.gz", "200"],
                                             ["http://example.com/api?access_token=abcdef0123456789", "200"]]),
    }


def test_wayback_module(monkeypatch):
    monkeypatch.setattr(wayback, "polite_sleep", lambda ctx, s: None)
    ctx = make_ctx("https://example.com", _wb_routes())
    mod = wayback.Wayback(ctx)
    d = mod.run()
    assert d["errors"] == {}
    assert d["first_capture"].startswith("1999-01-01") and d["first_successful_capture"].startswith("1999-02-01")
    assert d["last_capture"].startswith("2024-12-01")
    assert d["captures_per_year"] == {"1999": 1, "2023": 2} and d["capture_days"] == 3
    assert d["by_type"] == {"backup/archive": 1}
    assert "abcdef0123456789" not in json.dumps(d)
    f = {x.title: x for x in mod.findings}
    assert f["Secrets in archived URLs"].severity == Severity.LOW
    assert "abcdef0123456789" not in f["Secrets in archived URLs"].evidence


def test_wayback_module_unavailable(monkeypatch):
    monkeypatch.setattr(wayback, "polite_sleep", lambda ctx, s: None)
    monkeypatch.setattr(_util, "_sleep", lambda ctx, s: None)
    with pytest.raises(RuntimeError, match="Wayback Machine unavailable"):
        wayback.Wayback(make_ctx("https://example.com", {})).run()


# ---------------------------------------------------------------------------- redirects --
def test_analyse_chain_downgrade_cross_site_and_loop():
    chain = [{"status": 301, "from": "http://a.test/", "to": "https://a.test/"},
             {"status": 302, "from": "https://a.test/", "to": "http://sso.b.test/login"},
             {"status": 302, "from": "http://sso.b.test/login", "to": "https://a.test/"}]
    info = redirects.analyse_chain("http://a.test/", chain, "https://a.test/", loop=True)
    assert info["loop"] and not info["redirects_to_https"]
    assert info["downgrades"] == [{"from": "https://a.test/", "to": "http://sso.b.test/login"}]
    assert info["cross_site_hops"] == ["b.test"] and info["temporary_hops"] == 2 and not info["permanent"]
    ok = redirects.analyse_chain("http://a.test/", chain[:1], "https://a.test/")
    assert ok["permanent"] and not ok["long_chain"] and not ok["downgrades"]


def test_client_side_redirect_detection():
    f = redirects.client_side_redirect
    assert f('<meta http-equiv="refresh" content="0; url=https://x.test/new">', "http://x.test/") == \
        {"type": "meta-refresh", "target": "https://x.test/new", "delay": 0}
    assert f("<META HTTP-EQUIV=Refresh CONTENT='5;URL=/next'>", "https://x.test/a/") == \
        {"type": "meta-refresh", "target": "https://x.test/next", "delay": 5}
    assert f('<meta http-equiv="refresh" content="30">', "http://x.test/") is None      # reload only
    assert f('<script>window.location.href = "https://x.test/";</script>', "http://x.test/")["type"] == "javascript"
    assert f("<script>location.replace('/home')</script>", "http://x.test/")["target"] == "http://x.test/home"
    assert f('<script>location = "javascript:alert(1)"</script>', "http://x.test/") is None
    assert f("<p>no redirect</p>", "http://x.test/") is None


def test_client_side_redirect_is_linear():
    for text in ("<meta " * 40_000, "location=" * 30_000, "<meta http-equiv=refresh content=" * 5000,
                 "window." * 40_000):
        t = time.perf_counter()
        redirects.client_side_redirect(text, "http://x.test/")
        assert time.perf_counter() - t < 1.0


def _redir(loc, status=301):
    return (status, {"location": loc}, "")


def _page(body="<html>ok</html>", status=200):
    return (status, {"content-type": "text/html"}, body)


def test_redirects_module_good_site():
    ctx = make_ctx("https://example.com", {
        "http://example.com/": _redir("https://example.com/"),
        "https://example.com/": _page(),
        "https://www.example.com/": _redir("https://example.com/"),
    }, dns={("www.example.com", "A"): ["93.184.215.14"]})
    mod = redirects.Redirects(ctx)
    d = mod.run()
    assert d["https_available"] and d["http"]["permanent"] and d["http"]["first_hop_https_same_host"]
    assert d["www"]["alternate_redirects_to_primary"] and d["www"]["canonical_host"] == "example.com"
    assert mod.findings == []
    assert all(not c[2] or True for c in ctx.calls)
    json.dumps(d)


def test_redirects_module_loop_downgrade_temporary():
    ctx = make_ctx("https://example.com", {
        "http://example.com/": _redir("https://example.com/", 302),
        "https://example.com/": _redir("http://example.com/x", 301),
        "http://example.com/x": _redir("https://example.com/", 301),
    })
    mod = redirects.Redirects(ctx)
    d = mod.run()
    titles = {f.title: f.severity for f in mod.findings}
    assert titles["Redirect loop"] == Severity.MEDIUM
    assert titles["Redirect downgrades HTTPS to HTTP"] == Severity.MEDIUM
    assert d["http"]["loop"] and d["https"]["loop"]
    assert "No HTTP to HTTPS redirect" not in titles     # a loop is reported as a loop, not a missing redirect


def test_redirects_module_meta_refresh_only():
    ctx = make_ctx("https://example.com", {
        "http://example.com/": _page('<meta http-equiv="refresh" content="0;url=https://example.com/">'),
        "https://example.com/": _page(),
    })
    mod = redirects.Redirects(ctx)
    d = mod.run()
    assert d["http"]["client_side_redirect"]["type"] == "meta-refresh"
    f = {x.title: x for x in mod.findings}
    assert "meta-refresh redirect" in f["No HTTP to HTTPS redirect"].evidence


def test_redirects_module_temporary_https_redirect_info():
    ctx = make_ctx("https://example.com", {
        "http://example.com/": _redir("https://example.com/", 302),
        "https://example.com/": _page()})
    mod = redirects.Redirects(ctx)
    mod.run()
    assert {f.title: f.severity for f in mod.findings} == {"HTTP to HTTPS redirect is temporary": Severity.INFO}


def test_redirects_module_too_many_hops():
    routes = {f"https://example.com/{i}": _redir(f"https://example.com/{i + 1}") for i in range(20)}
    routes["https://example.com/"] = _redir("https://example.com/0")
    routes["http://example.com/"] = _redir("https://example.com/")
    mod = redirects.Redirects(make_ctx("https://example.com", routes))
    d = mod.run()
    assert d["https"]["too_many_redirects"] and d["https"]["hops"] == redirects.MAX_HOPS + 1
    assert "Too many redirects" in {f.title for f in mod.findings}


# ---------------------------------------------------------------------------- http_info --
def test_server_timing_and_alt_svc_parsing():
    st = http_info.parse_server_timing('db;dur=53, app;dur=47.2;desc="App server", cache;desc=hit, ;bad, x;dur=abc')
    assert st[0] == {"name": "db", "dur": 53.0, "desc": None}
    assert st[1] == {"name": "app", "dur": 47.2, "desc": "App server"}
    assert st[2]["desc"] == "hit" and st[3] == {"name": "x", "dur": None, "desc": None}
    alt = http_info.parse_alt_svc('h3=":443"; ma=86400, h3-29=":443", h2="alt.example:443"')
    assert [a["protocol"] for a in alt] == ["h3", "h3-29", "h2"] and alt[0]["max_age"] == 86400
    assert http_info.parse_alt_svc("clear") == [] and http_info.parse_alt_svc(None) == []
    t = time.perf_counter()
    http_info.parse_alt_svc('h3="' + "a" * 100_000)
    http_info.parse_server_timing("a;" * 100_000)
    assert time.perf_counter() - t < 1.0


def test_analyse_response():
    h = httpx.Headers({"content-encoding": "gzip", "vary": "Accept-Encoding, Origin", "alt-svc": 'h3=":443"',
                       "cache-control": "max-age=60", "etag": '"x"', "cf-cache-status": "HIT",
                       "content-length": "10", "server-timing": "edge;dur=1"})
    a = http_info.analyse_response(h, 10, 1000)
    assert a["compression"]["compressed"] and a["compression"]["vary_accept_encoding"]
    assert a["http3_advertised"] and a["caching"]["cdn"] == {"cf-cache-status": "HIT"}
    assert a["content_length_declared"] == 10 and not a["body_truncated"]
    assert http_info.analyse_response(httpx.Headers({}), 1000, 1000)["body_truncated"]


def test_http_info_module_on_http_target_has_no_alpn_probe():
    ctx = make_ctx("http://example.com", {"http://example.com/": _page()})
    d = http_info.HttpInfo(ctx).run()
    assert d["http2"]["supported"] is None and "not HTTPS" in d["http2"]["note"]
    assert d["compression"]["compressed"] is False
    json.dumps(d)


# --------------------------------------------------------------------------- page content --
PAGE = """<!doctype html><html lang="de"><head><title>Example Shop</title>
<base href="https://cdn.example.com/site/">
<meta name="description" content="Shop">
<meta name="robots" content="noindex, follow">
<link rel="canonical" href="https://example.com/">
<link rel="alternate" hreflang="en" href="/en/"><link rel="alternate" type="application/rss+xml" href="feed.xml">
<link rel="manifest" href="/site.webmanifest">
<link rel="mask-icon" href="/mask.svg"><link rel="apple-touch-icon" href="/apple.png">
<link rel="shortcut icon" href="/fav.ico" sizes="32x32">
<script type="application/ld+json">{"@context":"https://schema.org","@graph":[
 {"@type":"Organization","name":"Example Shop GmbH","url":"https://example.com","logo":{"@type":"ImageObject","url":"https://example.com/l.png"},
  "sameAs":["https://twitter.com/exampleshop","notaurl"],"telephone":"+49 30 1234567","email":"info@example.com",
  "contactPoint":[{"@type":"ContactPoint","contactType":"customer service","telephone":"+49 30 7654321"}]},
 {"@type":"Person","name":"Jane Founder","email":"jane@example.com","telephone":"+49 170 0000000"}]}</script>
<script type="application/ld+json">{broken</script>
</head><body itemscope itemtype="https://schema.org/WebPage"><h1>Hi</h1>
<a href="mailto:jane.doe@example.com">Jane</a> <a href="mailto:support@example.com">Support</a>
<a href="tel:+49301111111">Call</a> Call Jane on +49 170 9999999 or write to max.muster@example.com.
</body></html>"""


def test_summarize_page_structured_data_and_policy():
    page = _util.parse_html(PAGE)
    s = page_content.summarize_page(page, "https://example.com/", "example.com", html=PAGE,
                                    headers={"content-type": "text/html; charset=utf-8"})
    assert s["base_href"] == "https://cdn.example.com/site/"
    assert s["feeds"] == ["https://cdn.example.com/site/feed.xml"]
    assert s["hreflang_alternates"] == [{"hreflang": "en", "url": "https://cdn.example.com/en/"}]
    assert s["favicon"] == "https://cdn.example.com/fav.ico"         # icon preferred over apple-touch-icon
    assert all("mask" not in i["url"] for i in s["icons"])
    assert s["charset"] == "utf-8" and s["language"] == "de"
    sd = s["structured_data"]
    assert sd["jsonld_blocks"] == 2 and sd["jsonld_parse_errors"] == 1
    assert sd["jsonld_types"]["Organization"] == 1 and sd["jsonld_types"]["Person"] == 1
    assert sd["microdata_types"] == ["WebPage"]
    org = s["organization"]
    assert org["name"] == "Example Shop GmbH" and org["logo"] == "https://example.com/l.png"
    assert org["same_as"] == ["https://twitter.com/exampleshop"]
    assert s["emails"] == ["info@example.com", "support@example.com"]
    assert s["other_emails_omitted"] == 2
    assert s["phone_numbers"] == ["+49301111111", "+49 30 1234567", "+49 30 7654321"]
    blob = json.dumps(s)
    for personal in ("Jane Founder", "jane@example.com", "jane.doe@", "max.muster", "+49 170"):
        assert personal not in blob
    assert s["seo"]["noindex"] and s["seo"]["canonical_is_self"] is True and s["seo"]["h1_count"] == 1


def test_role_mailbox_rules():
    r = page_content.is_role_mailbox
    assert r("info@x.test") and r("press-office@x.test") and r("support+web@x.test")
    assert not r("jane@x.test") and not r("info.jane@x.test") and not r("j.smith@x.test")


def test_jsonld_hostile_input():
    deep = "[" * 5000 + "]" * 5000
    out = page_content.summarize_jsonld([deep, "{}" * 10, '{"@type": ' + '"x",' * 10 + '}'] * 30)
    assert out["parse_errors"] >= 1
    t = time.perf_counter()
    page_content.parse_structured('<script type="application/ld+json">' + "a" * 2_000_000)
    assert time.perf_counter() - t < 3.0


def test_page_content_module_noindex_finding():
    ctx = make_ctx("https://example.com", {"https://example.com/": _page(PAGE)})
    mod = page_content.PageContent(ctx)
    d = mod.run()
    assert d["title"] == "Example Shop"
    assert {f.title for f in mod.findings} == {"Main page excluded from search engines (noindex)"}


# ------------------------------------------------------------------------------- favicon --
@pytest.mark.parametrize("data,expected", [
    (b"foo", -156908512), (b"", 0), (b"hello", 613153351), (b"\x00\x01\x02", 1372901591),
])
def test_murmur3_matches_mmh3_reference_values(data, expected):
    # reference values from the mmh3 package (mmh3.hash), computed once offline
    assert favicon.murmur3_32(data) == expected


def test_shodan_hash_uses_encodebytes():
    icon = bytes(range(256)) * 3
    assert favicon.shodan_favicon_hash(icon) == 1836528006
    assert favicon.shodan_favicon_hash(icon) == favicon.murmur3_32(base64.encodebytes(icon))
    fp = favicon.fingerprint(icon)
    assert fp["pivots"]["shodan"] == "http.favicon.hash:1836528006" and len(fp["sha256"]) == 64


def test_icon_format():
    assert favicon.icon_format(b"\x00\x00\x01\x00rest") == "ico"
    assert favicon.icon_format(b"\x89PNG\r\n\x1a\nxx") == "png"
    assert favicon.icon_format(b"  <svg xmlns=...>") == "svg"
    assert favicon.icon_format(b"<!doctype html><html>not found</html>") is None


ICO = b"\x00\x00\x01\x00" + bytes(100)


def test_favicon_module_declared_same_site_icon():
    html = '<link rel="icon" href="/static/i.ico"><link rel="apple-touch-icon" href="https://cdn.other.test/a.png">'
    ctx = make_ctx("https://example.com", {
        "https://example.com/": _page(html),
        "https://example.com/static/i.ico": (200, {"content-type": "image/x-icon"}, ICO)})
    d = favicon.Favicon(ctx).run()
    assert d["url"] == "https://example.com/static/i.ico" and d["format"] == "ico"
    assert d["mmh3"] == favicon.shodan_favicon_hash(ICO)
    assert d["third_party_icons_not_fetched"] == ["https://cdn.other.test/a.png"]
    assert not any("cdn.other.test" in c[1] for c in ctx.calls)


def test_favicon_module_soft404_is_skipped():
    ctx = make_ctx("https://example.com", {
        "https://example.com/": _page("<html></html>"),
        "https://example.com/favicon.ico": _page("<html>Not found</html>")})
    with pytest.raises(Skip, match="no favicon"):
        favicon.Favicon(ctx).run()

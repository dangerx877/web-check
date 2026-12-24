"""End-to-end checks for the crawler deep-dive fixes against an own local test server (SQLite):
MIME sniffing, charset, meta refresh, crawl traps, 429 handling, oversized robots.txt with Range,
sitemap extension elements, change-diff distance."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from webcheck_pro.crawler.service import CrawlerService

TEXT = " ".join(f"Paragraph word{i} about renewable energy storage and grid planning." for i in range(40))


class State:
    def __init__(self):
        self.hits: list[tuple[str, str, dict]] = []
        self.lock = threading.Lock()
        self.base = ""
        self.big_robots = False
        self.honour_range = True
        self.version = 1

    def paths(self, method=None):
        with self.lock:
            return [p for m, p, _ in self.hits if method is None or m == method]


def handler(st: State):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def send(self, code, body=b"", ctype="text/html; charset=utf-8", headers=None):
            self.send_response(code)
            if ctype is not None:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            p = self.path
            with st.lock:
                st.hits.append((self.command, p, dict(self.headers)))
            if p == "/robots.txt":
                rules = "User-agent: WebCheckPro/9.9\nDisallow: /blocked-for-us\n\nUser-agent: *\nDisallow: /\n"
                if st.big_robots:
                    body = (rules + "# " + "x" * 3_000_000 + "\n").encode()
                    rng = self.headers.get("Range")
                    if rng and st.honour_range:
                        end = int(rng.split("-")[1])
                        return self.send(206, body[:end + 1], "text/plain",
                                         {"Content-Range": f"bytes 0-{end}/{len(body)}"})
                    return self.send(200, body, "text/plain")
                return self.send(200, rules.encode(), "text/plain")
            if p == "/sitemap.xml":
                sm = (f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
                      f'xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">'
                      f"<url><loc>{st.base}/from-sitemap</loc><image:image><image:loc>{st.base}/img.jpg"
                      f"</image:loc></image:image></url></urlset>").encode()
                return self.send(200, sm, "application/xml")
            if p == "/":
                links = ["/no-ctype", "/latin1", "/refresh", "/cal?y=2000&m=1", "/limited", "/blocked-for-us",
                         "/a/b/a/b/a/b/", "/changing"]
                body = "".join(f'<a href="{u}">{u}</a> ' for u in links)
                return self.send(200, f"<html><head><title>Home page title</title></head><body>{body}"
                                      f"<p>{TEXT}</p></body></html>".encode())
            if p == "/no-ctype":
                return self.send(200, b'<!DOCTYPE html><html><head><title>Sniffed</title></head><body>'
                                      b'<a href="/sniffed-child">c</a></body></html>', ctype=None)
            if p == "/latin1":
                return self.send(200, "<html><head><title>Caf\u00e9 \u201cquoted\u201d</title></head><body>"
                                      "x</body></html>".encode("cp1252"), "text/html; charset=iso-8859-1")
            if p == "/refresh":
                return self.send(200, b'<html><head><title>Moved</title><meta http-equiv="refresh" '
                                      b'content="0; url=/refresh-target"></head><body></body></html>')
            if p.startswith("/cal"):
                y = int(p.split("y=")[1].split("&")[0])
                return self.send(200, f'<html><head><title>Calendar {y}</title></head><body>'
                                      f'<a href="/cal?y={y + 1}&m=1">next</a></body></html>'.encode())
            if p == "/limited":
                return self.send(429, b"slow down", "text/plain", {"Retry-After": "0"})
            if p.startswith("/changing"):
                extra = " Updated." if st.version > 1 else ""
                return self.send(200, f"<html><head><title>Changing</title></head><body><p>{TEXT}{extra}</p>"
                                      f"</body></html>".encode())
            return self.send(200, f"<html><head><title>Page {p}</title></head><body>ok</body></html>".encode())
    return H


@pytest.fixture
def mysite():
    st = State()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(st))
    srv.daemon_threads = True
    st.base = f"http://127.0.0.1:{srv.server_address[1]}"
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield st
    srv.shutdown()
    srv.server_close()


def run(svc, st, **kw):
    kw.setdefault("rate", 100)
    kw.setdefault("max_pages", 60)
    kw.setdefault("max_depth", 10)
    kw.setdefault("user_agent", "WebCheckPro/3.0 (+test)")
    kw.setdefault("max_urls_per_template", 5)
    kw.setdefault("check_links", False)
    kw.setdefault("allow_private_seeds", True)
    kw.setdefault("authorized_owner", True)
    cfg = svc.make_config(st.base + "/", **kw)
    cid = svc.create_crawl(cfg, "tester")
    return cid, svc.run_crawl(cid)


def test_crawler_improvements_end_to_end(splatform, mysite):
    st = mysite
    svc = CrawlerService(splatform)
    cid, res = run(svc, st)
    assert res["status"] == "completed"
    pages = {p["url"]: p for p in svc.export_rows(cid, "pages")}
    b = st.base

    # robots group "User-agent: WebCheckPro/9.9" applies to us (token match), so "*" Disallow: / does not
    assert f"{b}/latin1" in pages
    assert "/blocked-for-us" not in st.paths()

    # missing Content-Type: sniffed as HTML, its links followed
    assert pages[f"{b}/no-ctype"]["title"] == "Sniffed"
    assert f"{b}/sniffed-child" in pages

    # charset label iso-8859-1 decoded as windows-1252
    assert pages[f"{b}/latin1"]["title"] == "Caf\u00e9 \u201cquoted\u201d"

    # meta refresh followed like a redirect
    assert f"{b}/refresh-target" in pages

    # calendar trap bounded by the per-template budget (5), pathological path never requested
    cal = [u for u in pages if "/cal?" in u]
    assert 1 <= len(cal) <= 5
    assert res["trap_skipped"] >= 2
    assert any("pattern" in s["reason"] for s in res["trap_samples"])
    assert "/a/b/a/b/a/b/" not in st.paths()

    # 429: categorised as rate limited (not broken), host backed off
    assert pages[f"{b}/limited"]["status"] == 429
    rep = svc.get_crawl_report(cid)
    issues = {(i["url"], i["issue"]) for i in rep["seo_issues"]}
    assert (f"{b}/limited", "rate_limited") in issues and (f"{b}/limited", "http_error") not in issues
    assert res["backoffs_per_host"]

    # sitemap: <image:loc> did not replace the page URL
    sm = {e["loc"] for e in svc.export_rows(cid, "sitemap")}
    assert f"{b}/from-sitemap" in sm and f"{b}/img.jpg" not in sm

    # change tracking: a one-word edit is flagged as a minor content change
    st.version = 2
    cid2, _ = run(svc, st)
    d = svc.diff_crawls(cid, cid2)
    ch = {c["url"]: c for c in d["changed"]}
    assert "content" in ch[f"{b}/changing"]["changed"]
    assert ch[f"{b}/changing"]["minor"] is True and ch[f"{b}/changing"]["content_distance"] <= 3
    assert d["summary"]["minor_changes"] >= 1


def test_oversized_robots_txt_read_with_range(splatform, mysite):
    st = mysite
    st.big_robots = True
    svc = CrawlerService(splatform)
    run(svc, st, max_pages=3, use_sitemaps=False)
    ranged = [h for m, p, h in st.hits if p == "/robots.txt" and "Range" in h]
    assert ranged and ranged[0]["Range"] == "bytes=0-524287"
    # the first 500 KiB were parsed: our group allows the home page
    assert "/" in st.paths("GET")


def test_oversized_robots_txt_without_range_support_is_full_disallow(splatform, mysite):
    st = mysite
    st.big_robots, st.honour_range = True, False
    svc = CrawlerService(splatform)
    _, res = run(svc, st, max_pages=3, use_sitemaps=False)
    assert "/" not in st.paths("GET")
    assert res["robots_blocked"] >= 1

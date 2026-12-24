"""SSRF: the crawler refuses private / loopback / link-local seeds unless the audited
``allow_private_seeds`` + ``authorized_owner`` opt-in is given, and never follows redirects, links,
robots.txt or sitemap entries to such addresses (whatever entry point created the crawl)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from webcheck_pro.crawler.config import CrawlConfig, CrawlConfigError
from webcheck_pro.crawler.service import CrawlerService
from webcheck_pro.platform.services import Platform

PRIVATE_TARGETS = ["http://127.0.0.1/x", "http://internal.example/admin", "http://169.254.169.254/latest/",
                   "http://[::1]/y", "http://10.0.0.9/z", "http://localhost/w"]


def test_allow_private_seeds_requires_authorized_owner():
    with pytest.raises(CrawlConfigError):
        CrawlConfig(seeds=["http://127.0.0.1/"], allow_private_seeds=True).validate()
    CrawlConfig(seeds=["http://127.0.0.1/"], allow_private_seeds=True, authorized_owner=True).validate()


def test_loopback_seed_refused_without_opt_in(splatform):
    hits: list[str] = []

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append(self.path)
            body = b"<html><title>internal</title></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/"
        svc = CrawlerService(splatform)
        # even authorized_owner alone is not enough: private seeds need the explicit flag
        cid = svc.create_crawl(svc.make_config(url, rate=100, authorized_owner=True), "api-user")
        res = svc.run_crawl(cid)
        assert hits == []                       # not a single request reached the internal service
        pages = {p["url"]: p for p in svc.export_rows(cid, "pages")}
        assert pages[url]["error"] == "scope_blocked" and res["errors"] >= 1
        # with the audited opt-in the owner can crawl it
        cid2 = svc.create_crawl(svc.make_config(url, rate=100, authorized_owner=True, allow_private_seeds=True,
                                                use_sitemaps=False, check_links=False), "owner")
        svc.run_crawl(cid2)
        assert "/" in hits
        audit = [a for a in splatform.audit.query(action="crawl.start") if a.target_id == str(cid2)]
        assert audit and json.loads(audit[0].details_json).get("allow_private_seeds") is True
    finally:
        srv.shutdown()
        srv.server_close()


def _mock_platform(tmp_path, handler, ips):
    p = Platform.for_testing(tmp_path, transport=httpx.MockTransport(handler), migrate=False,
                             resolver=lambda h: ips.get(h, []))
    p.load_plugins(["webcheck_pro.crawler"])
    p.migrate()
    p.ready()
    return p


@pytest.mark.parametrize("opt_in", [False, True])
def test_redirects_links_robots_and_sitemaps_never_reach_private_addresses(tmp_path, opt_in):
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        path = request.url.path
        if path == "/robots.txt":
            return httpx.Response(302, headers={"location": "http://127.0.0.1/robots.txt"})
        if path == "/sitemap.xml":
            body = "".join(f"<url><loc>{u}</loc></url>" for u in PRIVATE_TARGETS)
            return httpx.Response(200, text=f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                                            f"{body}</urlset>", headers={"content-type": "application/xml"})
        if path.startswith("/r"):
            i = int(path[2:])
            return httpx.Response(301, headers={"location": PRIVATE_TARGETS[i]})
        links = "".join(f'<a href="/r{i}">r{i}</a><a href="{u}">d{i}</a>' for i, u in enumerate(PRIVATE_TARGETS))
        return httpx.Response(200, text=f"<html><title>Public</title><body>{links}"
                                        f'<meta http-equiv="refresh" content="0; url=http://127.0.0.1/m"></body></html>',
                              headers={"content-type": "text/html"})

    ips = {"public.example": ["93.184.216.34"], "internal.example": ["10.0.0.5"], "localhost": ["127.0.0.1"]}
    p = _mock_platform(tmp_path, handler, ips)
    try:
        svc = CrawlerService(p)
        cfg = svc.make_config("http://public.example/", rate=100, check_external=True,
                              allowed_domains=["internal.example", "127.0.0.1", "169.254.169.254", "localhost"],
                              authorized_owner=opt_in, allow_private_seeds=opt_in)
        cid = svc.create_crawl(cfg, "api-user")
        svc.run_crawl(cid)
        assert requested and all(httpx.URL(u).host == "public.example" for u in requested), requested
        pages = {r["url"]: r for r in svc.export_rows(cid, "pages")}
        for i in range(len(PRIVATE_TARGETS)):
            assert pages[f"http://public.example/r{i}"]["status"] == 301
    finally:
        p.close()


def test_opted_in_private_seed_cannot_redirect_to_other_private_hosts(tmp_path):
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        if request.url.path == "/go":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text='<html><title>Intranet</title><a href="/go">go</a>'
                                        '<a href="http://internal.example/">other</a></html>',
                              headers={"content-type": "text/html"})

    p = _mock_platform(tmp_path, handler, {"internal.example": ["10.0.0.5"]})
    try:
        svc = CrawlerService(p)
        cfg = svc.make_config("http://10.0.0.7/", rate=100, authorized_owner=True, allow_private_seeds=True,
                              allowed_domains=["internal.example", "169.254.169.254"], check_external=True)
        svc.run_crawl(svc.create_crawl(cfg, "owner"))
        hosts = {httpx.URL(u).host for u in requested}
        assert hosts == {"10.0.0.7"}, requested
    finally:
        p.close()

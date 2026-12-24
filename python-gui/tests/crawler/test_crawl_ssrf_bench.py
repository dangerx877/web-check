"""SSRF guard with an injected transport, and the crawl throughput benchmark."""

from __future__ import annotations

import httpx
import pytest

import site_server
from webcheck_pro.crawler.service import CrawlerService
from webcheck_pro.platform.services import Platform


def test_crawler_never_wanders_into_private_addresses(tmp_path):
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        html = ('<html><head><title>Public</title></head><body><main><p>public page</p>'
                '<a href="http://internal.example/admin">intranet</a>'
                '<a href="http://169.254.169.254/latest/meta-data/">metadata</a></main></body></html>')
        return httpx.Response(200, text=html, headers={"content-type": "text/html"})

    ips = {"public.example": ["93.184.216.34"], "internal.example": ["10.0.0.5"]}
    p = Platform.for_testing(tmp_path, transport=httpx.MockTransport(handler), migrate=False,
                             resolver=lambda h: ips.get(h, []))
    try:
        p.load_plugins(["webcheck_pro.crawler"])
        p.migrate()
        p.ready()
        svc = CrawlerService(p)
        cfg = svc.make_config("http://public.example/", rate=100, allowed_domains=["internal.example", "169.254.169.254"],
                              use_sitemaps=False)
        cid = svc.create_crawl(cfg, "t")
        svc.run_crawl(cid)
        assert all("public.example" in u for u in requested), requested
        pages = {r["url"]: r for r in svc.export_rows(cid, "pages")}
        assert pages["http://internal.example/admin"]["error"] == "scope_blocked"
        checks = {r["url"]: r for r in svc.export_rows(cid, "link_checks")}
        assert checks["http://169.254.169.254/latest/meta-data/"]["category"] == "scope_blocked"
    finally:
        p.close()


@pytest.mark.benchmark(group="crawler")
def test_benchmark_crawl_300_pages(splatform, benchmark):
    st = site_server.SiteState(bench_pages=300)
    srv, url = site_server.start(st)
    svc = CrawlerService(splatform)
    results = []

    def run():
        cfg = svc.make_config(url + "/", max_depth=50, max_pages=300, rate=100, concurrency=8,
                              use_sitemaps=False, check_links=False, allow_private_seeds=True,
                              authorized_owner=True)
        cid = svc.create_crawl(cfg, "bench")
        results.append(svc.run_crawl(cid))

    try:
        benchmark.pedantic(run, rounds=1, iterations=1)
    finally:
        srv.shutdown()
        srv.server_close()
    res = results[-1]
    assert res["pages_fetched"] == 300
    benchmark.extra_info["pages_per_sec"] = res["pages_per_sec"]
    print(f"\ncrawler benchmark: {res['pages_fetched']} pages, {res['pages_per_sec']} pages/s")

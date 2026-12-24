"""Authorised, polite website crawler (robots.txt, sitemaps, extraction, broken links, duplicates,
snapshots + change detection, full-text indexing). The public API is :class:`.service.CrawlerService`;
the platform entry point is :func:`register`."""

from __future__ import annotations

from typing import Any

from .config import CrawlConfig, CrawlConfigError  # noqa: F401


def register(platform: Any) -> None:
    from webcheck_pro.platform.migrations import create_tables

    from . import cli, jobs
    from .models import MODELS
    from .service import CrawlerService, erase_site_in_session

    platform.migrations.register("crawler", 1, [create_tables(*MODELS)], "crawler schema")
    platform.security.register_permission("crawl:schedule", "Create / schedule crawl profiles",
                                          roles=["analyst"])
    reg = platform.jobs.registry
    reg.register("crawler.crawl", jobs.crawl_job, max_attempts=2, description="Crawl a website")
    reg.register("crawler.check_links", jobs.check_links_job, max_attempts=2,
                 description="Check all links of a crawl")
    reg.register("crawler.recrawl", jobs.recrawl_job, max_attempts=2,
                 description="Re-crawl a crawl profile and detect changes")

    def purge(p: Any, cutoff: Any) -> int:
        return CrawlerService(p).purge_before(cutoff)

    def erase(session: Any, request: Any) -> int:
        ids = request.identifiers or {}
        hosts = [ids[k] for k in ("site", "host", "domain", "url") if isinstance(ids.get(k), str) and ids[k]]
        if not hosts and ("." in request.subject and " " not in request.subject.strip()):
            hosts = [request.subject]
        return sum(erase_site_in_session(CrawlerService(platform), session, h) for h in hosts)

    def access(session: Any, request: Any) -> list:
        from sqlalchemy import select

        from .models import Crawl, CrawlPage, CrawlSite
        from .urls import host_of, site_key
        ids = request.identifiers or {}
        h = ids.get("site") or ids.get("host") or ids.get("domain") or ids.get("url") or ""
        if not h:
            return []
        key = site_key(host_of(h) if "://" in h else h.lower())
        rows = session.execute(select(CrawlPage.url, CrawlPage.crawl_id, CrawlPage.fetched_at)
                               .join(Crawl, Crawl.id == CrawlPage.crawl_id)
                               .join(CrawlSite, CrawlSite.id == Crawl.site_id)
                               .where(CrawlSite.host == key).limit(10_000)).all()
        return [{"url": r.url, "crawl_id": r.crawl_id, "fetched_at": r.fetched_at.isoformat()} for r in rows]

    platform.privacy.register_retention_handler("crawler_snapshots", purge,
                                                "crawled page snapshots, links and crawl results")
    platform.privacy.register_erasure_handler("crawler_sites", erase)
    platform.privacy.register_access_handler("crawler_sites", access)
    cli.register_commands(platform)

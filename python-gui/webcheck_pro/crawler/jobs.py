"""Job handlers: ``crawler.crawl``, ``crawler.check_links``, ``crawler.recrawl``."""

from __future__ import annotations

from typing import Any

from webcheck_pro.platform.jobs import JobCancelled, JobContext, PermanentJobError

from .config import CrawlConfigError
from .models import Crawl


def _svc(ctx: JobContext) -> Any:
    from .service import CrawlerService
    if ctx.platform is None:
        raise PermanentJobError("crawler jobs need a platform")
    return CrawlerService(ctx.platform)


def crawl_job(ctx: JobContext, payload: dict) -> dict:
    """payload: ``{"crawl_id": int, "resume": bool}``. Retries (attempt > 1) resume automatically."""
    svc = _svc(ctx)
    cid = payload.get("crawl_id")
    if not isinstance(cid, int):
        raise PermanentJobError("payload.crawl_id (int) is required")
    with svc.db.session_scope(readonly=True) as s:
        c = s.get(Crawl, cid)
        if c is None:
            raise PermanentJobError(f"crawl {cid} not found")
        has_progress = (c.stats or {}).get("pages_fetched") or c.started_at is not None
    resume = bool(payload.get("resume")) or (ctx.attempt > 1 and bool(has_progress))
    try:
        result = svc.run_crawl(cid, ctx, resume=resume)
    except CrawlConfigError as e:
        raise PermanentJobError(str(e)) from None
    if result.get("status") == "cancelled":
        raise JobCancelled()
    return {k: v for k, v in result.items() if k not in ("robots_blocked_sample",)}


def check_links_job(ctx: JobContext, payload: dict) -> dict:
    svc = _svc(ctx)
    cid = payload.get("crawl_id")
    if not isinstance(cid, int):
        raise PermanentJobError("payload.crawl_id (int) is required")
    res = svc.run_link_check(cid, ctx, check_external=payload.get("check_external"))
    if ctx.is_cancelled():
        raise JobCancelled()
    return res


def recrawl_job(ctx: JobContext, payload: dict) -> dict:
    svc = _svc(ctx)
    pid = payload.get("profile_id")
    if not isinstance(pid, int):
        raise PermanentJobError("payload.profile_id (int) is required")
    try:
        res = svc.recrawl(pid, ctx, actor=ctx.created_by or "scheduler")
    except KeyError as e:
        raise PermanentJobError(str(e)) from None
    if res.get("status") == "cancelled":
        raise JobCancelled()
    return {k: v for k, v in res.items() if k not in ("robots_blocked_sample",)}

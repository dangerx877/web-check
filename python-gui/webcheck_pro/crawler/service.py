"""``CrawlerService`` – the API used by the GUI, REST API and CLI."""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import delete, func, select

from webcheck_pro.platform.db import utcnow

from . import report as _report
from .config import CrawlConfig
from .engine import SEARCH_NS, CrawlEngine, LinkChecker, NullContext
from .models import (Crawl, CrawlFrontier, CrawlLink, CrawlLinkCheck, CrawlPage, CrawlProfile, CrawlSite,
                     CrawlSitemapEntry)
from .urls import host_of, site_key, url_hash

log = logging.getLogger(__name__)
ACTIVE = ("queued", "running")


def _actor(actor: Any, permission: str | None = None) -> str:
    """Accept a username string or a security Principal (permission enforced for principals)."""
    if actor is None:
        return "system"
    if hasattr(actor, "require") and hasattr(actor, "username"):
        if permission:
            actor.require(permission)
        return str(actor.username)
    return str(actor)


class CrawlerService:
    def __init__(self, platform: Any):
        self.platform = platform
        self.db = platform.db

    # ------------------------------------------------------------- crawls --
    def make_config(self, seeds: str | list[str], **kw: Any) -> CrawlConfig:
        """Config with defaults from ``platform.config.crawler``."""
        return CrawlConfig.from_settings(self.platform.config.crawler, seeds=[seeds] if isinstance(seeds, str)
                                         else list(seeds), **kw).validate()

    def create_crawl(self, config: CrawlConfig | dict, actor: Any = "system", *, profile_id: int | None = None) -> int:
        """Validate the config and create a crawl record (status ``queued``); returns the crawl id."""
        who = _actor(actor, "crawl:run")
        cfg = config if isinstance(config, CrawlConfig) else CrawlConfig.from_dict(config)
        cfg.validate()
        host = site_key(host_of(cfg.seeds[0]))
        with self.db.session_scope() as s:
            site = s.execute(select(CrawlSite).where(CrawlSite.host == host)).scalar_one_or_none()
            if site is None:
                site = CrawlSite(host=host)
                s.add(site)
                s.flush()
            c = Crawl(site_id=site.id, profile_id=profile_id, config=cfg.to_dict(), started_by=who, status="queued",
                      robots_override=not cfg.respect_robots)
            s.add(c)
            s.flush()
            cid = c.id
            self.platform.audit.record(who, "crawl.start", "crawl", str(cid), {
                "seeds": cfg.seeds, "max_depth": cfg.max_depth, "max_pages": cfg.max_pages, "rate": cfg.rate,
                "respect_robots": cfg.respect_robots, "check_external": cfg.check_external,
                "allow_private_seeds": cfg.allow_private_seeds}, session=s)
            if not cfg.respect_robots:
                self.platform.audit.record(who, "crawl.robots_override", "crawl", str(cid), {
                    "seeds": cfg.seeds, "authorized_owner": cfg.authorized_owner}, session=s)
        return cid

    def start_crawl_ex(self, config: CrawlConfig | dict, actor: Any = "system", *, profile_id: int | None = None,
                       priority: int = 0) -> tuple[int, int]:
        """Create a crawl and enqueue job ``crawler.crawl``; returns ``(crawl_id, job_id)``."""
        cid = self.create_crawl(config, actor, profile_id=profile_id)
        jid = self.platform.jobs.enqueue("crawler.crawl", {"crawl_id": cid}, priority=priority,
                                         created_by=_actor(actor), dedupe_key=f"crawl-{cid}")
        with self.db.session_scope() as s:
            s.get(Crawl, cid).job_id = jid
        return cid, jid

    def start_crawl(self, config: CrawlConfig | dict, actor: Any = "system", **kw: Any) -> int:
        """Queue a crawl; returns the **job id** (use :meth:`crawl_id_for_job` for the crawl id)."""
        return self.start_crawl_ex(config, actor, **kw)[1]

    def crawl_id_for_job(self, job_id: int) -> int | None:
        with self.db.session_scope(readonly=True) as s:
            return s.execute(select(Crawl.id).where(Crawl.job_id == job_id)).scalar_one_or_none()

    def run_crawl(self, crawl_id: int, ctx: Any = None, *, resume: bool = False) -> dict[str, Any]:
        """Run a crawl in the calling thread (job handler, CLI ``--wait``)."""
        try:
            return CrawlEngine(self.platform, crawl_id, ctx or NullContext()).run(resume=resume)
        except Exception as e:
            with self.db.session_scope() as s:
                c = s.get(Crawl, crawl_id)
                if c is not None:
                    c.status, c.error, c.finished_at = "failed", f"{type(e).__name__}: {e}"[:2000], utcnow()
            raise

    def cancel_crawl(self, crawl_id: int, actor: Any = "system") -> bool:
        who = _actor(actor, "crawl:run")
        with self.db.session_scope(readonly=True) as s:
            c = s.get(Crawl, crawl_id)
            if c is None:
                raise KeyError(crawl_id)
            job_id, status = c.job_id, c.status
        ok = False
        if job_id:
            ok = self.platform.jobs.cancel(job_id, actor=who)
        if status == "queued" and ok:
            with self.db.session_scope() as s:
                s.get(Crawl, crawl_id).status = "cancelled"
        self.platform.audit.record(who, "crawl.stop", "crawl", str(crawl_id), {"job_id": job_id})
        return ok

    def resume_crawl(self, crawl_id: int, actor: Any = "system") -> int:
        """Continue a cancelled/failed/interrupted crawl from its persisted frontier; returns the job id."""
        who = _actor(actor, "crawl:run")
        with self.db.session_scope() as s:
            c = s.get(Crawl, crawl_id)
            if c is None:
                raise KeyError(crawl_id)
            if c.status in ACTIVE and c.job_id and self._job_active(c.job_id):
                raise ValueError(f"crawl {crawl_id} is still {c.status}")
            c.status = "queued"
        jid = self.platform.jobs.enqueue("crawler.crawl", {"crawl_id": crawl_id, "resume": True}, created_by=who)
        with self.db.session_scope() as s:
            s.get(Crawl, crawl_id).job_id = jid
        self.platform.audit.record(who, "crawl.resume", "crawl", str(crawl_id), {"job_id": jid})
        return jid

    def _job_active(self, job_id: int) -> bool:
        j = self.platform.jobs.get(job_id)
        return j is not None and j.status in ACTIVE

    def check_links(self, crawl_id: int, actor: Any = "system", *, check_external: bool | None = None) -> int:
        """Queue ``crawler.check_links`` (re-check every link of a finished crawl); returns the job id."""
        who = _actor(actor, "crawl:run")
        self.get_crawl(crawl_id)
        return self.platform.jobs.enqueue("crawler.check_links", {"crawl_id": crawl_id,
                                                                  "check_external": check_external}, created_by=who)

    def run_link_check(self, crawl_id: int, ctx: Any = None, *, check_external: bool | None = None,
                       recheck: bool = True) -> dict[str, int]:
        if recheck:
            with self.db.session_scope() as s:
                s.execute(delete(CrawlLinkCheck).where(CrawlLinkCheck.crawl_id == crawl_id))
        eng = CrawlEngine(self.platform, crawl_id, ctx or NullContext())
        try:
            for seed in eng.cfg.seeds:
                eng._configure_host(seed)
            return LinkChecker(eng, check_external).run()
        finally:
            eng.client.close()

    def delete_crawl(self, crawl_id: int, actor: Any = "system") -> int:
        who = _actor(actor, "data:delete")
        with self.db.session_scope() as s:
            n = self._delete_crawls(s, [crawl_id])
        self.platform.audit.record(who, "crawl.delete", "crawl", str(crawl_id), {"pages": n})
        return n

    def _delete_crawls(self, s: Any, ids: list[int]) -> int:
        """Delete crawls + all dependent rows + their search documents; returns pages deleted."""
        if not ids:
            return 0
        n = 0
        for cid in ids:
            for (h,) in s.execute(select(CrawlPage.url_hash).where(CrawlPage.crawl_id == cid)):
                self.platform.search.delete(SEARCH_NS, f"{cid}:{h}", session=s)
                n += 1
        for model in (CrawlLink, CrawlLinkCheck, CrawlFrontier, CrawlSitemapEntry, CrawlPage):
            s.execute(delete(model).where(model.crawl_id.in_(ids)))
        s.execute(delete(Crawl).where(Crawl.id.in_(ids)))
        return n

    # -------------------------------------------------------------- reads --
    def list_sites(self) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            rows = s.execute(select(CrawlSite, func.count(Crawl.id)).outerjoin(Crawl, Crawl.site_id == CrawlSite.id)
                             .group_by(CrawlSite.id).order_by(CrawlSite.host)).all()
            return [{"id": st.id, "host": st.host, "crawls": n, "last_crawl_at": _report._iso(st.last_crawl_at)}
                    for st, n in rows]

    def list_crawls(self, site: str | None = None, *, status: str | None = None, limit: int = 50,
                    offset: int = 0) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            q = select(Crawl, CrawlSite.host).join(CrawlSite, CrawlSite.id == Crawl.site_id)
            if site:
                q = q.where(CrawlSite.host == site_key(site.lower()))
            if status:
                q = q.where(Crawl.status == status)
            rows = s.execute(q.order_by(Crawl.id.desc()).limit(max(1, min(limit, 1000))).offset(offset)).all()
            out = []
            for c, host in rows:
                d = _report.crawl_summary(c, host)
                d.pop("config")
                d["pages"] = (c.stats or {}).get("pages_fetched")
                out.append(d)
            return out

    def get_crawl(self, crawl_id: int) -> dict[str, Any]:
        with self.db.session_scope(readonly=True) as s:
            c = s.get(Crawl, crawl_id)
            if c is None:
                raise KeyError(f"crawl {crawl_id} not found")
            d = _report.crawl_summary(c, s.get(CrawlSite, c.site_id).host)
            d["pages_stored"] = s.execute(select(func.count()).select_from(CrawlPage)
                                          .where(CrawlPage.crawl_id == crawl_id)).scalar_one()
            return d

    def get_crawl_report(self, crawl_id: int, limit: int = 1000) -> dict[str, Any]:
        return _report.build_report(self.db, crawl_id, limit)

    def get_page(self, crawl_id: int, url: str, *, with_text: bool = True) -> dict[str, Any] | None:
        h = url_hash(url)
        with self.db.session_scope(readonly=True) as s:
            p = s.execute(select(*_report.PAGE_COLS).where(CrawlPage.crawl_id == crawl_id, CrawlPage.url_hash == h)
                          ).first()
        if p is None:
            return None
        d = {k: getattr(p, k) for k in p._fields if k not in ("id",)}
        d["fetched_at"] = _report._iso(p.fetched_at)
        if with_text:
            d["text"] = _report.page_text(self.db, crawl_id, h)
        return d

    def previous_crawl(self, crawl_id: int) -> int | None:
        """Most recent completed crawl of the same site (and profile, if any) before ``crawl_id``."""
        with self.db.session_scope(readonly=True) as s:
            c = s.get(Crawl, crawl_id)
            if c is None:
                return None
            q = select(Crawl.id).where(Crawl.site_id == c.site_id, Crawl.id < crawl_id,
                                       Crawl.status == "completed")
            if c.profile_id:
                q = q.where(Crawl.profile_id == c.profile_id)
            return s.execute(q.order_by(Crawl.id.desc()).limit(1)).scalar_one_or_none()

    def diff_crawls(self, a: int, b: int, max_diffs: int = 200) -> dict[str, Any]:
        self.get_crawl(a)
        self.get_crawl(b)
        return _report.diff_crawls(self.db, a, b, max_diffs)

    def export_rows(self, crawl_id: int, kind: str = "pages") -> list[dict[str, Any]]:
        self.get_crawl(crawl_id)
        return _report.export_rows(self.db, crawl_id, kind)

    def search(self, query: str, site: str | None = None, *, crawl_id: int | None = None, latest_only: bool = True,
               limit: int = 20, offset: int = 0) -> dict[str, Any]:
        """Full-text search over crawled pages (platform query syntax). By default only each site's
        latest completed crawl is searched; ``crawl_id`` pins a specific crawl."""
        filters: dict[str, Any] = {}
        if site:
            filters["site"] = site_key(site.lower())
        if crawl_id is not None:
            filters["crawl_id"] = str(crawl_id)
        elif latest_only:
            with self.db.session_scope(readonly=True) as s:
                q = select(func.max(Crawl.id)).where(Crawl.status == "completed").group_by(Crawl.site_id)
                if site:
                    q = q.join(CrawlSite, CrawlSite.id == Crawl.site_id).where(CrawlSite.host == filters["site"])
                ids = [str(i) for (i,) in s.execute(q)]
            if not ids:
                return {"total": 0, "items": []}
            filters["crawl_id"] = ids
        res = self.platform.search.search(query, namespaces=[SEARCH_NS], filters=filters, limit=limit, offset=offset)
        return {"total": res.total, "items": [
            {"url": h.fields.get("url"), "title": h.title, "title_html": h.title_html, "snippet": h.snippet,
             "snippet_html": h.snippet_html, "score": h.score, "site": h.fields.get("site"),
             "crawl_id": int(h.fields.get("crawl_id", 0) or 0), "lang": h.fields.get("lang"),
             "status": h.fields.get("status"), "updated_at": _report._iso(h.updated_at)} for h in res.items]}

    # ----------------------------------------------------------- profiles --
    def create_profile(self, name: str, config: CrawlConfig | dict, *, cron: str | None = None,
                       interval: float | None = None, notify_changes: bool = True, enabled: bool = True,
                       actor: Any = "system") -> int:
        who = _actor(actor, "crawl:schedule")
        cfg = (config if isinstance(config, CrawlConfig) else CrawlConfig.from_dict(config)).validate()
        with self.db.session_scope() as s:
            p = CrawlProfile(name=name[:200], config=cfg.to_dict(), cron=cron, interval=interval, enabled=enabled,
                             notify_changes=notify_changes, created_by=who)
            s.add(p)
            s.flush()
            pid = p.id
            self.platform.audit.record(who, "crawl.profile.create", "crawl_profile", str(pid),
                                       {"name": name, "cron": cron, "interval": interval}, session=s)
        self._sync_schedule(pid)
        return pid

    def update_profile(self, profile_id: int, *, actor: Any = "system", **changes: Any) -> None:
        who = _actor(actor, "crawl:schedule")
        with self.db.session_scope() as s:
            p = s.get(CrawlProfile, profile_id)
            if p is None:
                raise KeyError(profile_id)
            for k, v in changes.items():
                if k == "config":
                    v = (v if isinstance(v, CrawlConfig) else CrawlConfig.from_dict(v)).validate().to_dict()
                elif k not in ("name", "cron", "interval", "enabled", "notify_changes"):
                    raise ValueError(f"unknown profile field {k!r}")
                setattr(p, k, v)
            self.platform.audit.record(who, "crawl.profile.update", "crawl_profile", str(profile_id),
                                       {k: v for k, v in changes.items() if k != "config"}, session=s)
        self._sync_schedule(profile_id)

    def delete_profile(self, profile_id: int, actor: Any = "system") -> None:
        who = _actor(actor, "crawl:schedule")
        with self.db.session_scope() as s:
            p = s.get(CrawlProfile, profile_id)
            if p is None:
                raise KeyError(profile_id)
            s.delete(p)
            self.platform.audit.record(who, "crawl.profile.delete", "crawl_profile", str(profile_id), {}, session=s)
        self._remove_schedule(profile_id)

    def list_profiles(self) -> list[dict[str, Any]]:
        with self.db.session_scope(readonly=True) as s:
            return [{"id": p.id, "name": p.name, "config": p.config, "cron": p.cron, "interval": p.interval,
                     "enabled": p.enabled, "notify_changes": p.notify_changes, "last_crawl_id": p.last_crawl_id,
                     "created_by": p.created_by, "schedule": f"crawler.profile.{p.id}"}
                    for p in s.execute(select(CrawlProfile).order_by(CrawlProfile.name)).scalars()]

    def run_profile(self, profile_id: int, actor: Any = "system") -> int:
        """Queue ``crawler.recrawl`` for a profile now; returns the job id."""
        who = _actor(actor, "crawl:run")
        return self.platform.jobs.enqueue("crawler.recrawl", {"profile_id": profile_id}, created_by=who,
                                          dedupe_key=f"recrawl-{profile_id}")

    def recrawl(self, profile_id: int, ctx: Any = None, actor: str = "scheduler") -> dict[str, Any]:
        """Crawl a profile now (in this thread), diff against its previous crawl, notify on changes."""
        with self.db.session_scope(readonly=True) as s:
            p = s.get(CrawlProfile, profile_id)
            if p is None:
                raise KeyError(f"crawl profile {profile_id} not found")
            cfg, notify, name = dict(p.config), p.notify_changes, p.name
        cid = self.create_crawl(cfg, actor, profile_id=profile_id)
        if ctx is not None and getattr(ctx, "job_id", None):
            with self.db.session_scope() as s:
                s.get(Crawl, cid).job_id = ctx.job_id
        result = self.run_crawl(cid, ctx)
        with self.db.session_scope() as s:
            s.get(CrawlProfile, profile_id).last_crawl_id = cid
        prev = self.previous_crawl(cid)
        result["previous_crawl_id"] = prev
        if prev and result.get("status") == "completed":
            d = self.diff_crawls(prev, cid, max_diffs=20)
            result["changes"] = d["summary"]
            with self.db.session_scope() as s:
                c = s.get(Crawl, cid)
                c.stats = {**(c.stats or {}), "changes": d["summary"], "compared_with": prev}
            sm = d["summary"]
            if notify and (sm["added"] or sm["removed"] or sm["changed"]):
                self.platform.notifications.notify(
                    f"Website changes detected: {name}",
                    f"{sm['changed']} changed, {sm['added']} added, {sm['removed']} removed page(s) "
                    f"since crawl {prev}.", severity="low", category="crawler.change",
                    data={"profile_id": profile_id, "crawl_id": cid, "previous_crawl_id": prev, **sm,
                          "changed_urls": [c["url"] for c in d["changed"][:20]]})
        return result

    def _sync_schedule(self, profile_id: int) -> None:
        with self.db.session_scope(readonly=True) as s:
            p = s.get(CrawlProfile, profile_id)
        if p is None or not (p.cron or p.interval):
            self._remove_schedule(profile_id)
            return
        self.platform.scheduler.add(f"crawler.profile.{profile_id}", "crawler.recrawl", {"profile_id": profile_id},
                                    cron=p.cron or None, interval=None if p.cron else p.interval,
                                    enabled=p.enabled, missed="run_once", description=f"Re-crawl profile {p.name}",
                                    created_by=p.created_by or "system")

    def _remove_schedule(self, profile_id: int) -> None:
        sch = self.platform.scheduler
        name = f"crawler.profile.{profile_id}"
        if sch.get(name) is not None and hasattr(sch, "remove"):
            sch.remove(name)
        elif sch.get(name) is not None:
            sch.set_enabled(name, False)

    # ------------------------------------------------------------- privacy --
    def erase_site(self, host: str, actor: Any = "system") -> int:
        who = _actor(actor, "data:delete")
        with self.db.session_scope() as s:
            n = erase_site_in_session(self, s, host)
        self.platform.audit.record(who, "crawl.erase_site", "crawl_site", site_key(host.lower()), {"pages": n})
        return n

    def purge_before(self, cutoff: Any) -> int:
        with self.db.session_scope() as s:
            ids = [i for (i,) in s.execute(select(Crawl.id).where(Crawl.finished_at.is_not(None),
                                                                  Crawl.finished_at < cutoff))]
            return self._delete_crawls(s, ids)


def erase_site_in_session(svc: CrawlerService, s: Any, host: str) -> int:
    key = site_key(host_of(host) if "://" in host else host.strip().lower())
    site = s.execute(select(CrawlSite).where(CrawlSite.host == key)).scalar_one_or_none()
    if site is None:
        return 0
    ids = [i for (i,) in s.execute(select(Crawl.id).where(Crawl.site_id == site.id))]
    n = svc._delete_crawls(s, ids)
    s.delete(site)
    return n

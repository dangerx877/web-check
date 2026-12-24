"""Integration tests against the local test website (tests/crawler/site_server.py), SQLite + PostgreSQL."""

from __future__ import annotations

import threading
import time

import pytest

import site_server
from webcheck_pro.crawler.config import CrawlConfigError
from webcheck_pro.crawler.service import CrawlerService
from webcheck_pro.platform.worker import Worker


def crawl(svc, url, **kw):
    kw.setdefault("rate", 100)
    kw.setdefault("max_pages", 200)
    kw.setdefault("allow_private_seeds", True)      # the local test site is on 127.0.0.1
    kw.setdefault("authorized_owner", True)
    cfg = svc.make_config(url + "/", **kw)
    cid = svc.create_crawl(cfg, "tester")
    res = svc.run_crawl(cid)
    return cid, res


def test_full_crawl_report(cplatform, site):
    st, url = site
    svc = CrawlerService(cplatform)
    cid, res = crawl(svc, url, max_depth=3, check_external=True)
    assert res["status"] == "completed"
    rep = svc.get_crawl_report(cid)
    pages = {p["url"]: p for p in svc.export_rows(cid, "pages")}

    # robots.txt obeyed: the disallowed path was never requested (not even HEAD), but is reported
    assert not any(p.startswith("/private/") for p in st.paths())
    assert rep["summary"]["robots_blocked"] == 1
    assert f"{url}/private/secret" in rep["sitemaps"]["disallowed"]
    # depth limit: /deep/1 (1) /deep/2 (2) /deep/3 (3) crawled, /deep/4 not fetched with GET
    assert f"{url}/deep/3" in pages and f"{url}/deep/4" not in pages
    assert "/deep/4" not in st.paths("GET")
    # tracking params stripped: /dup-b?utm_source=x became /dup-b
    assert f"{url}/dup-b" in pages
    # nofollow link and links on a meta-nofollow page are not crawled
    assert f"{url}/nofollowed" not in pages and f"{url}/hidden-child" not in pages
    assert "/nofollowed" not in st.paths("GET")
    # noindex page is fetched but not indexable
    assert pages[f"{url}/noindex"]["indexable"] is False

    # broken links with sources
    broken = {b["url"]: b for b in rep["broken_links"]}
    assert broken[f"{url}/missing"]["status"] == 404
    assert broken[f"{url}/server-error"]["category"] == "http_5xx"
    assert broken[f"{url}/missing.png"]["status"] == 404
    assert broken[f"{url}/loop-a"]["category"] == "redirect_loop"
    assert [s["url"] for s in broken[f"{url}/missing"]["sources"]] == [f"{url}/"]
    assert broken[f"{url}/missing"]["sources"][0]["anchor"] == "Missing page"
    # external link: SSRF guard refuses the private non-seed host (never broken, reported as scope_blocked)
    checks = {c["url"]: c for c in svc.export_rows(cid, "link_checks")}
    assert checks["http://localhost:1/ext"]["category"] == "scope_blocked"
    # redirects
    red = {r["url"]: r for r in rep["redirects"]}
    assert red[f"{url}/redirect-1"]["final_url"] == f"{url}/about" and red[f"{url}/redirect-1"]["hops"] == 2
    assert red[f"{url}/loop-a"]["loop"]
    # duplicates
    assert [f"{url}/dup-a", f"{url}/dup-b"] in [g["urls"] for g in rep["duplicates"]["exact"]]
    assert [f"{url}/near-1", f"{url}/near-2"] in [g["urls"] for g in rep["duplicates"]["near"]]
    assert any(g["title"] == "Duplicate" for g in rep["duplicates"]["titles"])
    # sitemaps: index + gzip child + plain child, orphans, invalid entries
    sm = rep["sitemaps"]
    kinds = {s["url"].rsplit("/", 1)[1]: s["kind"] for s in sm["sitemaps"]}
    assert kinds["sitemap_index.xml"] == "index" and kinds["sitemap-pages.xml.gz"] == "urlset"
    assert sm["orphans"] == [f"{url}/orphan"]
    assert f"{url}/orphan" in pages                         # crawled via the sitemap
    assert sm["invalid_entries"][0]["loc"] == f"{url}/bad-entry"
    assert f"{url}/products" in sm["missing_from_sitemap"]
    # structured data
    types = rep["structured_data"]["types"]
    assert types["Organization"] == 1 and types["Product"] == 1 and types["Offer"] == 1   # pages per type
    prod = [p for p in rep["structured_data"]["pages"] if p["url"] == f"{url}/products"][0]
    assert prod["jsonld"] == 1 and prod["rdfa"] == 1 and len(prod["errors"]) == 1
    about = [p for p in rep["structured_data"]["pages"] if p["url"] == f"{url}/about"][0]
    assert about["opengraph"]["og:title"] == "About Acme" and about["twitter"]
    issues = {(i["url"], i["issue"]) for i in rep["seo_issues"]}
    assert (f"{url}/", "images_missing_alt") in issues
    assert (f"{url}/products", "invalid_structured_data") in issues
    # PDF recorded with metadata via HEAD only
    assert pages[f"{url}/doc.pdf"]["content_type"] == "application/pdf"
    assert "/doc.pdf" not in st.paths("GET")
    # every page fetched once with GET (no duplicate fetches)
    gets = [p for p in st.paths("GET") if not p.endswith((".xml", ".gz", ".txt"))]
    from collections import Counter
    dups = {p for p, n in Counter(gets).items() if n > 1}
    assert dups <= {"/missing.png"}, dups                # HEAD 404 -> GET fallback of the link checker only
    # full-text search
    res = svc.search("zebrafish1")
    assert res["total"] == 1 and res["items"][0]["url"] == f"{url}/blog/post-1"
    assert "<mark>zebrafish1</mark>" in res["items"][0]["snippet_html"]
    assert svc.search("noindexword")["total"] == 0
    assert svc.search("zebrafish1", site="example.org")["total"] == 0
    assert svc.search("zebrafish1", crawl_id=cid)["total"] == 1
    # exports are flat
    for kind in ("pages", "links", "broken_links", "redirects", "duplicates", "issues", "sitemap",
                 "structured_data", "link_checks"):
        rows = svc.export_rows(cid, kind)
        assert rows and all(not isinstance(v, (dict, list)) for r in rows for v in r.values()), kind
    assert svc.list_crawls()[0]["id"] == cid
    assert svc.get_page(cid, f"{url}/about")["text"].startswith("About Acme")


def test_page_limit_and_rate_and_crawl_delay(splatform, site):
    st, url = site
    st.crawl_delay = 0.2
    svc = CrawlerService(splatform)
    cid, res = crawl(svc, url, max_pages=6, use_sitemaps=False, check_links=False)
    assert res["pages_fetched"] == 6
    gets = [(p, t) for m, p, t in st.hits if m == "GET" and p != "/robots.txt"]
    assert len(gets) == 6
    times = [t for _, t in gets]
    gaps = [b - a for a, b in zip(times, times[1:])]
    # Crawl-delay 0.2 honoured. The pacer spaces request *starts*; arrival times at the server jitter with
    # connection latency (one late arrival shortens the next gap), so check the overall span plus a floor.
    assert times[-1] - times[0] >= 0.2 * (len(times) - 1) - 0.05, gaps
    assert min(gaps) >= 0.08, gaps
    rob = svc.get_crawl(cid)
    assert list(svc.get_crawl_report(cid)["robots"].values())[0]["crawl_delay"] == 0.2
    assert rob["stats"]["pages_fetched"] == 6


def test_rate_limit_roughly_honoured(splatform, site):
    st, url = site
    svc = CrawlerService(splatform)
    t = time.monotonic()
    crawl(svc, url, rate=10, max_pages=8, concurrency=4, use_sitemaps=False, check_links=False)
    assert time.monotonic() - t >= 0.65                    # 9 requests (robots + 8) at 10/s


def test_change_detection_and_snapshots(cplatform, site):
    st, url = site
    svc = CrawlerService(cplatform)
    a, _ = crawl(svc, url, max_depth=1, check_links=False)
    st.version = 2
    b, _ = crawl(svc, url, max_depth=1, check_links=False)
    assert svc.previous_crawl(b) == a
    d = svc.diff_crawls(a, b)
    changed = {c["url"]: c for c in d["changed"]}
    assert list(changed) == [f"{url}/changing"]
    c = changed[f"{url}/changing"]
    assert set(c["changed"]) == {"title", "content"} and c["title_b"] == "News v2"
    assert "-Version one text" in c["diff"] and "+Version two text" in c["diff"]
    assert d["summary"]["added"] == 0 and d["summary"]["removed"] == 0
    # search defaults to the latest crawl per site
    assert svc.search('"annual results"')["total"] == 1 and svc.search("quarterly")["total"] == 0
    assert svc.search("quarterly", latest_only=False)["total"] == 1


def test_profile_recrawl_notifies(splatform, site):
    st, url = site
    svc = CrawlerService(splatform)
    cfg = svc.make_config(url + "/", max_depth=1, rate=100, check_links=False, use_sitemaps=False,
                          allow_private_seeds=True, authorized_owner=True)
    pid = svc.create_profile("acme", cfg, cron="41 3 * * *", actor="tester")
    sch = splatform.scheduler.get(f"crawler.profile.{pid}")
    assert sch is not None and sch.kind == "crawler.recrawl"
    svc.run_profile(pid, "tester")
    Worker(splatform, concurrency=1).run_until_idle(60)
    st.version = 2
    svc.run_profile(pid, "tester")
    Worker(splatform, concurrency=1).run_until_idle(60)
    crawls = svc.list_crawls()
    assert len(crawls) == 2 and crawls[0]["stats"]["changes"]["changed"] == 1
    notes = splatform.notifications.list()
    assert any(n.category == "crawler.change" for n in notes)
    svc.delete_profile(pid, "tester")
    assert splatform.scheduler.get(f"crawler.profile.{pid}") is None
    assert [a.action for a in splatform.audit.query(action="crawl.*")][:1]


def test_job_progress_events_and_audit(splatform, site):
    st, url = site
    svc = CrawlerService(splatform)
    cid, jid = svc.start_crawl_ex(svc.make_config(url + "/", rate=100, max_depth=1, allow_private_seeds=True,
                                                         authorized_owner=True), "alice")
    assert svc.crawl_id_for_job(jid) == cid
    Worker(splatform, concurrency=1).run_until_idle(60)
    job = splatform.jobs.get(jid)
    assert job.status == "succeeded" and job.result["pages_fetched"] > 5
    evs = [e for e in splatform.jobs.events_since(jid) if e.kind == "log" and (e.data or {}).get("phase")]
    assert evs and {"fetched", "queued", "errors"} <= set(evs[-1].data)
    actions = {a.action for a in splatform.audit.query(action="crawl.*")}
    assert "crawl.start" in actions
    with pytest.raises(CrawlConfigError):
        svc.start_crawl({"seeds": [url], "respect_robots": False}, "alice")
    cid2 = svc.create_crawl({"seeds": [url], "respect_robots": False, "authorized_owner": True}, "alice")
    assert "crawl.robots_override" in {a.action for a in splatform.audit.query(action="crawl.*")}
    assert svc.get_crawl(cid2)["robots_override"]


def test_cancel_and_resume(cplatform, site):
    st, url = site
    st.slow = 0.0
    svc = CrawlerService(cplatform)
    st.crawl_delay = 0.15
    cid, jid = svc.start_crawl_ex(svc.make_config(url + "/", rate=100, max_depth=3, concurrency=2,
                                                         allow_private_seeds=True, authorized_owner=True), "bob")
    w = Worker(cplatform, concurrency=1)
    t = threading.Thread(target=w.run_until_idle, args=(60,))
    t.start()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline and len(st.paths("GET")) < 6:
        time.sleep(0.05)
    svc.cancel_crawl(cid, "bob")
    t.join(30)
    assert cplatform.jobs.get(jid).status == "cancelled"
    info = svc.get_crawl(cid)
    assert info["status"] == "cancelled"
    first_pages = info["pages_stored"]
    assert 0 < first_pages < 20
    st.crawl_delay = 0.0
    jid2 = svc.resume_crawl(cid, "bob")
    Worker(cplatform, concurrency=1).run_until_idle(60)
    assert cplatform.jobs.get(jid2).status == "succeeded"
    info = svc.get_crawl(cid)
    assert info["status"] == "completed" and info["pages_stored"] > first_pages
    gets = [p for p in st.paths("GET") if not p.endswith((".xml", ".gz", ".txt"))]
    assert len(gets) == len(set(gets)), "resume must not re-fetch pages"
    assert f"{url}/blog/post-2" in {p["url"] for p in svc.export_rows(cid, "pages")}


def test_erasure_and_retention(cplatform, site):
    st, url = site
    svc = CrawlerService(cplatform)
    cid, _ = crawl(svc, url, max_depth=1, check_links=False)
    assert svc.search("photovoltaic")["total"] >= 1
    req = cplatform.privacy.submit_request("erasure", "site owner", identifiers={"site": url},
                                           requested_by="dpo")
    r = cplatform.privacy.execute_request(req.id if hasattr(req, "id") else req, actor="dpo")
    assert r.status == "completed" and r.result["crawler_sites"]["affected"] > 0
    assert svc.list_crawls() == [] and svc.list_sites() == []
    assert cplatform.search.count("crawl") == 0
    cid, _ = crawl(svc, url, max_depth=0, check_links=False, use_sitemaps=False)
    import datetime as dt
    cplatform.config.privacy.retention_days["crawler_snapshots"] = 1
    assert cplatform.privacy.purge_expired(now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2)) \
        ["crawler_snapshots"] == 1
    assert svc.list_crawls() == []


def test_cli_commands(splatform, site, capsys):
    st, url = site
    from types import SimpleNamespace
    cmd = splatform.cli.get("crawl")
    import argparse
    ap = argparse.ArgumentParser()
    cmd.configure(ap)
    args = ap.parse_args([url + "/", "--depth", "1", "--rate", "100", "--wait", "--json"])
    assert cmd.handler(splatform, args) == 0
    out = capsys.readouterr().out
    import json
    cid = json.loads(out)["crawl_id"]
    for name, argv in (("crawl-report", [str(cid)]), ("crawl-search", ["photovoltaic"]),
                       ("crawl-diff", [str(cid), str(cid)]), ("crawl-list", [])):
        c = splatform.cli.get(name)
        ap = argparse.ArgumentParser()
        c.configure(ap)
        assert c.handler(splatform, ap.parse_args(argv)) == 0
    out = capsys.readouterr().out
    assert "Crawl" in out and "result(s)" in out
    assert SimpleNamespace

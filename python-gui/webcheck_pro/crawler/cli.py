"""CLI commands: crawl, crawl-report, crawl-diff, crawl-search, crawl-list, crawl-export."""

from __future__ import annotations

import csv
import json
import sys
import threading
from pathlib import Path
from typing import Any

from webcheck_pro.platform.cli_registry import cli_actor


def _svc(platform: Any) -> Any:
    from .service import CrawlerService
    return CrawlerService(platform)


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str, ensure_ascii=False))


# -------------------------------------------------------------------- crawl --
def configure_crawl(p: Any) -> None:
    p.add_argument("url", nargs="+", help="seed URL(s)")
    p.add_argument("--depth", type=int, default=None, help="maximum link depth (default from config)")
    p.add_argument("--max-pages", type=int, default=None)
    p.add_argument("--rate", type=float, default=None, help="max requests per second per host")
    p.add_argument("--concurrency", type=int, default=None)
    p.add_argument("--timeout", type=float, default=None)
    p.add_argument("--include", action="append", default=[], metavar="REGEX")
    p.add_argument("--exclude", action="append", default=[], metavar="REGEX")
    p.add_argument("--allow-domain", action="append", default=[], metavar="HOST")
    p.add_argument("--subdomains", action="store_true", help="include subdomains of the seed hosts")
    p.add_argument("--external", action="store_true", help="also check external links")
    p.add_argument("--no-link-check", action="store_true")
    p.add_argument("--no-sitemaps", action="store_true")
    p.add_argument("--no-index", action="store_true", help="do not add page text to the search index")
    p.add_argument("--follow-nofollow", action="store_true")
    p.add_argument("--user-agent", default="")
    p.add_argument("--name", default="")
    p.add_argument("--ignore-robots", action="store_true",
                   help="ignore robots.txt – only for sites you own/are authorised to audit (needs --i-am-authorized)")
    p.add_argument("--i-am-authorized", action="store_true", dest="authorized")
    p.add_argument("--allow-private", action="store_true",
                   help="allow seeds on private/loopback addresses (own intranet sites; needs --i-am-authorized)")
    p.add_argument("--wait", action="store_true", help="run now in this process and print a summary")
    p.add_argument("--json", action="store_true")


def run_crawl(platform: Any, args: Any) -> int:
    svc = _svc(platform)
    cfg = svc.make_config(args.url, max_depth=args.depth, max_pages=args.max_pages, rate=args.rate,
                          concurrency=args.concurrency, timeout=args.timeout, include_patterns=args.include,
                          exclude_patterns=args.exclude, allowed_domains=args.allow_domain,
                          include_subdomains=args.subdomains, check_external=args.external,
                          check_links=not args.no_link_check, use_sitemaps=not args.no_sitemaps,
                          index_text=not args.no_index, follow_nofollow=args.follow_nofollow,
                          user_agent=args.user_agent, name=args.name, respect_robots=not args.ignore_robots,
                          authorized_owner=args.authorized, allow_private_seeds=args.allow_private)
    actor = cli_actor()
    if not args.wait:
        cid, jid = svc.start_crawl_ex(cfg, actor)
        if args.json:
            _print_json({"crawl_id": cid, "job_id": jid})
        else:
            print(f"crawl {cid} queued as job {jid}; run a worker ('worker') or use --wait")
        return 0
    from .engine import NullContext
    cid = svc.create_crawl(cfg, actor)
    cancel = threading.Event()

    def show(_frac: float, msg: str, _data: dict) -> None:
        if not args.json:
            print(f"\r{msg[:110]:<110}", end="", file=sys.stderr, flush=True)

    try:
        res = svc.run_crawl(cid, NullContext(show, cancel))
    except KeyboardInterrupt:
        cancel.set()
        print(f"\ninterrupted; resume later with the API/GUI (crawl {cid})", file=sys.stderr)
        return 130
    print(file=sys.stderr)
    rep = svc.get_crawl_report(cid, limit=20)
    if args.json:
        _print_json({"crawl_id": cid, "result": res, "summary": rep["summary"]})
    else:
        _print_summary(rep)
    return 0


def _print_summary(rep: dict) -> None:
    c, s = rep["crawl"], rep["summary"]
    print(f"Crawl {c['id']} of {c['site']} – {c['status']} ({c.get('duration_s') or 0:.1f}s)")
    for k in ("pages", "html_pages", "indexable", "links", "links_checked", "broken_links", "redirects",
              "exact_duplicate_groups", "near_duplicate_groups", "sitemap_urls", "sitemap_orphans", "issues",
              "robots_blocked"):
        print(f"  {k.replace('_', ' '):<24} {s.get(k)}")
    print(f"  status codes             {s['status_counts']}")
    for b in rep["broken_links"][:20]:
        srcs = ", ".join(x["url"] for x in b["sources"][:3])
        print(f"  BROKEN {b['status'] or b['category']:<8} {b['url']}  <- {srcs}")


# ------------------------------------------------------------------- report --
def configure_report(p: Any) -> None:
    p.add_argument("crawl_id", type=int)
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--json", action="store_true")


def run_report(platform: Any, args: Any) -> int:
    rep = _svc(platform).get_crawl_report(args.crawl_id, limit=args.limit)
    if args.json:
        _print_json(rep)
    else:
        _print_summary(rep)
        issues: dict[str, int] = {}
        for i in rep["seo_issues"]:
            issues[i["issue"]] = issues.get(i["issue"], 0) + 1
        if issues:
            print("  issues: " + ", ".join(f"{k}={v}" for k, v in sorted(issues.items())))
        for g in rep["duplicates"]["exact"][:10]:
            print("  DUPLICATE " + " = ".join(g["urls"]))
        for g in rep["duplicates"]["near"][:10]:
            print("  NEAR-DUP  " + " ~ ".join(g["urls"]))
        for o in rep["sitemaps"]["orphans"][:20]:
            print(f"  ORPHAN    {o}")
    return 0


def configure_diff(p: Any) -> None:
    p.add_argument("a", type=int, help="older crawl id")
    p.add_argument("b", type=int, help="newer crawl id")
    p.add_argument("--json", action="store_true")


def run_diff(platform: Any, args: Any) -> int:
    d = _svc(platform).diff_crawls(args.a, args.b)
    if args.json:
        _print_json(d)
        return 0
    print(f"crawl {args.a} -> {args.b}: {d['summary']}")
    for u in d["added"][:50]:
        print(f"  + {u}")
    for u in d["removed"][:50]:
        print(f"  - {u}")
    for c in d["changed"][:50]:
        print(f"  ~ {c['url']} ({', '.join(c['changed'])})")
        if c["diff"]:
            print("    " + "\n    ".join(c["diff"].splitlines()[:30]))
    return 0


def configure_search(p: Any) -> None:
    p.add_argument("query")
    p.add_argument("--site", default=None)
    p.add_argument("--crawl", type=int, default=None)
    p.add_argument("--all-crawls", action="store_true", help="search every crawl, not only the latest per site")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", action="store_true")


def run_search(platform: Any, args: Any) -> int:
    res = _svc(platform).search(args.query, args.site, crawl_id=args.crawl, latest_only=not args.all_crawls,
                                limit=args.limit)
    if args.json:
        _print_json(res)
        return 0
    print(f"{res['total']} result(s)")
    for it in res["items"]:
        print(f"  [{it['crawl_id']}] {it['title'] or '(no title)'}\n      {it['url']}\n      {it['snippet'][:200]}")
    return 0


def configure_list(p: Any) -> None:
    p.add_argument("--site", default=None)
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--json", action="store_true")


def run_list(platform: Any, args: Any) -> int:
    rows = _svc(platform).list_crawls(args.site, limit=args.limit)
    if args.json:
        _print_json(rows)
        return 0
    for r in rows:
        print(f"{r['id']:>6}  {r['status']:<10} {r['site']:<40} pages={r['pages']}  {r['started_at'] or ''}")
    return 0


def configure_export(p: Any) -> None:
    from .report import EXPORT_KINDS
    p.add_argument("crawl_id", type=int)
    p.add_argument("kind", choices=EXPORT_KINDS)
    p.add_argument("--out", required=True, help="output file (.csv or .json)")


def run_export(platform: Any, args: Any) -> int:
    rows = _svc(platform).export_rows(args.crawl_id, args.kind)
    out = Path(args.out)
    if out.suffix.lower() == ".json":
        out.write_text(json.dumps(rows, indent=2, default=str, ensure_ascii=False), encoding="utf-8")
    else:
        with out.open("w", newline="", encoding="utf-8") as fh:
            cols = list(rows[0].keys()) if rows else []
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for r in rows:   # neutralise spreadsheet formula injection
                w.writerow({k: ("'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" else v) for k, v in r.items()})
    print(f"wrote {len(rows)} row(s) to {out}")
    return 0


def register_commands(platform: Any) -> None:
    r = platform.cli.register_command
    r("crawl", configure_crawl, run_crawl, help="Crawl a website (queue a job, or --wait)")
    r("crawl-report", configure_report, run_report, help="Show a crawl report")
    r("crawl-diff", configure_diff, run_diff, help="Compare two crawls (change detection)")
    r("crawl-search", configure_search, run_search, help="Full-text search crawled pages")
    r("crawl-list", configure_list, run_list, help="List crawls")
    r("crawl-export", configure_export, run_export, help="Export crawl data as CSV/JSON")

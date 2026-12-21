"""CLI commands: ``search``, ``er-review``, ``conflicts``."""

from __future__ import annotations

import json
from typing import Any

from webcheck_pro.platform.cli_registry import cli_actor

from .query import QueryError


def _svc(platform: Any):
    from . import get_service
    return get_service(platform)


def configure_search(p) -> None:
    p.add_argument("query", nargs="?", default="", help="query (see docs/ANALYSIS.md)")
    p.add_argument("-t", "--type", action="append", dest="types", help="record type / namespace (repeatable)")
    p.add_argument("--sort", default=None)
    p.add_argument("--page", type=int, default=1)
    p.add_argument("--size", type=int, default=20)
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--parse", action="store_true", help="only parse and show the normalised query")


def run_search(platform: Any, args) -> int:
    svc = _svc(platform)
    if args.parse:
        res = svc.parse(args.query)
        print(json.dumps(res, indent=2, default=str))
        return 0 if res["ok"] else 2
    try:
        res = svc.search(args.query, args.types, sort=args.sort, page=args.page, page_size=args.size,
                         actor=cli_actor())
    except QueryError as e:
        print(f"query error: {e.message}\n{e.context()}" + (f"\nhint: {e.hint}" if e.hint else ""))
        return 2
    if args.json:
        print(json.dumps(res, indent=2, default=str))
        return 0
    est = "~" if res["total_is_estimate"] else ""
    print(f"{est}{res['total']} result(s) for {res['normalized']!r} ({res['took_ms']} ms)")
    for r in res["results"]:
        ver = "verified" if r["verified"] else "unconfirmed"
        print(f"  {r['score']:.3f}  conf={r['confidence']:.2f} {ver:<11} [{r['namespace']}] {r['title']}")
        srcs = sorted({p.get("source", "") for p in r["provenance"]})
        if srcs:
            print(f"         sources: {', '.join(s for s in srcs if s)}")
    return 0


def configure_review(p) -> None:
    sub = p.add_subparsers(dest="action", required=True)
    ls = sub.add_parser("list", help="pending candidate pairs")
    ls.add_argument("--status", default="pending")
    ls.add_argument("--limit", type=int, default=20)
    r = sub.add_parser("run", help="generate candidates (runs the resolution job inline)")
    r.add_argument("--type", default="organisation")
    sh = sub.add_parser("show")
    sh.add_argument("id", type=int)
    for name in ("confirm", "reject"):
        c = sub.add_parser(name)
        c.add_argument("id", type=int)
        c.add_argument("--note", default="")
    u = sub.add_parser("unmerge", help="revert a merge event")
    u.add_argument("event", type=int)
    u.add_argument("--reason", default="")


def run_review(platform: Any, args) -> int:
    svc = _svc(platform)
    actor = cli_actor()
    if args.action == "run":
        print(json.dumps(svc.resolve_now(args.type, actor=actor)))
    elif args.action == "list":
        for c in svc.list_candidates(args.status, limit=args.limit):
            a, b = c["record_a"] or {}, c["record_b"] or {}
            print(f"#{c['id']:<6} {c['score']:.3f}  {a.get('title')!r} [{a.get('source')}]  <->  "
                  f"{b.get('title')!r} [{b.get('source')}]")
    elif args.action == "show":
        print(json.dumps(svc.get_candidate(args.id), indent=2, default=str))
    elif args.action == "confirm":
        print(json.dumps(svc.confirm_candidate(args.id, actor=actor, note=args.note)))
    elif args.action == "reject":
        svc.reject_candidate(args.id, actor=actor, note=args.note)
        print(f"candidate {args.id} rejected")
    elif args.action == "unmerge":
        print(json.dumps(svc.unmerge(args.event, actor=actor, reason=args.reason)))
    return 0


def configure_conflicts(p) -> None:
    sub = p.add_subparsers(dest="action", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--status", default="open")
    ls.add_argument("--severity", default=None)
    ls.add_argument("--limit", type=int, default=50)
    d = sub.add_parser("detect")
    d.add_argument("--type", default=None)
    r = sub.add_parser("resolve")
    r.add_argument("id", type=int)
    r.add_argument("action_name", choices=["pick", "all_valid", "dismiss", "annotate", "reopen"])
    r.add_argument("--value", default=None)
    r.add_argument("--note", default="")


def run_conflicts(platform: Any, args) -> int:
    svc = _svc(platform)
    if args.action == "detect":
        print(json.dumps(svc.detect_conflicts(args.type, actor=cli_actor())))
    elif args.action == "list":
        for c in svc.list_conflicts(args.status, severity=args.severity, limit=args.limit):
            vals = " | ".join(f"{v['value']!r} ({', '.join(s['source'] for s in v['sources'])})" for v in c["values"])
            print(f"#{c['id']:<6} {c['severity']:<6} {c['entity']:<10} {c['field']}: {vals}")
    else:
        print(json.dumps(svc.resolve_conflict(args.id, args.action_name, actor=cli_actor(), value=args.value,
                                              note=args.note), default=str))
    return 0

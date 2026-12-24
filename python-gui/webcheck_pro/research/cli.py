"""CLI commands: research-search, research-show, research-verify-provider, research-directory, workspace."""

from __future__ import annotations

import json
import sys
from typing import Any

from ..platform.cli_registry import cli_actor
from ..platform.connectors import ConnectorNotReady
from ..platform.security import Principal
from .connectors import ResearchError


def _p() -> Principal:
    return Principal(cli_actor(), None, ("admin",), frozenset({"*"}), via="local")


def _dump(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def conf_search(ap: Any) -> None:
    ap.add_argument("query")
    ap.add_argument("--sources", help="comma separated connector names (default: all organisation sources)")
    ap.add_argument("--jurisdiction")
    ap.add_argument("--country")
    ap.add_argument("--state")
    ap.add_argument("--city")
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--json", action="store_true")


def run_search(platform: Any, args: Any) -> int:
    out = platform.research.search_organisations(
        args.query, sources=args.sources.split(",") if args.sources else None, jurisdiction=args.jurisdiction,
        country=args.country, state=args.state, city=args.city, limit=args.limit, principal=_p())
    if args.json:
        _dump(out.to_dict())
        return 0
    for res in out.results.values():
        print(f"== {res.label} [{res.state}]" + (f" {res.message}" if res.message else ""))
        for r in res.records:
            ids = ", ".join(f"{k}={v}" for k, v in r.identifiers.items())
            loc = r.addresses[0].one_line() if r.addresses else ""
            print(f"  {r.source}:{r.source_id}  {r.name}  ({ids}) {loc}")
    return 0


def conf_show(ap: Any) -> None:
    ap.add_argument("source", help="connector name, or 'saved' to show a stored organisation id")
    ap.add_argument("id")
    ap.add_argument("--save", action="store_true", help="store the result locally")
    ap.add_argument("--workspace", type=int)
    ap.add_argument("--json", action="store_true")


def run_show(platform: Any, args: Any) -> int:
    svc = platform.research
    try:
        if args.source == "saved":
            _dump(svc.get_organisation(int(args.id), principal=_p()))
            return 0
        bundle = svc.fetch_organisation(args.source, args.id, principal=_p())
        if args.save:
            oid = svc.save_bundle(bundle, workspace_id=args.workspace, principal=_p())
            print(f"saved as organisation {oid}", file=sys.stderr)
    except (ResearchError, ConnectorNotReady, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if args.json:
        _dump(bundle.to_dict())
    else:
        o = bundle.organisation
        print(f"{o.name}  [{o.source}:{o.source_id}]  {o.status}  verification={o.verification}")
        for k, v in o.identifiers.items():
            print(f"  {k}: {v}")
        for a in o.addresses:
            print(f"  {a.type}: {a.one_line()}")
        for r in bundle.relationships:
            print(f"  rel {r.kind}: {r.parent.name} -> {r.child.name}")
        for r in bundle.roles:
            print(f"  role: {r.person_name} – {r.role_title} {r.appointed_on}..{r.resigned_on}")
        for w in bundle.warnings:
            print(f"  ! {w}")
    return 0


def conf_verify(ap: Any) -> None:
    ap.add_argument("--npi")
    ap.add_argument("--first-name")
    ap.add_argument("--last-name")
    ap.add_argument("--state")


def run_verify(platform: Any, args: Any) -> int:
    try:
        res = platform.research.verify_provider(npi=args.npi, first_name=args.first_name, last_name=args.last_name,
                                                state=args.state, principal=_p())
    except (ResearchError, ConnectorNotReady) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    _dump([r.to_dict() for r in res])
    return 0


def conf_workspace(ap: Any) -> None:
    sub = ap.add_subparsers(dest="ws_cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("name")
    c.add_argument("--description", default="")
    c.add_argument("--purpose", default="")
    sub.add_parser("list")
    s = sub.add_parser("show")
    s.add_argument("id", type=int)
    a = sub.add_parser("add")
    a.add_argument("id", type=int)
    a.add_argument("type", choices=["organisation", "role", "publication", "note", "search", "url", "source_record"])
    a.add_argument("ref", nargs="?", default="")
    a.add_argument("--note", default="")
    sh = sub.add_parser("share")
    sh.add_argument("id", type=int)
    sh.add_argument("grantee", help="user:<name> or role:<role>")
    sh.add_argument("--access", default="read", choices=["read", "write", "none"])


def run_workspace(platform: Any, args: Any) -> int:
    svc = platform.research
    p = _p()
    if args.ws_cmd == "create":
        print(svc.create_workspace(args.name, description=args.description, purpose=args.purpose, principal=p))
    elif args.ws_cmd == "list":
        for w in svc.list_workspaces(principal=p):
            print(f"{w['id']:>5}  {w['name']}  owner={w['owner']}  items={w['items']}")
    elif args.ws_cmd == "show":
        _dump(svc.get_workspace(args.id, principal=p))
    elif args.ws_cmd == "add":
        print(svc.add_to_workspace(args.id, args.type, args.ref, note=args.note, principal=p))
    elif args.ws_cmd == "share":
        svc.share_workspace(args.id, args.grantee, args.access, principal=p)
    return 0


def conf_directory(ap: Any) -> None:
    sub = ap.add_subparsers(dest="dir_cmd", required=True)
    sub.add_parser("list")
    a = sub.add_parser("add")
    a.add_argument("name")
    a.add_argument("--label", default="")
    a.add_argument("--base-url", required=True)
    a.add_argument("--paths", required=True, help="comma separated glob patterns, e.g. /members/*")
    a.add_argument("--extraction", required=True, help="JSON extraction rules (see docs/RESEARCH_SOURCES.md)")
    a.add_argument("--reliability", type=float, default=0.6)
    a.add_argument("--terms-note", default="")
    a.add_argument("--acknowledge-terms", action="store_true")
    r = sub.add_parser("remove")
    r.add_argument("name")
    f = sub.add_parser("fetch")
    f.add_argument("name")
    f.add_argument("url")
    f.add_argument("--no-save", action="store_true")


def run_directory(platform: Any, args: Any) -> int:
    svc = platform.research
    try:
        if args.dir_cmd == "list":
            _dump(svc.list_directories())
        elif args.dir_cmd == "add":
            svc.register_directory(args.name, args.label or args.name, args.base_url, args.paths.split(","),
                                   json.loads(args.extraction), reliability=args.reliability, terms_note=args.terms_note,
                                   acknowledge_terms=args.acknowledge_terms, principal=_p())
        elif args.dir_cmd == "remove":
            svc.remove_directory(args.name, principal=_p())
        elif args.dir_cmd == "fetch":
            _dump(svc.fetch_directory_page(args.name, args.url, save=not args.no_save, principal=_p()))
    except (ResearchError, ConnectorNotReady, KeyError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


def register_cli(platform: Any) -> None:
    c = platform.cli
    c.register_command("research-search", conf_search, run_search, help="Search organisations in research sources")
    c.register_command("research-show", conf_show, run_show, help="Fetch (and optionally save) an organisation")
    c.register_command("research-verify-provider", conf_verify, run_verify,
                       help="NPPES licence verification (exact NPI, or first+last name+state)")
    c.register_command("research-directory", conf_directory, run_directory, help="Manage/fetch approved directories")
    c.register_command("workspace", conf_workspace, run_workspace, help="Investigation workspaces")

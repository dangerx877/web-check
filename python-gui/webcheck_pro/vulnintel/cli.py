"""CLI: vuln-sync, vuln-search, vuln-show, vuln-match, asset add/list/show/delete, component add/list,
sbom import/export, scan-import, vuln-status."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from webcheck_pro.platform.cli_registry import cli_actor


def _svc(platform: Any):
    from .service import VulnIntelService
    return VulnIntelService(platform)


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str, ensure_ascii=False))


def register_commands(platform: Any) -> None:
    reg = platform.cli.register_command

    def c_sync(p: argparse.ArgumentParser) -> None:
        p.add_argument("source", nargs="?", default="all", help="kev|epss|nvd|cvelist|osv|ghsa|cwe|all")
        p.add_argument("--background", action="store_true", help="queue jobs instead of running now")
        p.add_argument("--full", action="store_true", help="ignore cursors / ETags (full re-download)")
        p.add_argument("--ecosystem", action="append", help="OSV ecosystem(s), default: those in the inventory")
        p.add_argument("--cve", action="append", help="fetch only these CVE ids (nvd / cvelist / epss)")

    def r_sync(platform: Any, a: argparse.Namespace) -> int:
        payload: dict[str, Any] = {}
        if a.full:
            payload["full"] = True
        if a.ecosystem:
            payload["ecosystems"] = a.ecosystem
        if a.cve:
            payload["cve_ids"] = a.cve
            payload["cves"] = a.cve
        _print(_svc(platform).sync(a.source, payload, background=a.background, actor=cli_actor(),
                                   progress=lambda f, m: print(f"[{f * 100:5.1f}%] {m}", file=sys.stderr)))
        return 0

    reg("vuln-sync", c_sync, r_sync, help="Synchronise vulnerability sources")

    def c_search(p: argparse.ArgumentParser) -> None:
        p.add_argument("query", nargs="?", default="")
        p.add_argument("--severity", action="append")
        p.add_argument("--kev", action="store_true")
        p.add_argument("--epss-min", type=float)
        p.add_argument("--cvss-min", type=float)
        p.add_argument("--cwe")
        p.add_argument("--vendor")
        p.add_argument("--product")
        p.add_argument("--ecosystem")
        p.add_argument("--since", dest="published_from")
        p.add_argument("--until", dest="published_to")
        p.add_argument("--sort", default="", choices=["", "published", "cvss", "epss", "modified"])
        p.add_argument("--limit", type=int, default=20)
        p.add_argument("--json", action="store_true")

    def r_search(platform: Any, a: argparse.Namespace) -> int:
        res = _svc(platform).search(a.query, severity=a.severity, kev=True if a.kev else None, epss_min=a.epss_min,
                                    cvss_min=a.cvss_min, cwe=a.cwe, vendor=a.vendor, product=a.product,
                                    ecosystem=a.ecosystem, published_from=a.published_from,
                                    published_to=a.published_to, sort=a.sort, limit=a.limit)
        if a.json:
            _print(res)
            return 0
        print(f"{res['total']} result(s)")
        for v in res["items"]:
            epss = f"{v['epss']:.3f}" if v["epss"] is not None else "-"
            print(f"{v['vuln_id']:<22} {v['severity']:<8} CVSS {v['cvss_score'] if v['cvss_score'] is not None else '-':<4} "
                  f"EPSS {epss:<6} {'KEV ' if v['kev'] else ''}{(v['title'] or '')[:70]}")
        return 0

    reg("vuln-search", c_search, r_search, help="Search the offline vulnerability database")

    def c_show(p: argparse.ArgumentParser) -> None:
        p.add_argument("id")
        p.add_argument("--history", action="store_true")

    def r_show(platform: Any, a: argparse.Namespace) -> int:
        svc = _svc(platform)
        v = svc.get_vuln(a.id)
        if v is None:
            print(f"{a.id} not found in the local database (run vuln-sync)", file=sys.stderr)
            return 1
        if a.history:
            v["history"] = svc.history(v["vuln_id"])
        _print(v)
        return 0

    reg("vuln-show", c_show, r_show, help="Show a vulnerability record")

    def c_match(p: argparse.ArgumentParser) -> None:
        p.add_argument("--asset")
        p.add_argument("--list", action="store_true", help="list open matches after matching")

    def r_match(platform: Any, a: argparse.Namespace) -> int:
        svc = _svc(platform)
        _print(svc.run_matching(a.asset, actor=cli_actor()))
        if a.list:
            for m in svc.list_matches(asset_id=a.asset, status="open")["items"]:
                print(f"{m['priority_label']} {m['priority_score']:5.1f} {m['vuln_id']:<20} {m['asset']}: {m['component']}"
                      f" ({m['method']}, conf {m['confidence']})")
        return 0

    reg("vuln-match", c_match, r_match, help="Match the inventory against the vulnerability database")

    def c_status(p: argparse.ArgumentParser) -> None:
        pass

    reg("vuln-status", c_status, lambda platform, a: (_print(_svc(platform).sync_status()), 0)[1],
        help="Show vulnerability source sync status")

    def c_asset(p: argparse.ArgumentParser) -> None:
        sub = p.add_subparsers(dest="action", required=True)
        ad = sub.add_parser("add")
        ad.add_argument("name")
        ad.add_argument("--authorization", required=True, help="why you are authorised to assess this asset")
        ad.add_argument("--owner", default="")
        ad.add_argument("--criticality", default="medium", choices=["low", "medium", "high", "critical"])
        ad.add_argument("--environment", default="production")
        ad.add_argument("--exposure", default="internal")
        ad.add_argument("--tag", action="append")
        sub.add_parser("list")
        sh = sub.add_parser("show")
        sh.add_argument("asset")
        de = sub.add_parser("delete")
        de.add_argument("asset")

    def r_asset(platform: Any, a: argparse.Namespace) -> int:
        svc = _svc(platform)
        if a.action == "add":
            _print(svc.add_asset(a.name, authorization_note=a.authorization, owner=a.owner, criticality=a.criticality,
                                 environment=a.environment, exposure=a.exposure, tags=a.tag or [], actor=cli_actor()))
        elif a.action == "list":
            for x in svc.list_assets():
                print(f"{x['id']:>4} {x['name']:<30} {x['criticality']:<8} {x['exposure']:<9} "
                      f"components={x['components']} open={x['open_matches']}")
        elif a.action == "show":
            aid = svc.resolve_asset_id(a.asset)
            _print({"asset": svc.get_asset(aid), "components": svc.list_components(aid),
                    "summary": svc.risk_summary(aid)})
        else:
            svc.delete_asset(svc.resolve_asset_id(a.asset), actor=cli_actor())
            print("deleted")
        return 0

    reg("asset", c_asset, r_asset, help="Manage owned / authorised assets")

    def c_comp(p: argparse.ArgumentParser) -> None:
        sub = p.add_subparsers(dest="action", required=True)
        ad = sub.add_parser("add")
        ad.add_argument("asset")
        ad.add_argument("--product", default="")
        ad.add_argument("--vendor", default="")
        ad.add_argument("--version", default="")
        ad.add_argument("--cpe", default="")
        ad.add_argument("--purl", default="")
        ls = sub.add_parser("list")
        ls.add_argument("asset", nargs="?")

    def r_comp(platform: Any, a: argparse.Namespace) -> int:
        svc = _svc(platform)
        if a.action == "add":
            _print(svc.add_component(a.asset, vendor=a.vendor, product=a.product, version=a.version, cpe=a.cpe,
                                     purl=a.purl, actor=cli_actor()))
        else:
            _print(svc.list_components(a.asset))
        return 0

    reg("component", c_comp, r_comp, help="Manage software components of an asset")

    def c_sbom(p: argparse.ArgumentParser) -> None:
        sub = p.add_subparsers(dest="action", required=True)
        im = sub.add_parser("import")
        im.add_argument("asset")
        im.add_argument("file")
        im.add_argument("--keep", action="store_true", help="do not remove components missing from this SBOM")
        ex = sub.add_parser("export")
        ex.add_argument("asset")
        ex.add_argument("-o", "--output")

    def r_sbom(platform: Any, a: argparse.Namespace) -> int:
        svc = _svc(platform)
        if a.action == "import":
            _print(svc.import_sbom(a.asset, Path(a.file), replace=not a.keep, actor=cli_actor()))
        else:
            bom = svc.export_sbom(a.asset)
            text = json.dumps(bom, indent=2, ensure_ascii=False)
            if a.output:
                Path(a.output).write_text(text, encoding="utf-8")
                print(f"wrote {a.output}")
            else:
                print(text)
        return 0

    reg("sbom", c_sbom, r_sbom, help="Import CycloneDX/SPDX SBOMs, export CycloneDX 1.5 with VEX")

    def c_scan(p: argparse.ArgumentParser) -> None:
        p.add_argument("asset")
        p.add_argument("report", help="ScanReport JSON saved by the scanner")

    def r_scan(platform: Any, a: argparse.Namespace) -> int:
        _print(_svc(platform).import_scan_report(Path(a.report), a.asset, actor=cli_actor()))
        return 0

    reg("scan-import", c_scan, r_scan, help="Import scanner technology detections as asset components")

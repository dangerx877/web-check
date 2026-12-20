"""Passive subdomain enumeration (Certificate Transparency + passive DNS) with resolution.

Other modules may call ``get_subdomains(ctx)`` to reuse the (cached) list.
"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from webcheck_pro.core.models import Category, Intrusiveness
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json, polite_sleep

MAX_NAMES = 500
MAX_RESOLVE = 100
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


# ------------------------------------------------------------------ parsing (pure) --
def normalize_names(names, apex: str) -> list[str]:
    """Lower-case, strip wildcards/dots, keep only valid hostnames under apex. Sorted, deduped, capped."""
    apex = apex.lower().rstrip(".")
    out: set[str] = set()
    for raw in names:
        if len(out) >= MAX_NAMES * 4:
            break
        for n in str(raw).split("\n"):
            n = n.strip().lower().rstrip(".")
            while n.startswith("*."):
                n = n[2:]
            if not n or len(n) > 253 or "*" in n or n == apex or not n.endswith("." + apex):
                continue
            if all(_LABEL_RE.match(lab) for lab in n.split(".")):
                out.add(n)
    return sorted(out, key=lambda h: (h.count("."), h))[:MAX_NAMES]


def parse_crtsh(data, apex: str) -> list[str]:
    names = []
    for row in (data or [])[:20000]:
        if isinstance(row, dict):
            names.append(row.get("name_value", ""))
            names.append(row.get("common_name", ""))
    return normalize_names(names, apex)


def parse_certspotter(data, apex: str) -> list[str]:
    names = []
    for row in (data or [])[:5000]:
        if isinstance(row, dict):
            names.extend(row.get("dns_names", [])[:200])
    return normalize_names(names, apex)


def parse_hackertarget(text: str, apex: str) -> list[str]:
    t = (text or "").strip()
    if t.lower().startswith(("error", "api count")):
        raise RuntimeError(f"hackertarget: {t[:100]}")
    if "," not in t.split("\n", 1)[0]:
        return []
    return normalize_names((line.split(",", 1)[0] for line in t.splitlines()[:5000]), apex)


# ------------------------------------------------------------------- collection --
def _collect(ctx) -> dict:
    t = ctx.target
    if t.is_ip or t.is_private or "." not in t.host:
        return {"names": [], "sources": {}, "errors": {}, "applicable": False}
    apex = t.apex
    sources: dict[str, int] = {}
    errors: dict[str, str] = {}
    names: set[str] = set()

    def crtsh():
        return parse_crtsh(fetch_json(ctx, f"https://crt.sh/?q=%25.{apex}&output=json", tries=2, backoff=3.0,
                                      max_body=30_000_000), apex)

    def certspotter():
        return parse_certspotter(fetch_json(
            ctx, f"https://api.certspotter.com/v1/issuances?domain={apex}&include_subdomains=true&expand=dns_names",
            tries=1), apex)

    def hackertarget():
        r = ctx.get(f"https://api.hackertarget.com/hostsearch/?q={apex}", max_body=2_000_000, verify=True)
        if r.status != 200:
            raise RuntimeError(f"hackertarget: HTTP {r.status}")
        return parse_hackertarget(r.text, apex)

    def run(name, fn):
        try:
            found = fn()
            sources[name] = len(found)
            names.update(found)
            return True
        except Exception as e:  # noqa: BLE001
            errors[name] = str(e)[:200] or type(e).__name__
            return False

    ok_ct = run("crt.sh", crtsh)
    if not ok_ct:
        ctx.check_cancelled()
        polite_sleep(ctx, 0.5)
        run("certspotter", certspotter)
    ctx.check_cancelled()
    run("hackertarget", hackertarget)
    return {"names": normalize_names(names, apex), "sources": sources, "errors": errors, "applicable": True}


def collect_subdomains(ctx) -> dict:
    """Cached {"names", "sources", "errors", "applicable"} for this scan."""
    return ctx.memo("subdomains", lambda: _collect(ctx))


def get_subdomains(ctx) -> list[str]:
    """Cached list of passively discovered subdomains of the target's apex ([] if none / not applicable)."""
    try:
        return list(collect_subdomains(ctx)["names"])
    except Exception:  # noqa: BLE001 - e.g. cancelled
        return []


def resolve_names(ctx, names: list[str]) -> dict[str, dict]:
    def one(n):
        if ctx.cancel_event.is_set():
            return n, {"a": [], "cname": [], "error": "cancelled"}
        rec = {"a": [], "cname": []}
        try:
            rec["cname"] = [c.rstrip(".") for c in ctx.dns(n, "CNAME")]
            rec["a"] = ctx.dns(n, "A")
        except Exception as e:  # noqa: BLE001
            rec["error"] = type(e).__name__
        return n, rec
    with ThreadPoolExecutor(max_workers=20) as ex:
        return dict(ex.map(one, names[:MAX_RESOLVE]))


@register
class Subdomains(BaseModule):
    name = "subdomains"
    label = "Subdomains"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Passive subdomain discovery from Certificate Transparency (crt.sh, Certspotter) and HackerTarget."
    third_party = True
    order = 75

    def run(self):
        info = collect_subdomains(self.ctx)
        if not info["applicable"]:
            raise Skip("subdomain enumeration needs a public domain name")
        if not info["sources"]:
            raise RuntimeError("all sources failed: " + "; ".join(f"{k}: {v}" for k, v in info["errors"].items()))
        names = info["names"]
        resolved = resolve_names(self.ctx, names)
        self.ctx.check_cancelled()
        live = [n for n, r in resolved.items() if r["a"] or r["cname"]]
        return {
            "apex": self.ctx.target.apex,
            "count": len(names),
            "sources": info["sources"],
            "source_errors": info["errors"],
            "resolved_checked": len(resolved),
            "live_count": len(live),
            "subdomains": [{"name": n, **resolved.get(n, {"a": [], "cname": [], "unresolved": "not checked"})}
                           for n in names],
        }

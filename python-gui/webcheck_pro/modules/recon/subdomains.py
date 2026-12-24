"""Passive subdomain enumeration (Certificate Transparency + passive DNS) with resolution.

Other modules may call ``get_subdomains(ctx)`` to reuse the (cached) list.

Sources (all key-less, compare subfinder's ``NoKey`` / ``OptionalKey`` sources):
  crt.sh (CT, deduplicated JSON), Certspotter (CT, fallback when crt.sh fails), HackerTarget hostsearch,
  AnubisDB and subdomain.center. Endpoints as used by projectdiscovery/subfinder (MIT licence).

Accuracy measures (compare amass / dnsx):
  * every name is normalised and must lie inside the scan scope (third-party data is untrusted);
  * the scope is the registrable domain, except on shared hosting suffixes (``github.io``,
    ``herokuapp.com``, ...) where it is the target's own site, so a scan of ``alice.github.io`` does not
    enumerate every GitHub Pages site;
  * wildcard DNS is detected per parent zone with random labels; names that only resolve to the
    wildcard answer are marked ``wildcard`` and not counted as live.

Active part: a small, documented DNS wordlist (``WORDLIST``, 64 labels) is resolved only when the user
confirmed authorisation and the profile allows ACTIVE checks.
"""

from __future__ import annotations

import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from webcheck_pro.core.context import ScanCancelled
from webcheck_pro.core.models import Category, Intrusiveness
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json, polite_sleep

MAX_NAMES = 500
MAX_RESOLVE = 150
MAX_WILDCARD_ZONES = 15
MAX_RAW_ROWS = 20000
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")

# Shared-hosting suffixes on which every customer gets a sub-domain (a few private entries of the
# Public Suffix List). On these the scope is the customer's own site, never the provider's domain.
SHARED_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "herokuapp.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "azurewebsites.net", "cloudapp.net", "azurestaticapps.net", "blogspot.com", "wordpress.com",
    "tumblr.com", "myshopify.com", "appspot.com", "web.app", "firebaseapp.com", "cloudfront.net",
    "readthedocs.io", "surge.sh", "ngrok.io", "ngrok.app", "fly.dev", "onrender.com", "glitch.me",
    "bitbucket.io", "pantheonsite.io", "ghost.io", "wixsite.com", "webflow.io", "s3.amazonaws.com",
    "elasticbeanstalk.com", "translate.goog", "repl.co", "deno.dev", "neocities.org", "weebly.com",
})

# Small wordlist for the optional (authorised, ACTIVE) DNS check: common service names only.
WORDLIST = (
    "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2", "vpn", "remote", "portal",
    "intranet", "admin", "api", "app", "apps", "dev", "test", "staging", "stage", "uat", "qa", "beta",
    "demo", "sandbox", "preprod", "prod", "cdn", "static", "assets", "img", "images", "media", "files",
    "download", "docs", "help", "support", "status", "blog", "shop", "store", "git", "gitlab", "jenkins",
    "ci", "jira", "confluence", "wiki", "sso", "auth", "login", "id", "m", "mobile", "autodiscover",
    "cpanel", "ftp", "sftp", "db", "monitor", "grafana", "old",
)


# ------------------------------------------------------------------ scope (pure) --
def scope_domain(target) -> str:
    """The domain whose subdomains belong to this scan (registrable domain, or the customer's own site
    on a shared hosting suffix)."""
    host = target.host.lower().rstrip(".")
    labels = host.split(".")
    for i in range(1, len(labels)):
        if ".".join(labels[i:]) in SHARED_SUFFIXES:
            return ".".join(labels[i - 1:])
    return target.apex


def _to_ascii(name: str) -> str:
    if name.isascii():
        return name
    try:
        return name.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return ""


# ------------------------------------------------------------------ parsing (pure) --
def normalize_names(names, apex: str) -> list[str]:
    """Lower-case, strip wildcards/dots, keep only valid hostnames under apex. Sorted, deduped, capped.

    Values may hold several names separated by whitespace (crt.sh ``name_value`` uses newlines, also CRLF).
    E-mail SANs, IP addresses outside the scope, inner wildcards and invalid labels are dropped."""
    apex = apex.lower().rstrip(".")
    out: set[str] = set()
    for raw in names:
        if len(out) >= MAX_NAMES * 4:
            break
        for n in str(raw or "")[:100_000].split():
            n = _to_ascii(n.strip().lower().rstrip("."))
            while n.startswith("*."):
                n = n[2:]
            if not n or len(n) > 253 or "*" in n or n == apex or not n.endswith("." + apex):
                continue
            if all(_LABEL_RE.match(lab) for lab in n.split(".")):
                out.add(n)
    return sorted(out, key=lambda h: (h.count("."), h))[:MAX_NAMES]


def parse_crtsh(data, apex: str) -> list[str]:
    if data is not None and not isinstance(data, list):
        raise RuntimeError("crt.sh: unexpected response format")
    names = []
    for row in (data or [])[:MAX_RAW_ROWS]:
        if isinstance(row, dict):
            names.append(row.get("name_value", ""))
            names.append(row.get("common_name", ""))
    return normalize_names(names, apex)


def parse_certspotter(data, apex: str) -> list[str]:
    if data is not None and not isinstance(data, list):
        raise RuntimeError("certspotter: unexpected response format")
    names = []
    for row in (data or [])[:5000]:
        if isinstance(row, dict) and isinstance(row.get("dns_names"), list):
            names.extend(row["dns_names"][:200])
    return normalize_names(names, apex)


def parse_hackertarget(text: str, apex: str) -> list[str]:
    t = (text or "").strip()
    if t.lower().startswith(("error", "api count")):
        raise RuntimeError(f"hackertarget: {t[:100]}")
    if "," not in t.split("\n", 1)[0]:
        return []
    return normalize_names((line.split(",", 1)[0] for line in t.splitlines()[:5000]), apex)


def parse_name_list(data, apex: str, source: str = "source") -> list[str]:
    """JSON array of host names (AnubisDB, subdomain.center). Error objects raise."""
    if data is None:
        return []
    if isinstance(data, dict):
        msg = data.get("error") or data.get("message") or "error object"
        raise RuntimeError(f"{source}: {str(msg)[:100]}")  # noqa: TRY004 - reported per source
    if not isinstance(data, list):
        raise RuntimeError(f"{source}: unexpected response format")  # noqa: TRY004 - reported per source
    return normalize_names((x for x in data[:MAX_RAW_ROWS] if isinstance(x, str)), apex)


def merge_sources(found: dict[str, list[str]], apex: str) -> tuple[list[str], dict[str, list[str]]]:
    """Union of per-source names (capped) plus provenance {name: [sources]} (pure)."""
    names = normalize_names((n for lst in found.values() for n in lst), apex)
    keep = set(names)
    prov: dict[str, list[str]] = {n: [] for n in names}
    for src in sorted(found):
        for n in found[src]:
            if n in keep and src not in prov[n]:
                prov[n].append(src)
    return names, prov


def is_wildcard_answer(rec: dict, wildcard: dict | None) -> bool:
    """True when a resolved name only returns its parent zone's wildcard answer (pure)."""
    if not wildcard or not (rec.get("a") or rec.get("cname")):
        return False
    if rec.get("cname") and wildcard.get("cname"):
        return rec["cname"][-1:] == wildcard["cname"][-1:] or set(rec["cname"]) <= set(wildcard["cname"])
    if rec.get("cname"):
        return False
    return bool(wildcard.get("a")) and set(rec["a"]) <= set(wildcard["a"])


# ------------------------------------------------------------------- DNS helpers --
def wildcard_for(ctx, zone: str) -> dict | None:
    """Wildcard answer of ``*.zone`` ({"a": [...], "cname": [...]}) or None (two random labels, cached)."""
    def probe():
        a: set[str] = set()
        cname: list[str] = []
        for _ in range(2):
            name = f"wcp-{secrets.token_hex(6)}.{zone}"
            try:
                c = [x.rstrip(".").lower() for x in ctx.dns(name, "CNAME")]
                ips = ctx.dns(name, "A")
            except Exception:  # noqa: BLE001, S112 - timeouts are not wildcard evidence
                continue
            a.update(ips)
            for x in c:
                if x not in cname:
                    cname.append(x)
        return {"a": sorted(a), "cname": cname} if (a or cname) else None
    try:
        return ctx.memo(f"subdomains:wildcard:{zone}", probe)
    except Exception:  # noqa: BLE001
        return None


def _resolve_one(ctx, n: str) -> dict:
    if ctx.cancel_event.is_set():
        return {"a": [], "cname": [], "error": "cancelled"}
    rec: dict = {"a": [], "cname": []}
    try:
        rec["cname"] = [c.rstrip(".").lower() for c in ctx.dns(n, "CNAME")]
        rec["a"] = ctx.dns(n, "A")
        if not rec["a"] and not rec["cname"]:
            aaaa = ctx.dns(n, "AAAA")
            if aaaa:
                rec["aaaa"] = aaaa
    except Exception as e:  # noqa: BLE001
        rec["error"] = type(e).__name__
    return rec


def _is_live(rec: dict) -> bool:
    return bool(rec.get("a") or rec.get("cname") or rec.get("aaaa"))


def resolve_names(ctx, names: list[str]) -> dict[str, dict]:
    """Resolve up to MAX_RESOLVE names and mark answers that only come from a wildcard record."""
    with ThreadPoolExecutor(max_workers=20) as ex:
        resolved = dict(zip(names[:MAX_RESOLVE], ex.map(lambda n: _resolve_one(ctx, n), names[:MAX_RESOLVE])))
    parents: dict[str, int] = {}
    for n, rec in resolved.items():
        if _is_live(rec):
            p = n.split(".", 1)[1]
            parents[p] = parents.get(p, 0) + 1
    zones = sorted(parents, key=lambda p: (-parents[p], p))[:MAX_WILDCARD_ZONES]
    wild = {z: wildcard_for(ctx, z) for z in zones}
    for n, rec in resolved.items():
        p = n.split(".", 1)[1]
        if wild.get(p) and is_wildcard_answer(rec, wild[p]):
            rec["wildcard"] = True
    return resolved


# ------------------------------------------------------------------- collection --
def _wordlist_names(ctx, scope: str) -> list[str]:
    """Resolve WORDLIST under scope (authorised ACTIVE scans only); drops wildcard-only answers."""
    wild = wildcard_for(ctx, scope)
    cands = [f"{w}.{scope}" for w in WORDLIST]
    with ThreadPoolExecutor(max_workers=10) as ex:
        recs = list(ex.map(lambda n: _resolve_one(ctx, n), cands))
    return [n for n, r in zip(cands, recs) if _is_live(r) and not is_wildcard_answer(r, wild)]


def _collect(ctx) -> dict:
    t = ctx.target
    if t.is_ip or t.is_private or "." not in t.host:
        return {"names": [], "sources": {}, "errors": {}, "applicable": False, "provenance": {}}
    scope = scope_domain(t)
    q = quote(scope, safe="")
    errors: dict[str, str] = {}
    found: dict[str, list[str]] = {}

    def crtsh():
        return parse_crtsh(fetch_json(ctx, f"https://crt.sh/?q=%25.{q}&output=json&deduplicate=Y", tries=2,
                                      backoff=3.0, max_body=30_000_000), scope)

    def certspotter():
        return parse_certspotter(fetch_json(
            ctx, f"https://api.certspotter.com/v1/issuances?domain={q}&include_subdomains=true&expand=dns_names",
            tries=1), scope)

    def hackertarget():
        r = ctx.get(f"https://api.hackertarget.com/hostsearch/?q={q}", max_body=2_000_000, verify=True)
        if r.status != 200:
            raise RuntimeError(f"hackertarget: HTTP {r.status}")
        return parse_hackertarget(r.text, scope)

    def anubis():
        return parse_name_list(fetch_json(ctx, f"https://anubisdb.com/anubis/subdomains/{q}", tries=1),
                               scope, "anubis")

    def subdomain_center():
        return parse_name_list(fetch_json(ctx, f"https://api.subdomain.center/?domain={q}", tries=1),
                               scope, "subdomain.center")

    def run(name, fn):
        try:
            found[name] = fn()
            return True
        except ScanCancelled:
            raise
        except Exception as e:  # noqa: BLE001
            errors[name] = str(e)[:200] or type(e).__name__
            return False

    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {name: ex.submit(run, name, fn) for name, fn in (
            ("crt.sh", crtsh), ("hackertarget", hackertarget), ("anubis", anubis),
            ("subdomain.center", subdomain_center))}
        ok_ct = futs["crt.sh"].result()
        for f in futs.values():
            f.result()
    if not ok_ct:
        ctx.check_cancelled()
        polite_sleep(ctx, 0.5)
        run("certspotter", certspotter)
    cfg = ctx.config
    wordlist_used = bool(cfg.authorized and cfg.max_level >= Intrusiveness.ACTIVE)
    if wordlist_used:
        ctx.check_cancelled()
        run("dns-wordlist", lambda: _wordlist_names(ctx, scope))
    names, prov = merge_sources(found, scope)
    return {"names": names, "sources": {k: len(v) for k, v in found.items()}, "errors": errors,
            "applicable": True, "provenance": prov, "scope": scope, "wordlist_used": wordlist_used}


def collect_subdomains(ctx) -> dict:
    """Cached {"names", "sources", "errors", "applicable", "provenance", ...} for this scan."""
    return ctx.memo("subdomains", lambda: _collect(ctx))


def get_subdomains(ctx) -> list[str]:
    """Cached list of discovered subdomains of the scan scope ([] if none / not applicable)."""
    try:
        return list(collect_subdomains(ctx)["names"])
    except Exception:  # noqa: BLE001 - e.g. cancelled
        return []


@register
class Subdomains(BaseModule):
    name = "subdomains"
    label = "Subdomains"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("Passive subdomain discovery from Certificate Transparency (crt.sh, Certspotter), "
                   "HackerTarget, AnubisDB and subdomain.center, with wildcard-aware DNS resolution.")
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
        live = [n for n, r in resolved.items() if _is_live(r) and not r.get("wildcard")]
        wildcard_zones = sorted({n.split(".", 1)[1] for n, r in resolved.items() if r.get("wildcard")})
        prov = info.get("provenance", {})
        return {
            "apex": self.ctx.target.apex,
            "scope": info.get("scope", self.ctx.target.apex),
            "count": len(names),
            "sources": info["sources"],
            "source_errors": info["errors"],
            "wordlist_used": info.get("wordlist_used", False),
            "resolved_checked": len(resolved),
            "live_count": len(live),
            "wildcard_zones": wildcard_zones,
            "subdomains": [{"name": n, "sources": prov.get(n, []),
                            **resolved.get(n, {"a": [], "cname": [], "unresolved": "not checked"})}
                           for n in names],
        }

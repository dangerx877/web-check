"""HTTP -> HTTPS redirect behaviour, redirect-chain analysis and www / non-www canonicalisation.

The chain is followed hop by hop (each hop through ``ctx.request`` and therefore the scope/SSRF guard) so
that loops, HTTPS -> HTTP downgrades, cross-site hops, temporary redirects and over-long chains can be
reported even when the chain never completes. The final page is checked for client-side redirects
(``<meta http-equiv="refresh">`` and simple ``location = ...`` JavaScript), which plain HTTP clients miss.
"""

from __future__ import annotations

import re
import urllib.parse

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.core.target import Target
from webcheck_pro.modules._util import host_of

MAX_HOPS = 10
LONG_CHAIN = 3
PERMANENT = (301, 308)
TEMPORARY = (302, 303, 307)

# bounded, linear patterns (no nested quantifiers); applied to at most the first 200 kB of the page
_HTTP_EQUIV_REFRESH = re.compile(r"http-equiv\s*=\s*[\"']?refresh\b", re.I)
_META_CONTENT = re.compile(r"content\s*=\s*(?:\"([^\"]{0,600})\"|'([^']{0,600})'|([^\s>]{1,600}))", re.I)
_REFRESH_VALUE = re.compile(r"^\s*(\d{1,6})(?:\.\d*)?\s*(?:[;,]\s*(?:url\s*=\s*)?[\"']?([^\"']{0,500}))?", re.I)
_JS_REDIRECT = re.compile(
    r"(?:\b(?:window|document|top|self|parent)\s*\.\s*)?\blocation(?:\s*\.\s*href)?\s*=\s*[\"']([^\"'\s]{1,500})[\"']"
    r"|\blocation\s*\.\s*(?:replace|assign)\s*\(\s*[\"']([^\"'\s]{1,500})[\"']", re.I)


def parse_history(history: list[str]) -> list[dict]:
    """Turn Response.history entries ('301 http://a/ -> https://a/') into dicts."""
    out = []
    for h in history[:20]:
        status, _, rest = h.partition(" ")
        src, _, dst = rest.partition(" -> ")
        out.append({"status": int(status) if status.isdigit() else None, "from": src, "to": dst})
    return out


def site_of(url_or_host: str) -> str:
    """Registrable domain (best effort, same heuristic as Target.apex)."""
    h = host_of(url_or_host) if "://" in url_or_host else url_or_host.lower()
    if not h:
        return ""
    try:
        return Target.parse(h).apex
    except Exception:  # noqa: BLE001
        return h


def analyse_chain(start_url: str, chain: list[dict], final_url: str, *, loop: bool = False,
                  too_many: bool = False) -> dict:
    start_host = host_of(start_url)
    start_site = site_of(start_url)
    first = chain[0] if chain else None
    downgrades = [c for c in chain if str(c.get("from", "")).startswith("https://")
                  and str(c.get("to", "")).startswith("http://")]
    cross = []
    for c in chain:
        s = site_of(str(c.get("to", "")))
        if s and s != start_site and s not in cross:
            cross.append(s)
    statuses = [c.get("status") for c in chain]
    return {
        "start": start_url,
        "final_url": final_url,
        "hops": len(chain),
        "redirects_to_https": final_url.startswith("https://") and not loop,
        "first_hop_https_same_host": bool(first and first["to"].startswith("https://")
                                          and host_of(first["to"]) == start_host),
        "first_hop_off_host": bool(first and host_of(first["to"]) not in (start_host, "")
                                   and host_of(first["to"]) != "www." + start_host
                                   and "www." + host_of(first["to"]) != start_host),
        "permanent": bool(chain) and all(s in PERMANENT for s in statuses),
        "temporary_hops": sum(1 for s in statuses if s in TEMPORARY),
        "loop": loop,
        "too_many_redirects": too_many,
        "downgrades": [{"from": d["from"], "to": d["to"]} for d in downgrades[:5]],
        "cross_site_hops": cross[:10],
        "long_chain": len(chain) > LONG_CHAIN,
        "chain": chain,
    }


def client_side_redirect(html: str, base_url: str) -> dict | None:
    """Detect a meta-refresh or simple JavaScript redirect in a page. Returns {'type','target','delay'}."""
    text = (html or "")[:200_000]
    tag = _find_meta_refresh(text)
    if tag:
        c = _META_CONTENT.search(tag)
        if c:
            val = next((g for g in c.groups() if g is not None), "")
            v = _REFRESH_VALUE.match(val)
            if v and v.group(2) and v.group(2).strip():
                tgt = _join(base_url, v.group(2).strip())
                if tgt:
                    return {"type": "meta-refresh", "target": tgt, "delay": int(v.group(1))}
    j = _JS_REDIRECT.search(text)
    if j:
        tgt = _join(base_url, j.group(1) or j.group(2) or "")
        if tgt:
            return {"type": "javascript", "target": tgt, "delay": None}
    return None


def _find_meta_refresh(text: str) -> str | None:
    """First <meta ...> tag (max 1000 chars) with http-equiv=refresh; plain str.find scan, no backtracking."""
    low = text.lower()
    pos, n = 0, 0
    while n < 500:
        i = low.find("<meta", pos)
        if i < 0:
            return None
        j = low.find(">", i, i + 1000)
        tag = text[i:j + 1] if j >= 0 else text[i:i + 1000]
        if "refresh" in tag.lower() and _HTTP_EQUIV_REFRESH.search(tag):
            return tag
        pos, n = i + 5, n + 1
    return None


def _join(base: str, href: str) -> str:
    href = href.strip()
    if not href or href.lower().startswith(("javascript:", "data:", "#", "vbscript:")):
        return ""
    try:
        u = urllib.parse.urljoin(base, href)
    except ValueError:
        return ""
    return u[:500] if u.lower().startswith(("http://", "https://")) else ""


@register
class Redirects(BaseModule):
    name = "redirects"
    label = "Redirects & Canonical Host"
    category = Category.RECON
    level = Intrusiveness.SAFE   # sends extra GETs (plain-HTTP and www/non-www variants)
    description = ("HTTP to HTTPS redirection, redirect-chain analysis (loops, downgrades, cross-site hops, "
                   "meta-refresh/JS redirects) and www / non-www canonicalisation.")
    order = 45

    def _follow(self, url: str, max_body: int = 200_000):
        """Follow redirects manually. Returns (final Response or None, analysis dict)."""
        chain: list[dict] = []
        seen: set[str] = set()
        cur, resp, loop, too_many = url, None, False, False
        for _ in range(MAX_HOPS + 1):
            self.ctx.check_cancelled()
            if cur in seen:
                loop = True
                break
            seen.add(cur)
            r = self.ctx.request("GET", cur, follow_redirects=False, max_body=max_body)
            loc = r.headers.get("location")
            if 300 <= r.status < 400 and loc:
                try:
                    nxt = urllib.parse.urljoin(r.url, loc.strip())
                except ValueError:
                    nxt = ""
                chain.append({"status": r.status, "from": r.url, "to": nxt[:500]})
                if not nxt.lower().startswith(("http://", "https://")):
                    resp = r
                    break
                cur = nxt
                continue
            resp = r
            break
        else:
            too_many = True
        final_url = resp.url if resp is not None and not loop else cur
        info = analyse_chain(url, chain, final_url, loop=loop, too_many=too_many)
        if resp is not None and not loop and 200 <= resp.status < 300 and "html" in (
                resp.headers.get("content-type") or "html").lower():
            csr = client_side_redirect(resp.text, resp.url)
            if csr:
                info["client_side_redirect"] = csr
        info["final_status"] = resp.status if resp is not None and not loop else None
        return resp, info

    def run(self):
        t = self.ctx.target
        if t.is_ip or t.is_private:
            raise Skip("redirect/canonical-host checks need a public domain name")
        if t.port not in (80, 443):
            raise Skip(f"non-standard port {t.port}: HTTP->HTTPS redirect check not applicable")
        host, apex = t.host, t.apex
        out: dict = {"host": host}

        # 1. plain HTTP
        http_url = f"http://{host}/"
        try:
            _, http_info = self._follow(http_url)
            out["http"] = http_info
        except Exception as e:  # noqa: BLE001
            out["http"] = {"start": http_url, "error": f"{type(e).__name__}: {e}"[:200]}
            http_info = None
        self.ctx.check_cancelled()

        # 2. is HTTPS available? (main page chain analysed too: loops/downgrades on the HTTPS side)
        https_ok, https_url = False, f"https://{host}/"
        try:
            _, https_info = self._follow(https_url, max_body=200_000)
            out["https"] = https_info
            https_ok = https_info["final_url"].startswith("https://") and not https_info["loop"] and \
                (https_info.get("final_status") or 0) < 500
        except Exception as e:  # noqa: BLE001
            out["https_error"] = f"{type(e).__name__}: {e}"[:200]
            https_info = None
        if not https_ok and http_info and http_info["redirects_to_https"] and \
                (http_info.get("final_status") or 0) < 500:
            https_ok = True
        out["https_available"] = https_ok

        if http_info is None and https_info is None:
            raise RuntimeError(out["http"]["error"])
        self._chain_findings(out)
        if http_info and https_ok and not http_info["redirects_to_https"] and not http_info["loop"]:
            csr = http_info.get("client_side_redirect")
            extra = (f"; the page uses a {csr['type']} redirect to {csr['target']} instead, which is "
                     "served over unencrypted HTTP and can be stripped by an attacker") if csr else ""
            self.add("No HTTP to HTTPS redirect", Severity.MEDIUM,
                     "The site is available over HTTPS but plain-HTTP requests are not redirected, so users "
                     "who type the bare domain or follow old links stay on an unencrypted connection.",
                     evidence=f"GET {http_url} -> {http_info['final_url']} ({http_info['hops']} redirects){extra}",
                     recommendation="Redirect all HTTP requests to HTTPS with a 301/308 and enable HSTS.",
                     references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
                                 "https://cwe.mitre.org/data/definitions/319.html"])
        elif http_info and http_info["redirects_to_https"]:
            if http_info["first_hop_off_host"]:
                out["note"] = "first redirect from HTTP goes to a different host before HTTPS (HSTS cannot apply)"
            if http_info["temporary_hops"] and not http_info["permanent"]:
                self.add("HTTP to HTTPS redirect is temporary", Severity.INFO,
                         "The redirect from HTTP uses a temporary status (302/303/307). Browsers and search "
                         "engines do not cache it, so every visit starts with an unencrypted request.",
                         evidence=" | ".join(f"{c['status']} {c['from']} -> {c['to']}" for c in http_info["chain"][:5]),
                         recommendation="Use a permanent 301 or 308 redirect to HTTPS (and HSTS).",
                         references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections"])
        self.ctx.check_cancelled()

        # 3. www vs non-www
        alt = None
        if host == apex:
            alt = "www." + apex
        elif host == "www." + apex:
            alt = apex
        if alt:
            canon: dict = {"alternate": alt}
            try:
                resolves = bool(self.ctx.dns(alt, "A") or self.ctx.dns(alt, "AAAA") or self.ctx.dns(alt, "CNAME"))
            except Exception:  # noqa: BLE001
                resolves = False
            canon["alternate_resolves"] = resolves
            if resolves:
                scheme = "https" if https_ok else "http"
                try:
                    _, ainfo = self._follow(f"{scheme}://{alt}/", max_body=50_000)
                    canon["alternate_final_url"] = ainfo["final_url"]
                    canon["alternate_redirects_to_primary"] = host_of(ainfo["final_url"]) == host
                    canon["alternate_chain"] = ainfo["chain"]
                    if ainfo["loop"]:
                        canon["alternate_loop"] = True
                except Exception as e:  # noqa: BLE001
                    canon["alternate_error"] = f"{type(e).__name__}: {e}"[:200]
                final_host = host_of(https_info["final_url"]) if https_info and https_ok else host
                canon["canonical_host"] = final_host
                if canon.get("alternate_final_url") and host_of(canon["alternate_final_url"]) not in (host, final_host):
                    canon["note"] = "www and non-www serve content separately (no canonical redirect)"
            out["www"] = canon
        return out

    def _chain_findings(self, out: dict) -> None:
        for key in ("http", "https"):
            info = out.get(key)
            if not isinstance(info, dict) or "chain" not in info:
                continue
            ev = " | ".join(f"{c['status']} {c['from']} -> {c['to']}" for c in info["chain"][:MAX_HOPS])
            if info["loop"] or info["too_many_redirects"]:
                self.add("Redirect loop" if info["loop"] else "Too many redirects", Severity.MEDIUM,
                         f"Requesting {info['start']} never reaches a page: the redirect chain "
                         + ("returns to a URL it already visited." if info["loop"] else
                            f"exceeds {MAX_HOPS} hops."),
                         evidence=ev, recommendation="Fix the redirect rules (often conflicting HTTPS/www rules "
                                                     "between the CDN or load balancer and the origin).",
                         references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Redirections"])
            if info["downgrades"]:
                d = info["downgrades"][0]
                self.add("Redirect downgrades HTTPS to HTTP", Severity.MEDIUM,
                         "A redirect sends visitors from an HTTPS URL to a plain-HTTP URL, exposing the next "
                         "request (and any cookies without the Secure flag) to network attackers.",
                         evidence=f"{d['from']} -> {d['to']}",
                         recommendation="Make every redirect target an https:// URL.",
                         references=["https://cwe.mitre.org/data/definitions/319.html"])
            if info["long_chain"] and not info["loop"]:
                self.add(f"Long redirect chain ({info['hops']} hops)", Severity.INFO,
                         "Each redirect costs a round trip and some clients give up after a few hops.",
                         evidence=ev, recommendation="Redirect directly to the final canonical URL.")

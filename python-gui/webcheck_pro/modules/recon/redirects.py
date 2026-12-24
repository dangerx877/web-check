"""HTTP -> HTTPS redirect behaviour and www / non-www canonicalisation."""

from __future__ import annotations

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import host_of


def parse_history(history: list[str]) -> list[dict]:
    """Turn Response.history entries ('301 http://a/ -> https://a/') into dicts."""
    out = []
    for h in history[:20]:
        status, _, rest = h.partition(" ")
        src, _, dst = rest.partition(" -> ")
        out.append({"status": int(status) if status.isdigit() else None, "from": src, "to": dst})
    return out


def analyse_chain(start_url: str, chain: list[dict], final_url: str) -> dict:
    start_host = host_of(start_url)
    first = chain[0] if chain else None
    return {
        "start": start_url,
        "final_url": final_url,
        "hops": len(chain),
        "redirects_to_https": final_url.startswith("https://"),
        "first_hop_https_same_host": bool(first and first["to"].startswith("https://")
                                          and host_of(first["to"]) == start_host),
        "first_hop_off_host": bool(first and host_of(first["to"]) not in (start_host, "")
                                   and host_of(first["to"]) != "www." + start_host
                                   and "www." + host_of(first["to"]) != start_host),
        "permanent": bool(chain) and all(c["status"] in (301, 308) for c in chain),
        "chain": chain,
    }


@register
class Redirects(BaseModule):
    name = "redirects"
    label = "Redirects & Canonical Host"
    category = Category.RECON
    level = Intrusiveness.SAFE   # sends extra GETs (plain-HTTP and www/non-www variants)
    description = "Checks HTTP to HTTPS redirection, the redirect chain and www / non-www canonicalisation."
    order = 45

    def _follow(self, url: str):
        r = self.ctx.get(url, max_body=200_000)
        return r, analyse_chain(url, parse_history(r.history), r.url)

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

        # 2. is HTTPS available?
        https_ok, https_url = False, f"https://{host}/"
        try:
            mp = self.ctx.main_page()
            https_ok = mp.url.startswith("https://")
        except Exception:  # noqa: BLE001
            pass
        if not https_ok and (http_info is None or not http_info["redirects_to_https"]):
            try:
                r = self.ctx.get(https_url, max_body=50_000)
                https_ok = r.status < 500
            except Exception as e:  # noqa: BLE001
                out["https_error"] = f"{type(e).__name__}: {e}"[:200]
        elif http_info and http_info["redirects_to_https"]:
            https_ok = True
        out["https_available"] = https_ok

        if http_info is None and "https_error" in out:
            raise RuntimeError(out["http"]["error"])
        if http_info and https_ok and not http_info["redirects_to_https"]:
            self.add("No HTTP to HTTPS redirect", Severity.MEDIUM,
                     "The site is available over HTTPS but plain-HTTP requests are not redirected, so users "
                     "who type the bare domain or follow old links stay on an unencrypted connection.",
                     evidence=f"GET {http_url} -> {out['http']['final_url']} "
                              f"({out['http']['hops']} redirects)",
                     recommendation="Redirect all HTTP requests to HTTPS with a 301/308 and enable HSTS.",
                     references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
                                 "https://cwe.mitre.org/data/definitions/319.html"])
        elif http_info and http_info["redirects_to_https"] and http_info["first_hop_off_host"]:
            out["note"] = "first redirect from HTTP goes to a different host before HTTPS (HSTS cannot apply)"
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
                    r = self.ctx.get(f"{scheme}://{alt}/", max_body=50_000)
                    canon["alternate_final_url"] = r.url
                    canon["alternate_redirects_to_primary"] = host_of(r.url) == host
                except Exception as e:  # noqa: BLE001
                    canon["alternate_error"] = f"{type(e).__name__}: {e}"[:200]
                try:
                    final_host = host_of(self.ctx.main_page().url)
                except Exception:  # noqa: BLE001
                    final_host = host
                canon["canonical_host"] = final_host
                if canon.get("alternate_final_url") and host_of(canon["alternate_final_url"]) not in (host, final_host):
                    canon["note"] = "www and non-www serve content separately (no canonical redirect)"
            out["www"] = canon
        return out

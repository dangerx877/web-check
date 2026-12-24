"""CORS misconfiguration probe (origin reflection, null origin, origin-validation bypasses, wildcard).

Probe set modelled on PortSwigger's CORS research and Corsy (github.com/s0md3v/Corsy): an arbitrary
origin, ``null``, the site's own plain-http origin, and - only when the scan is authorised for
ACTIVE checks - origins that defeat naive allow-list checks (prefix match, suffix match, an
unescaped '.' in a regex, any subdomain). Every probe is one ordinary GET of the target URL with an
``Origin`` header, sent through ``ctx.request`` (scope/SSRF guard, rate limit, timeouts).
"""

from __future__ import annotations

import ipaddress
from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import cors_probe, rand_token

REFS = ["https://portswigger.net/web-security/cors",
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        "https://cwe.mitre.org/data/definitions/942.html",
        ("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
         "11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing")]

# Probes whose success means "any website can read the response" (the attacker controls the origin)
ATTACKER_PROBES = ("arbitrary", "null", "prefix-match-bypass", "suffix-match-bypass", "unescaped-dot-bypass")
BYPASS_PROBES = ("prefix-match-bypass", "suffix-match-bypass", "unescaped-dot-bypass", "any-subdomain")


def classify_cors(sent_origin: str, acao: str | None, acac: str | None) -> str:
    """Return 'reflected', 'null', 'wildcard', 'restricted', 'invalid' or 'none'.

    Browsers require Access-Control-Allow-Origin to be exactly one value: '*', or the request's
    serialized origin (case-sensitive). Several values (duplicate headers are combined with ', ')
    make every CORS request fail ('invalid')."""
    if acao is None or not acao.strip():
        return "none"
    acao = acao.strip()
    if "," in acao:
        return "invalid"
    if acao == "*":
        return "wildcard"
    if sent_origin == "null" and acao == "null":
        return "null"
    if acao == sent_origin:
        return "reflected"
    return "restricted"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def build_probes(host: str, scheme: str, tok: str, active: bool) -> list[tuple[str, str]]:
    """(kind, Origin) pairs to send. Bypass variants only when ``active`` (authorised scans)."""
    probes = [("arbitrary", f"https://evil-{tok}.example"), ("null", "null")]
    if scheme == "https":
        probes.append(("http-origin", f"http://{host}"))
    if active:
        probes += [
            # allow-list implemented as origin.startswith("https://<host>")
            ("prefix-match-bypass", f"https://{host}.evil-{tok}.example"),
            # allow-list implemented as origin.endswith("<host>")
            ("suffix-match-bypass", f"https://evil{tok}{host}"),
        ]
        if _is_ip(host):
            return probes          # subdomain / regex-dot variants make no sense for IP literals
        # any-subdomain trust: XSS or takeover of any subdomain gives cross-origin read access
        probes.append(("any-subdomain", f"https://wcp{tok}.{host}"))
        labels = host.split(".")
        if len(labels) >= 3 and labels[0]:
            # regex "www.example.com" with an unescaped dot matches "wwwXexample.com"
            probes.append(("unescaped-dot-bypass", f"https://{labels[0]}x{'.'.join(labels[1:])}"))
    return probes


@register
class Cors(BaseModule):
    name = "cors"
    label = "CORS Misconfiguration"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Sends GET requests with untrusted Origin headers and checks how Access-Control-Allow-* "
                   "respond. Origin-validation bypass probes run only on authorised active scans.")
    order = 30

    def run(self):
        cfg = self.ctx.config
        active = bool(getattr(cfg, "authorized", False)) and cfg.max_level >= Intrusiveness.ACTIVE
        host = self.ctx.target.host
        probes = build_probes(host, self.ctx.target.scheme, rand_token(6), active)
        results: list[dict[str, Any]] = []
        arbitrary_reflected = False
        for kind, origin in probes:
            self.ctx.check_cancelled()
            if kind in BYPASS_PROBES and kind != "any-subdomain" and arbitrary_reflected:
                continue          # every origin is reflected anyway; no need for more requests
            r = cors_probe(self.ctx, origin)
            if r is None:
                continue
            acao = r.headers.get("access-control-allow-origin")
            acac = r.headers.get("access-control-allow-credentials")
            cls = classify_cors(origin, acao, acac)
            creds = (acac or "").strip().lower() == "true"
            if kind == "arbitrary" and cls == "reflected":
                arbitrary_reflected = True
            results.append({"probe": kind, "origin": origin, "status": r.status, "acao": acao, "acac": acac,
                            "classification": cls, "credentials": creds,
                            "vary_origin": "origin" in (r.headers.get("vary") or "").lower()})
        if not results:
            raise RuntimeError("all CORS probes failed (target unreachable)")
        self._findings(results)
        return {"probes": results,
                "bypass_probes": "sent" if active else "skipped (needs an authorised 'active' scan)",
                "verdict": next((f"{x['classification']}{' + credentials' if x['credentials'] else ''}"
                                 for x in results if x["probe"] in ATTACKER_PROBES
                                 and x["classification"] in ("reflected", "null")),
                                "wildcard" if any(x["classification"] == "wildcard" for x in results)
                                else "not vulnerable")}

    def _findings(self, results):
        ev = lambda x: f"Origin: {x['origin']} -> Access-Control-Allow-Origin: {x['acao']}; " \
                       f"Access-Control-Allow-Credentials: {x['acac'] or '(absent)'}"
        ok = lambda x, kinds: x["probe"] in kinds and x["classification"] in ("reflected", "null")
        reflected = [x for x in results if ok(x, ("arbitrary",))]
        null = [x for x in results if x["probe"] == "null" and x["classification"] == "null"]
        bypass = [x for x in results if ok(x, ("prefix-match-bypass", "suffix-match-bypass",
                                               "unescaped-dot-bypass"))]
        groups = ((reflected, "arbitrary Origin reflected"), (null, "'null' Origin allowed"),
                  (bypass, "Origin allow-list can be bypassed"))
        for group, title in groups:
            if not group:
                continue
            creds = any(x["credentials"] for x in group)
            kinds = ", ".join(x["probe"] for x in group)
            self.add(f"CORS: {title}" + (" with credentials" if creds else ""),
                     Severity.HIGH if creds else Severity.MEDIUM,
                     ("Any website can make credentialed cross-origin requests and read the responses, so "
                      "authenticated data (and CSRF tokens) of logged-in users can be stolen."
                      if creds else
                      "Any website can read responses cross-origin (without cookies). This exposes data that is "
                      "protected only by network position (intranet/IP allow-lists).")
                     + (" 'null' is the origin of sandboxed iframes and data: URLs, which any attacker can use."
                        if group is null else "")
                     + f" Probes that succeeded: {kinds}.",
                     evidence="\n".join(ev(x) for x in group),
                     recommendation="Validate the Origin against an explicit allow-list of trusted origins (exact "
                                    "string match, not prefix/suffix/unanchored regex), never reflect it or allow "
                                    "'null', and add 'Vary: Origin'.",
                     references=REFS)
        reflecting = [x for x in results if x["classification"] == "reflected" and not x["vary_origin"]]
        if reflecting and (reflected or bypass):
            self.add("CORS response reflects the Origin without 'Vary: Origin'", Severity.LOW,
                     "The Access-Control-Allow-Origin value depends on the request Origin but the response does "
                     "not say so; shared caches can serve one origin's CORS grant to another.",
                     evidence=ev(reflecting[0]), recommendation="Add 'Vary: Origin' to responses with dynamic CORS.",
                     references=REFS + ["https://portswigger.net/research/exploiting-cors-misconfigurations-for-bitcoins-and-bounties"])
        sub = [x for x in results if x["probe"] == "any-subdomain" and x["classification"] == "reflected"]
        if sub and not reflected:
            creds = any(x["credentials"] for x in sub)
            self.add("CORS trusts every subdomain" + (" with credentials" if creds else ""),
                     Severity.LOW if creds else Severity.INFO,
                     "Any subdomain (including ones that do not exist yet) is allowed. An XSS or a subdomain "
                     "takeover anywhere under this domain grants cross-origin read access to this site.",
                     evidence=ev(sub[0]), recommendation="Allow only the specific subdomains that need access.",
                     references=REFS)
        http_o = [x for x in results if x["probe"] == "http-origin" and x["classification"] == "reflected"
                  and x["credentials"]]
        if http_o:
            self.add("CORS trusts the plain-HTTP origin of the site", Severity.LOW,
                     "A network attacker who can inject into http:// pages of this host can read credentialed "
                     "HTTPS responses.", evidence=ev(http_o[0]),
                     recommendation="Only allow https:// origins.", references=REFS)
        wild = [x for x in results if x["classification"] == "wildcard"]
        if wild and not reflected and not null:
            creds = any(x["credentials"] for x in wild)
            self.add("CORS allows any origin (wildcard)", Severity.INFO,
                     "Access-Control-Allow-Origin: * makes responses readable by any site, but without cookies"
                     + (" (browsers refuse to combine * with Access-Control-Allow-Credentials: true, so the "
                        "credentials header has no effect)" if creds else "")
                     + ". Fine for public APIs/assets, risky for intranet content.",
                     evidence=ev(wild[0]),
                     recommendation="Restrict the allowed origins unless the resource is intentionally public.",
                     references=REFS)

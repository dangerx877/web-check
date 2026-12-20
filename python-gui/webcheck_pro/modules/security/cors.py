"""CORS misconfiguration probe (origin reflection, null origin, prefix/suffix bypass, wildcard)."""

from __future__ import annotations

from typing import Any

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import cors_probe, rand_token

REFS = ["https://portswigger.net/web-security/cors",
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
        "https://cwe.mitre.org/data/definitions/942.html",
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
        "11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing"]


def classify_cors(sent_origin: str, acao: str | None, acac: str | None) -> str:
    """Return 'reflected', 'null', 'wildcard', 'restricted' or 'none'."""
    if not acao:
        return "none"
    acao = acao.strip()
    if acao == "*":
        return "wildcard"
    if sent_origin == "null" and acao == "null":
        return "null"
    if acao.lower() == sent_origin.lower():
        return "reflected"
    return "restricted"


@register
class Cors(BaseModule):
    name = "cors"
    label = "CORS Misconfiguration"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = "Sends GET requests with untrusted Origin headers and checks how Access-Control-Allow-* respond."
    order = 30

    def run(self):
        host = self.ctx.target.host
        tok = rand_token(6)
        probes = [
            ("arbitrary", f"https://evil-{tok}.example"),
            ("null", "null"),
            ("suffix-bypass", f"https://{host}.evil-{tok}.example"),
            ("prefix-bypass", f"https://evil{tok}{host}"),
        ]
        if self.ctx.target.scheme == "https":
            probes.append(("http-origin", f"http://{host}"))
        results: list[dict[str, Any]] = []
        for kind, origin in probes:
            self.ctx.check_cancelled()
            r = cors_probe(self.ctx, origin)
            if r is None:
                continue
            acao = r.headers.get("access-control-allow-origin")
            acac = r.headers.get("access-control-allow-credentials")
            cls = classify_cors(origin, acao, acac)
            creds = (acac or "").strip().lower() == "true"
            results.append({"probe": kind, "origin": origin, "status": r.status, "acao": acao, "acac": acac,
                            "classification": cls, "credentials": creds,
                            "vary_origin": "origin" in (r.headers.get("vary") or "").lower()})
        if not results:
            raise RuntimeError("all CORS probes failed (target unreachable)")
        self._findings(results)
        return {"probes": results,
                "verdict": next((f"{x['classification']}{' + credentials' if x['credentials'] else ''}"
                                 for x in results if x["classification"] in ("reflected", "null")),
                                "wildcard" if any(x["classification"] == "wildcard" for x in results)
                                else "not vulnerable")}

    def _findings(self, results):
        ev = lambda x: f"Origin: {x['origin']} -> Access-Control-Allow-Origin: {x['acao']}; " \
                       f"Access-Control-Allow-Credentials: {x['acac'] or '(absent)'}"  # noqa: E731
        reflected = [x for x in results if x["classification"] == "reflected" and x["probe"] != "http-origin"]
        null = [x for x in results if x["classification"] == "null"]
        for group, title in ((reflected, "arbitrary Origin reflected"), (null, "'null' Origin allowed")):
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
                     + f" Probes that succeeded: {kinds}.",
                     evidence="\n".join(ev(x) for x in group),
                     recommendation="Validate the Origin against an explicit allow-list of trusted origins (exact "
                                    "match), never reflect it or allow 'null', and add 'Vary: Origin'.",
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
            self.add("CORS allows any origin (wildcard)", Severity.LOW if creds else Severity.INFO,
                     "Access-Control-Allow-Origin: * makes responses readable by any site (browsers refuse to "
                     "combine * with credentials). Fine for public APIs/assets, risky for intranet content.",
                     evidence=ev(wild[0]),
                     recommendation="Restrict the allowed origins unless the resource is intentionally public.",
                     references=REFS)

"""HTTP methods: OPTIONS discovery (always) and, only for authorised active scans, a TRACE echo probe.

State-changing methods (PUT, DELETE, PATCH, WebDAV) are never sent, not even guarded ones: a server that
ignores preconditions would store data on the target (docs/ARCHITECTURE.md, rule 3). Methods advertised in
Allow / Access-Control-Allow-Methods are reported for manual verification instead.
"""

from __future__ import annotations

import re

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import rand_token, safe_request

DANGEROUS = ("PUT", "DELETE", "CONNECT", "PATCH", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK",
             "UNLOCK")
WSTG_METHODS = ("https://owasp.org/www-project-web-security-testing-guide/latest/"
                "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
                "06-Test_HTTP_Methods")


def parse_methods(value: str | None) -> list[str]:
    return sorted({m.strip().upper() for m in (value or "").split(",") if m.strip()})[:50]


def active_allowed(config) -> bool:
    """True only for an authorised scan whose profile allows ACTIVE checks."""
    return bool(getattr(config, "authorized", False)) and \
        getattr(config, "max_level", Intrusiveness.SAFE) >= Intrusiveness.ACTIVE


def trace_echoes(status: int, body: str, marker: str) -> bool:
    """TRACE is enabled if the response echoes our marker header back inside a 200 body."""
    return status == 200 and re.search(r"(?im)^[ \t]*x-wcp-trace[ \t]*:[ \t]*" + re.escape(marker) + r"[ \t]*\r?$",
                                       (body or "")[:16384]) is not None


@register
class HttpMethods(BaseModule):
    name = "http_methods"
    label = "HTTP Methods"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Lists methods advertised via OPTIONS; with an authorised active scan also checks whether "
                   "TRACE echoes requests (XST). State-changing methods are never sent.")
    order = 40

    def run(self):
        url = self.ctx.target.url
        active = active_allowed(self.ctx.config)
        data = {"options_status": None, "allow": [], "cors_allow_methods": [], "trace_status": None,
                "trace_enabled": False, "active_checks": active}
        opt = safe_request(self.ctx, "OPTIONS", url, follow_redirects=False, max_body=8192)
        if opt is not None:
            data["options_status"] = opt.status
            data["allow"] = parse_methods(opt.headers.get("allow"))
            data["cors_allow_methods"] = parse_methods(opt.headers.get("access-control-allow-methods"))
        tr = None
        if active:
            marker = "wcp-" + rand_token(12)
            tr = safe_request(self.ctx, "TRACE", url, follow_redirects=False, max_body=16384,
                              headers={"X-WCP-Trace": marker})
            if tr is not None:
                data["trace_status"] = tr.status
                data["trace_enabled"] = trace_echoes(tr.status, tr.text, marker)
                if data["trace_enabled"]:
                    self.add("HTTP TRACE method enabled", Severity.LOW,
                             "The server echoes TRACE requests including headers. Combined with other flaws this "
                             "enables Cross-Site Tracing (XST) and can reveal headers added by proxies.",
                             evidence=f"TRACE {url} -> {tr.status} ({tr.headers.get('content-type', '')}); "
                                      f"echoed marker header X-WCP-Trace: {marker}\n{tr.text[:300]}",
                             recommendation="Disable TRACE/TRACK (Apache: TraceEnable off; IIS: request filtering).",
                             references=["https://owasp.org/www-community/attacks/Cross_Site_Tracing",
                                         "https://cwe.mitre.org/data/definitions/693.html", WSTG_METHODS])
        else:
            data["note"] = ("The TRACE probe needs an authorised scan with the 'active' profile; only "
                            "OPTIONS was sent.")
        if opt is None and tr is None:
            raise RuntimeError("OPTIONS and TRACE requests both failed" if active else "OPTIONS request failed")
        advertised = sorted(set(data["allow"]) | set(data["cors_allow_methods"]))
        risky = [m for m in advertised if m in DANGEROUS]
        data["advertised"] = advertised
        data["dangerous_advertised"] = risky
        if risky:
            self.add("Potentially dangerous HTTP methods advertised", Severity.LOW,
                     "The server advertises state-changing methods. They were NOT exercised (non-destructive "
                     "scan); verify they require authentication or disable them. Many servers list methods in "
                     "Allow that are not actually permitted.",
                     evidence=f"OPTIONS {url} -> Allow: {opt.headers.get('allow') if opt else ''}"
                              + (f"; Access-Control-Allow-Methods: {opt.headers.get('access-control-allow-methods')}"
                                 if opt is not None and opt.headers.get('access-control-allow-methods') else ""),
                     recommendation="Allow only the methods the application needs (usually GET, HEAD, POST).",
                     references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods",
                                 "https://cwe.mitre.org/data/definitions/749.html", WSTG_METHODS])
        return data

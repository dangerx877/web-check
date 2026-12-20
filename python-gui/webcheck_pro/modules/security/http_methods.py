"""HTTP methods: OPTIONS discovery and a single TRACE probe (no state-changing methods are sent)."""

from __future__ import annotations

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register

from ._common import rand_token, safe_request

DANGEROUS = ("PUT", "DELETE", "CONNECT", "PATCH", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK",
             "UNLOCK")


def parse_methods(value: str | None) -> list[str]:
    return sorted({m.strip().upper() for m in (value or "").split(",") if m.strip()})[:50]


@register
class HttpMethods(BaseModule):
    name = "http_methods"
    label = "HTTP Methods"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = "Lists methods advertised via OPTIONS and checks whether TRACE echoes requests (XST)."
    order = 40

    def run(self):
        url = self.ctx.target.url
        data = {"options_status": None, "allow": [], "cors_allow_methods": [], "trace_status": None,
                "trace_enabled": False}
        opt = safe_request(self.ctx, "OPTIONS", url, follow_redirects=False, max_body=8192)
        if opt is not None:
            data["options_status"] = opt.status
            data["allow"] = parse_methods(opt.headers.get("allow"))
            data["cors_allow_methods"] = parse_methods(opt.headers.get("access-control-allow-methods"))
        marker = "wcp-" + rand_token(12)
        tr = safe_request(self.ctx, "TRACE", url, follow_redirects=False, max_body=16384,
                          headers={"X-WCP-Trace": marker})
        if tr is not None:
            data["trace_status"] = tr.status
            data["trace_enabled"] = tr.status == 200 and marker in tr.text
            if data["trace_enabled"]:
                self.add("HTTP TRACE method enabled", Severity.LOW,
                         "The server echoes TRACE requests including headers. Combined with other flaws this "
                         "enables Cross-Site Tracing (XST) and can reveal headers added by proxies.",
                         evidence=f"TRACE {url} -> {tr.status} ({tr.headers.get('content-type', '')}); "
                                  f"echoed marker header X-WCP-Trace: {marker}\n{tr.text[:300]}",
                         recommendation="Disable TRACE/TRACK (Apache: TraceEnable off; IIS: request filtering).",
                         references=["https://owasp.org/www-community/attacks/Cross_Site_Tracing",
                                     "https://cwe.mitre.org/data/definitions/693.html",
                                     "https://owasp.org/www-project-web-security-testing-guide/latest/"
                                     "4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/"
                                     "06-Test_HTTP_Methods"])
        if opt is None and tr is None:
            raise RuntimeError("OPTIONS and TRACE requests both failed")
        advertised = sorted(set(data["allow"]) | set(data["cors_allow_methods"]))
        risky = [m for m in advertised if m in DANGEROUS]
        data["advertised"] = advertised
        data["dangerous_advertised"] = risky
        if risky:
            self.add("Potentially dangerous HTTP methods advertised", Severity.LOW,
                     "The server advertises state-changing methods. They were NOT tested (non-destructive "
                     "scan); verify they require authentication or disable them. Many servers list methods in "
                     "Allow that are not actually permitted.",
                     evidence=f"OPTIONS {url} -> Allow: {opt.headers.get('allow') if opt else ''}"
                              + (f"; Access-Control-Allow-Methods: {opt.headers.get('access-control-allow-methods')}"
                                 if opt is not None and opt.headers.get('access-control-allow-methods') else ""),
                     recommendation="Allow only the methods the application needs (usually GET, HEAD, POST).",
                     references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Methods",
                                 "https://cwe.mitre.org/data/definitions/749.html"])
        return data

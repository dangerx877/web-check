"""HTTP methods: OPTIONS discovery (always) and, only for authorised active scans, a TRACE echo probe
and a guarded PUT probe.

Safety of the PUT probe: it targets a fresh random path, sends an empty body and an
``If-Match`` header with an entity-tag that cannot exist. RFC 9110 section 13.1.1 requires a server that
evaluates the precondition to answer 412 *without* performing the method, so a compliant server never
stores anything. The probe never reads back or deletes anything. Compare nuclei's
``put-method-enabled`` template (MIT, ProjectDiscovery), which writes a file and reads it back; we
deliberately do not.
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


def classify_put(status: int | None) -> str:
    """Outcome of the guarded PUT probe: 'written' (2xx: the server ignored If-Match and stored the empty
    body), 'accepted' (412: a PUT handler evaluated the precondition, i.e. unauthenticated PUT reaches the
    resource), 'auth' (401/403/407), 'rejected' (405/501/other 4xx) or 'unknown'."""
    if status is None:
        return "unknown"
    if 200 <= status < 300:
        return "written"
    if status == 412:
        return "accepted"
    if status in (401, 403, 407):
        return "auth"
    if 400 <= status < 500 or status == 501:
        return "rejected"
    return "unknown"


@register
class HttpMethods(BaseModule):
    name = "http_methods"
    label = "HTTP Methods"
    category = Category.SECURITY
    level = Intrusiveness.SAFE
    description = ("Lists methods advertised via OPTIONS; with an authorised active scan also checks whether "
                   "TRACE echoes requests (XST) and whether PUT is accepted (guarded, nothing is stored).")
    order = 40

    def run(self):
        url = self.ctx.target.url
        active = active_allowed(self.ctx.config)
        data = {"options_status": None, "allow": [], "cors_allow_methods": [], "trace_status": None,
                "trace_enabled": False, "active_checks": active, "put": None}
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
            self._put_probe(data)
        else:
            data["note"] = ("TRACE and PUT probes need an authorised scan with the 'active' profile; only "
                            "OPTIONS was sent.")
        if opt is None and tr is None:
            raise RuntimeError("OPTIONS and TRACE requests both failed" if active else "OPTIONS request failed")
        advertised = sorted(set(data["allow"]) | set(data["cors_allow_methods"]))
        risky = [m for m in advertised if m in DANGEROUS]
        data["advertised"] = advertised
        data["dangerous_advertised"] = risky
        put_confirmed = (data["put"] or {}).get("outcome") in ("written", "accepted")
        if risky and not put_confirmed:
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

    def _put_probe(self, data: dict) -> None:
        path = f"/wcp-put-{rand_token(12)}.txt"
        url = self.ctx.url(path)
        etag = f'"wcp-nonexistent-{rand_token(16)}"'
        resp = safe_request(self.ctx, "PUT", url, follow_redirects=False, max_body=4096,
                            headers={"If-Match": etag, "Content-Type": "text/plain", "Content-Length": "0"})
        outcome = classify_put(resp.status if resp is not None else None)
        data["put"] = {"url": url, "status": resp.status if resp is not None else None, "outcome": outcome}
        if outcome == "written":
            self.add("HTTP PUT accepted without authentication", Severity.HIGH,
                     "A PUT request to a new path succeeded although it carried a precondition that can never "
                     "match: the server stores uploaded content for anonymous clients, which usually allows "
                     "defacement or uploading executable files.",
                     evidence=f"PUT {url} (empty body, If-Match: {etag}) -> {resp.status}. "
                              f"An empty file may have been created at {path}; please remove it.",
                     recommendation="Disable PUT/WebDAV for anonymous users (Apache: remove mod_dav or limit with "
                                    "<LimitExcept GET POST>; IIS: remove WebDAV publishing).",
                     references=["https://cwe.mitre.org/data/definitions/650.html", WSTG_METHODS])
        elif outcome == "accepted":
            self.add("HTTP PUT handled for anonymous clients", Severity.MEDIUM,
                     "A PUT request to a new path was not rejected (405/401/403) but answered 412 Precondition "
                     "Failed: a PUT/WebDAV handler processes anonymous uploads and only our deliberately "
                     "impossible If-Match header stopped the write. Nothing was stored.",
                     evidence=f"PUT {url} (empty body, If-Match: {etag}) -> 412",
                     recommendation="Require authentication for PUT/WebDAV or disable the method.",
                     references=["https://cwe.mitre.org/data/definitions/650.html", WSTG_METHODS])

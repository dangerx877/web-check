"""Example/reference module: HTTP response overview."""

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register


@register
class HttpInfo(BaseModule):
    name = "http_info"
    label = "HTTP Overview"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Status code, redirect chain, response time, HTTP version and raw headers."
    order = 10

    def run(self):
        r = self.ctx.main_page()
        if r.status >= 500:
            self.add(f"Server error on main page (HTTP {r.status})", Severity.LOW,
                     "The main page returned a 5xx status, which may indicate instability or misconfiguration.",
                     evidence=f"GET {self.ctx.target.url} -> {r.status}")
        return {
            "requested_url": self.ctx.target.url,
            "final_url": r.url,
            "status": r.status,
            "http_version": r.http_version,
            "response_time_ms": r.elapsed_ms,
            "redirect_chain": r.history,
            "content_type": r.headers.get("content-type"),
            "body_bytes": len(r.content),
            "headers": _masked_headers(r.headers),
        }


_SENSITIVE_HEADERS = ("set-cookie", "authorization", "proxy-authorization", "cookie")


def _mask_cookie(raw: str) -> str:
    name, sep, rest = raw.partition("=")
    value, semi, attrs = rest.partition(";")
    v = value.strip()
    return f"{name}{sep}{v[:4]}{'…' if len(v) > 4 else ''}{semi}{attrs}" if sep else raw[:4] + "…"


def _masked_headers(headers) -> dict[str, str]:
    """Raw response headers for display/storage with secret values (session cookies) masked.
    Repeated headers (e.g. several Set-Cookie) are joined instead of silently keeping only the last."""
    out: dict[str, str] = {}
    for k, v in headers.multi_items():
        k = k.lower()
        if k in _SENSITIVE_HEADERS:
            v = _mask_cookie(v)
        out[k] = f"{out[k]}\n{v}" if k in out else v
    return out

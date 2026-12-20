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
            "headers": dict(r.headers.multi_items()),
        }

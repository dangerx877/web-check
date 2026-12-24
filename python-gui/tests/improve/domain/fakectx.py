"""A real ScanContext whose HTTP layer is replaced by an in-memory router (no network)."""

from __future__ import annotations

import httpx

from webcheck_pro.core.context import BlockedRequest, Response, ScanConfig, ScanContext
from webcheck_pro.core.target import Target


def make_ctx(target: str, routes: dict, *, profile: str = "standard", blocked: set[str] | None = None,
             dns: dict | None = None):
    """routes: url -> (status, headers dict, body str|bytes) or callable(url, headers) -> same tuple.
    Unknown URLs raise httpx.ConnectError. ``blocked`` hosts raise BlockedRequest (scope guard)."""
    ctx = ScanContext(Target.parse(target), ScanConfig.for_profile(profile))
    calls: list[tuple[str, str, dict]] = []
    blocked = blocked or set()

    def request(method, url, *, follow_redirects=True, max_redirects=8, headers=None, max_body=None,
                verify=None):
        history: list[str] = []
        for _ in range(max_redirects + 1):
            calls.append((method, url, dict(headers or {})))
            host = httpx.URL(url).host
            if host in blocked:
                raise BlockedRequest(f"refusing request to {host}")
            spec = routes.get(url)
            if spec is None:
                raise httpx.ConnectError(f"no route for {url}")
            if callable(spec):
                spec = spec(url, headers or {})
            status, hdrs, body = spec
            content = body.encode() if isinstance(body, str) else body
            h = httpx.Headers(hdrs)
            if follow_redirects and 300 <= status < 400 and "location" in h:
                nxt = str(httpx.URL(url).join(h["location"]))
                history.append(f"{status} {url} -> {nxt}")
                url = nxt
                continue
            return Response(url=url, status=status, headers=h, text=content.decode("utf-8", "replace"),
                            content=content, elapsed_ms=1.0, history=history, http_version="HTTP/1.1")
        raise httpx.TooManyRedirects("too many", request=None)

    ctx.request = request
    ctx.get = lambda url, **kw: request("GET", url, **kw)
    ctx.check_scope = lambda url: None
    ctx.dns = lambda name, rtype: (dns or {}).get((name, rtype), [])
    ctx.calls = calls
    return ctx

"""Pure-ASGI middleware: request ids, client IP, per-IP rate limiting, body size limit, security
headers, weak ETags for JSON GETs, Prometheus metrics, audit of state-changing calls and a last-resort
problem+json 500 handler."""

from __future__ import annotations

import hashlib
import logging
import re
import time
import uuid
from typing import Any

import anyio
from fastapi import HTTPException

from .errors import PROBLEM_JSON

log = logging.getLogger(__name__)
_RID_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
DOCS_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https://fastapi.tiangolo.com "
            "https://cdn.redoc.ly; worker-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'none'")
API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; sandbox"


def forwarded_client(xff: str, trusted_proxies: int = 1) -> str:
    """Client address from ``X-Forwarded-For`` behind ``trusted_proxies`` reverse proxies.

    Every proxy *appends* the address it received the request from, so only the right-most
    ``trusted_proxies`` entries were written by infrastructure we trust; everything to the left was sent by
    the client and can be forged. Taking the left-most entry (a common mistake) lets any client pick its
    own rate-limit / audit identity by sending ``X-Forwarded-For: <random>``.
    """
    hops = [h.strip() for h in xff.split(",")[-64:] if h.strip()]
    if not hops:
        return ""
    idx = max(0, len(hops) - max(1, trusted_proxies))
    return hops[idx][:64]


class BodyTooLarge(HTTPException):
    def __init__(self, limit: int):
        super().__init__(413, f"request body exceeds {limit} bytes")


def _json_problem(status: int, title: str, detail: str, rid: str, path: str, **extra: Any) -> bytes:
    import json
    return json.dumps({"type": "about:blank" if not extra.get("code") else "urn:webcheck-pro:problem:" + extra.pop("code"),
                       "title": title, "status": status, "detail": detail, "instance": path, "request_id": rid,
                       **extra}).encode()


class ApiMiddleware:
    def __init__(self, app: Any, state: Any):
        self.app = app
        self.st = state

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        st, opts = self.st, self.st.options
        t0 = time.perf_counter()
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        rid = headers.get("x-request-id", "")
        if not _RID_RE.match(rid):
            rid = uuid.uuid4().hex
        ip = scope.get("client")[0] if scope.get("client") else ""
        proto_https = scope.get("scheme") == "https"
        if opts.trust_proxy_headers:
            xff = headers.get("x-forwarded-for", "")
            if xff:
                ip = forwarded_client(xff, opts.trusted_proxy_count) or ip
            proto_https = proto_https or headers.get("x-forwarded-proto", "") == "https"
        state = scope.setdefault("state", {})
        state["request_id"] = rid
        state["client_ip"] = ip
        method = scope["method"]
        path = scope.get("path", "")
        is_docs = path.startswith("/api/docs") or path.startswith("/api/redoc")
        hsts = opts.tls_enabled or opts.behind_tls or proto_https
        status_holder = {"status": 500, "started": False}

        def sec_headers(raw: list) -> list:
            have = {k.lower() for k, _ in raw}
            add = [(b"x-request-id", rid.encode()), (b"x-content-type-options", b"nosniff"),
                   (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"),
                   (b"cross-origin-opener-policy", b"same-origin"),
                   (b"cross-origin-resource-policy", b"same-origin"),
                   (b"permissions-policy", b"geolocation=(), camera=(), microphone=()")]
            if b"content-security-policy" not in have:
                add.append((b"content-security-policy", (DOCS_CSP if is_docs else API_CSP).encode()))
            if b"cache-control" not in have:
                add.append((b"cache-control", b"no-store"))
            if hsts:
                add.append((b"strict-transport-security", f"max-age={opts.hsts_max_age}; includeSubDomains".encode()))
            return [h for h in raw if h[0].lower() != b"x-request-id"] + add

        async def send_simple(status: int, body: bytes, extra: list | None = None) -> None:
            status_holder.update(status=status, started=True)
            await send({"type": "http.response.start", "status": status,
                        "headers": sec_headers([(b"content-type", PROBLEM_JSON.encode()),
                                                (b"content-length", str(len(body)).encode())] + (extra or []))})
            await send({"type": "http.response.body", "body": body})

        st.metrics.in_flight += 1
        try:
            # ---- per-IP rate limit (health probes exempt)
            if not path.endswith(("/health", "/ready")):
                ok, wait = st.ip_limiter.hit("ip:" + ip)
                if not ok:
                    st.metrics.rate_limited += 1
                    retry = str(max(1, int(wait + 0.999)))
                    await send_simple(429, _json_problem(429, "Too Many Requests", "rate limit exceeded", rid, path,
                                                         code="rate-limited", retry_after=round(wait, 2)),
                                      [(b"retry-after", retry.encode())])
                    return
            # ---- body size
            limit = opts.max_body_bytes
            cl = headers.get("content-length")
            if cl is not None:
                try:
                    too_big = int(cl) > limit
                except ValueError:
                    too_big = True
                if too_big:
                    await send_simple(413, _json_problem(413, "Content Too Large", f"request body exceeds {limit} bytes",
                                                         rid, path, code="body-too-large"))
                    return
            received = 0

            async def limited_receive() -> dict:
                nonlocal received
                msg = await receive()
                if msg["type"] == "http.request":
                    received += len(msg.get("body", b""))
                    if received > limit:
                        raise BodyTooLarge(limit)
                return msg

            buffering = False
            start_msg: dict | None = None
            parts: list[bytes] = []
            inm = headers.get("if-none-match", "")

            async def send_wrapper(msg: dict) -> None:
                nonlocal buffering, start_msg
                if msg["type"] == "http.response.start":
                    status_holder["status"] = msg["status"]
                    msg["headers"] = sec_headers(list(msg.get("headers", [])))
                    ctype = next((v for k, v in msg["headers"] if k.lower() == b"content-type"), b"")
                    if method == "GET" and msg["status"] == 200 and ctype.startswith(b"application/json"):
                        buffering, start_msg = True, msg
                        return
                    status_holder["started"] = True
                    await send(msg)
                elif msg["type"] == "http.response.body" and buffering:
                    parts.append(msg.get("body", b""))
                    if msg.get("more_body"):
                        return
                    body = b"".join(parts)
                    etag = 'W/"' + hashlib.sha256(body).hexdigest()[:32] + '"'
                    hdrs = [h for h in start_msg["headers"] if h[0].lower() not in (b"content-length", b"etag")]
                    hdrs.append((b"etag", etag.encode()))
                    status_holder["started"] = True
                    if inm and etag in [t.strip() for t in inm.split(",")]:
                        status_holder["status"] = 304
                        hdrs = [h for h in hdrs if h[0].lower() != b"content-type"]
                        await send({"type": "http.response.start", "status": 304, "headers": hdrs})
                        await send({"type": "http.response.body", "body": b""})
                    else:
                        hdrs.append((b"content-length", str(len(body)).encode()))
                        await send({"type": "http.response.start", "status": start_msg["status"], "headers": hdrs})
                        await send({"type": "http.response.body", "body": body})
                else:
                    await send(msg)

            try:
                await self.app(scope, limited_receive, send_wrapper)
            except BodyTooLarge:
                if not status_holder["started"]:
                    await send_simple(413, _json_problem(413, "Content Too Large", f"request body exceeds {limit} bytes",
                                                         rid, path, code="body-too-large"))
            except Exception:  # noqa: BLE001
                log.exception("unhandled API error (request %s)", rid)
                if not status_holder["started"]:
                    await send_simple(500, _json_problem(500, "Internal Server Error",
                                                         "internal server error (see server log for the request id)",
                                                         rid, path, code="internal"))
        finally:
            st.metrics.in_flight -= 1
            ep = scope.get("endpoint")
            tmpl = st.route_paths.get((ep, method)) or st.route_paths.get((ep, "*")) or "<unmatched>"
            status = status_holder["status"]
            st.metrics.observe(method, tmpl, status, time.perf_counter() - t0)
            if method in STATE_CHANGING and status != 429:
                principal = state.get("principal")
                who = principal.username if principal is not None else "anonymous"
                details = {"status": status, "ip": ip, "request_id": rid, "path": path[:300],
                           "via": principal.via if principal is not None else ""}
                try:
                    await anyio.to_thread.run_sync(lambda: st.platform.audit.record(
                        who, "api.request", "http", f"{method} {tmpl}", details))
                except Exception:  # noqa: BLE001
                    log.exception("audit write failed for request %s", rid)

"""FastAPI application: every /v1 endpoint of contract §8 with the §7 error envelope and §12 security amendments."""
from __future__ import annotations

import asyncio
import contextlib
import datetime as dt
import logging
import re
import time
from typing import Any, Callable

import httpx
from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import timeutil, validation as V
from .auth import Principal
from .config import Settings
from .core import Core
from .db import Database
from .egress import build_client, parse_host_limits
from .errors import ApiError
from .events import format_event, format_plain
from .ingest import Monitor
from .models import (BarsResponse, CalendarResponse, CoverageResponse, EnrollRequest, InstrumentsResponse,
                     NewsSearchResponse, QuotesResponse, RefreshRequest, StatusResponse, StoryResponse, TokenResponse)
from .ratelimit import TokenBuckets
from .registry import Registry
from .secretstore import provider_env

log = logging.getLogger("minutelens.api")
access_log = logging.getLogger("minutelens.access")
LAST_EVENT_ID_RE = re.compile(r"^[0-9]{1,20}$")

SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"strict-transport-security", b"max-age=31536000"),
    (b"cache-control", b"no-store"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"permissions-policy", b"interest-cohort=()"),
]


class EdgeMiddleware:
    """Pure-ASGI: request body cap, security headers, and an access log without query strings."""

    def __init__(self, app: Callable, max_body: int):
        self.app, self.max_body = app, max_body

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        t0 = time.monotonic()
        status_holder = {"status": 0}
        headers = dict(scope.get("headers") or [])
        cl = headers.get(b"content-length")
        if cl is not None and (not cl.isdigit() or int(cl) > self.max_body):
            return await _send_error(send, ApiError("invalid_input", "Request body too large.", status=413))
        received = 0

        async def limited_receive():
            nonlocal received
            msg = await receive()
            if msg["type"] == "http.request":
                received += len(msg.get("body", b""))
                if received > self.max_body:
                    raise _BodyTooLarge()
            return msg

        async def send_wrapper(msg):
            if msg["type"] == "http.response.start":
                status_holder["status"] = msg["status"]
                hs = [(k, v) for k, v in msg.get("headers", []) if k.lower() not in (b"server",)]
                existing = {k.lower() for k, _ in hs}
                hs += [(k, v) for k, v in SECURITY_HEADERS if k not in existing]
                msg = {**msg, "headers": hs}
            await send(msg)

        try:
            await self.app(scope, limited_receive, send_wrapper)
        except _BodyTooLarge:
            if not status_holder["status"]:
                await _send_error(send, ApiError("invalid_input", "Request body too large.", status=413))
        finally:
            state = scope.get("state") or {}
            access_log.info("%s %s %s %dms device=%s", scope.get("method"), scope.get("path"),
                            status_holder["status"], int((time.monotonic() - t0) * 1000),
                            state.get("device_tag", "-"))


class HostCheckMiddleware:
    """Pure-ASGI Host header allow-list (replaces Starlette's TrustedHostMiddleware so a rejection uses the §7 JSON
    envelope, QA-07). Entries are exact names or `*.suffix`; `*` allows any host. The port is ignored."""

    def __init__(self, app: Callable, allowed_hosts: list[str]):
        self.app = app
        self.any = "*" in allowed_hosts
        self.exact = {h.lower() for h in allowed_hosts if not h.startswith("*")}
        self.suffixes = tuple(h[1:].lower() for h in allowed_hosts if h.startswith("*.") and len(h) > 2)

    def ok(self, host: str) -> bool:
        if self.any:
            return True
        h = host.strip().lower()
        if h.startswith("["):                                   # [::1]:8000
            h = h.split("]", 1)[0] + "]"
        else:
            h = h.split(":", 1)[0]
        return bool(h) and (h in self.exact or (bool(self.suffixes) and h.endswith(self.suffixes)))

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        host = dict(scope.get("headers") or []).get(b"host", b"").decode("latin-1")
        if not self.ok(host):
            return await _send_error(send, ApiError("invalid_input", "Invalid host header."))
        return await self.app(scope, receive, send)


class _BodyTooLarge(Exception):
    pass


async def _send_error(send, err: ApiError) -> None:
    resp = err.response()
    hs = [(k.encode(), v.encode()) for k, v in resp.headers.items()] + SECURITY_HEADERS
    await send({"type": "http.response.start", "status": resp.status_code, "headers": hs})
    await send({"type": "http.response.body", "body": resp.body})


class _ReleasingStream(StreamingResponse):
    """StreamingResponse that always runs `release` once the response is over, including when the client went away
    before the body iterator was ever started (SR-34)."""

    def __init__(self, content, release: Callable[[], None], **kw: Any):
        super().__init__(content, **kw)
        self._release = release

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self._release()
            aclose = getattr(self.body_iterator, "aclose", None)
            if aclose is not None:
                with contextlib.suppress(Exception):
                    await aclose()


def create_app(settings: Settings | None = None, *, registry: Registry | None = None,
               clock: Callable[[], dt.datetime] | None = None, http_client: httpx.AsyncClient | None = None,
               db: Database | None = None, start_monitor: bool | None = None) -> FastAPI:
    s = settings or Settings.from_env()
    reg = registry if registry is not None else Registry.load(provider_env(), s.price_providers, s.news_providers)
    database = db or Database(s.db_path)
    client = http_client or build_client(reg.allowed_hosts(), timeout_s=s.http_timeout_s,
                                         connect_timeout_s=s.http_connect_timeout_s, proxy=s.egress_proxy,
                                         max_response_bytes=s.max_response_bytes,
                                         host_limits=parse_host_limits(s.host_rate_limits))
    core = Core(s, database, reg, client, clock or timeutil.utcnow)
    monitor = Monitor(core)
    run_monitor = s.monitor_enabled if start_monitor is None else start_monitor

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        if run_monitor:
            monitor.start()
        try:
            yield
        finally:
            await monitor.stop()
            if http_client is None:
                await client.aclose()

    app = FastAPI(title="MinuteLens API", version="1", lifespan=lifespan,
                  docs_url="/docs" if s.expose_docs else None, redoc_url=None,
                  openapi_url="/openapi.json" if s.expose_docs else None)
    app.state.core, app.state.monitor, app.state.settings = core, monitor, s
    app.add_middleware(HostCheckMiddleware, allowed_hosts=s.allowed_hosts)
    app.add_middleware(EdgeMiddleware, max_body=s.max_body_bytes)       # outermost

    ip_buckets = TokenBuckets(s.rl_ip_capacity, s.rl_ip_rate)
    dev_buckets = TokenBuckets(s.rl_device_capacity, s.rl_device_rate)
    enroll_ip = TokenBuckets(s.rl_enroll_ip_capacity, s.rl_enroll_ip_rate)
    enroll_global = TokenBuckets(s.rl_enroll_global_capacity, s.rl_enroll_global_rate)
    refresh_ip = TokenBuckets(s.rl_refresh_capacity, s.rl_refresh_rate)
    streams: dict[str, int] = {}
    app.state.streams = streams
    xff_warned = {"done": False}
    app.state.limiters = {"ip": ip_buckets, "device": dev_buckets, "enroll_ip": enroll_ip,
                          "enroll_global": enroll_global, "refresh_ip": refresh_ip}

    # ---- errors ------------------------------------------------------------------------------------------
    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return exc.response()

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        fields = sorted({".".join(str(p) for p in e.get("loc", ())[1:]) or "body" for e in exc.errors()})
        return ApiError("invalid_input", f"Invalid or missing: {', '.join(fields)[:200]}.").response()

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 404:
            return ApiError("not_found", "Not found.").response()
        if exc.status_code == 405:
            return ApiError("invalid_input", "Method not allowed.", status=405).response()
        return ApiError("internal" if exc.status_code >= 500 else "invalid_input", "Request failed.",
                        status=exc.status_code).response()

    @app.exception_handler(TimeoutError)          # asyncio.TimeoutError is the same class (Python >= 3.11)
    async def _timeout(request: Request, exc: TimeoutError):
        # A slow upstream is a provider problem, never `internal` (QA-01).
        log.warning("timeout on %s", request.url.path)
        return ApiError("provider_unavailable", "A data provider did not answer in time.",
                        retryable=True, retry_after_s=5).response()

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.error("unhandled error on %s: %s", request.url.path, type(exc).__name__, exc_info=exc)
        return ApiError("internal", "Internal error.", retryable=True).response()

    # ---- dependencies ------------------------------------------------------------------------------------
    def client_ip(request: Request) -> str:
        peer = request.client.host if request.client else "unknown"
        if peer not in s.trusted_proxies and "x-forwarded-for" in request.headers and not xff_warned["done"]:
            # SR-40: a proxy we do not trust is in front of us, so every client shares its IP for rate limits.
            xff_warned["done"] = True
            log.warning("security_event=untrusted_proxy X-Forwarded-For received from a peer that is not in "
                        "MINUTELENS_TRUSTED_PROXIES; per-IP limits see the proxy's address. Set "
                        "MINUTELENS_TRUSTED_PROXIES to the proxy IP (172.28.0.10 for the Caddy profile).")
        if peer in s.trusted_proxies:
            xff = [x.strip() for x in request.headers.get("x-forwarded-for", "").split(",") if x.strip()]
            for hop in reversed(xff):
                if hop not in s.trusted_proxies:
                    return hop[:64]
        return peer

    def limit_ip(request: Request) -> str:
        if "access_token" in request.query_params or "token" in request.query_params:
            raise ApiError("invalid_input", "Tokens are accepted only in the Authorization header.")
        ip = client_ip(request)
        wait = ip_buckets.take(ip)
        if wait:
            raise ApiError("rate_limited", "Too many requests.", retryable=True, retry_after_s=wait)
        return ip

    def require_auth(request: Request, _ip: str = Depends(limit_ip)) -> Principal:
        p = core.auth.authenticate(request.headers.get("authorization"), core.now_ms())
        request.scope.setdefault("state", {})["device_tag"] = p.device_id
        wait = dev_buckets.take(p.device_id)
        if wait:
            raise ApiError("rate_limited", "Too many requests from this device.", retryable=True, retry_after_s=wait)
        return p

    def token_json(pair) -> dict[str, Any]:
        return {"access_token": pair.access_token,
                "access_expires_at": timeutil.fmt(timeutil.from_ms(pair.access_expires_ms), "second"),
                "refresh_token": pair.refresh_token,
                "refresh_expires_at": timeutil.fmt(timeutil.from_ms(pair.refresh_expires_ms), "second"),
                "device_id": pair.device_id}

    # ---- health (local only, unauthenticated, says nothing) ----------------------------------------------
    @app.get("/healthz", include_in_schema=False)
    async def healthz(request: Request):
        if not request.client or request.client.host not in ("127.0.0.1", "::1"):
            raise ApiError("not_found", "Not found.")
        return PlainTextResponse("ok")

    # ---- auth --------------------------------------------------------------------------------------------
    @app.post("/v1/auth/enroll", response_model=TokenResponse)
    async def enroll(body: EnrollRequest, ip: str = Depends(limit_ip)):
        for bucket, key, label in ((enroll_ip, ip, "ip"), (enroll_global, "global", "global")):
            wait = bucket.take(key)
            if wait:
                log.warning("security_event=enroll_lockout scope=%s", label)
                raise ApiError("rate_limited", "Too many enrollment attempts.", retryable=True, retry_after_s=wait)
        try:
            pair = core.auth.enroll(body.enrollment_code, body.device_name, core.now_ms())
        except ApiError as e:
            if e.code == "unauthenticated":
                log.warning("security_event=enroll_failed")
            raise
        return token_json(pair)

    @app.post("/v1/auth/refresh", response_model=TokenResponse)
    async def refresh(body: RefreshRequest, ip: str = Depends(limit_ip)):
        wait = refresh_ip.take(ip)
        if wait:
            raise ApiError("rate_limited", "Too many refresh attempts.", retryable=True, retry_after_s=wait)
        return token_json(core.auth.refresh(body.refresh_token, core.now_ms()))

    @app.post("/v1/auth/logout", status_code=204)
    async def logout(p: Principal = Depends(require_auth)):
        core.auth.logout(p.device_id, core.now_ms())
        return Response(status_code=204)

    # ---- data --------------------------------------------------------------------------------------------
    @app.get("/v1/status", response_model=StatusResponse)
    async def status(p: Principal = Depends(require_auth)):
        return core.status(p.device_id)

    @app.get("/v1/instruments/search", response_model=InstrumentsResponse)
    async def instruments_search(q: str | None = Query(None), limit: int | None = Query(None),
                                 p: Principal = Depends(require_auth)):
        qq = V.text_query(q, s.max_query_len, required=True)
        return await core.search_instruments(qq, V.limit(limit, 20, s.max_search_limit), p.device_id)

    @app.get("/v1/quotes", response_model=QuotesResponse)
    async def quotes(ids: str | None = Query(None), p: Principal = Depends(require_auth)):
        idl = V.id_list(ids, s.max_ids)
        core.universe.ensure_soon(idl)          # QA-03: requested ids join the matching universe
        return await core.get_quotes(idl, p.device_id)

    @app.get("/v1/bars", response_model=BarsResponse)
    async def bars(id: str | None = Query(None), from_: str | None = Query(None, alias="from"),
                   to: str | None = Query(None), sessions: str | None = Query(None),
                   adjustment: str | None = Query(None), p: Principal = Depends(require_auth)):
        iid = V.instrument_id(id)
        start, end = V.time_range(from_, to, max_days=s.max_bar_calendar_days, now=core.now(),
                                  too_long="At most 5 trading days of 1-minute bars per call.")
        core.universe.ensure_soon([iid])
        sess = V.csv_enum(sessions, V.SESSIONS, "sessions", default=["regular", "pre", "post"])
        adj = (adjustment or "raw")
        if adj not in V.ADJUSTMENTS:
            raise ApiError("invalid_input", "'adjustment' must be raw or split.")
        return await core.get_bars(iid, start, end, sess, adj, p.device_id)

    @app.get("/v1/calendar", response_model=CalendarResponse)
    async def calendar(from_: str | None = Query(None, alias="from"), to: str | None = Query(None),
                       p: Principal = Depends(require_auth)):
        start, end = V.time_range(from_, to, max_days=s.max_calendar_range_days + 1, now=core.now())
        return core.calendar(start.date(), end.date())

    @app.get("/v1/news/search", response_model=NewsSearchResponse)
    async def news_search(q: str | None = Query(None), ids: str | None = Query(None), kinds: str | None = Query(None),
                          sources: str | None = Query(None), from_: str | None = Query(None, alias="from"),
                          to: str | None = Query(None), min_relevance: float | None = Query(None),
                          limit: int | None = Query(None), cursor: str | None = Query(None, max_length=256),
                          time_basis: str | None = Query(None), p: Principal = Depends(require_auth)):
        qq = V.text_query(q, s.max_query_len)
        idl = V.id_list(ids, s.max_ids, required=False)
        start, end = V.time_range(from_, to, max_days=s.max_news_range_days, required=False,
                                  default_span=dt.timedelta(days=1), now=core.now())
        basis = time_basis or "published"
        if basis not in ("published", "received"):
            raise ApiError("invalid_input", "'time_basis' must be published or received.")
        return await core.news_search(q=qq, ids=idl, kinds=V.csv_enum(kinds, V.KINDS, "kinds"),
                                      sources=V.sources(sources), start=start, end=end,
                                      min_relevance=V.relevance(min_relevance),
                                      limit=V.limit(limit, 50, s.max_news_limit), cursor=cursor,
                                      time_basis=basis, device_id=p.device_id)

    @app.get("/v1/news/{story_id}", response_model=StoryResponse)
    async def news_story(story_id: str, p: Principal = Depends(require_auth)):
        return core.story(V.story_id(story_id))

    @app.get("/v1/coverage", response_model=CoverageResponse)
    async def coverage(from_: str | None = Query(None, alias="from"), to: str | None = Query(None),
                       provider: str | None = Query(None, max_length=64), kind: str | None = Query(None),
                       id: str | None = Query(None), p: Principal = Depends(require_auth)):
        start, end = V.time_range(from_, to, max_days=s.max_coverage_range_days, now=core.now())
        if kind not in (None, "news", "prices"):
            raise ApiError("invalid_input", "'kind' must be news or prices.")
        iid = V.instrument_id(id) if id is not None else None
        if iid is not None and kind == "news":
            raise ApiError("invalid_input", "'id' applies to kind=prices (price recording coverage).")
        return core.coverage_report(start, end, provider, "prices" if iid else kind, iid)

    # ---- stream ------------------------------------------------------------------------------------------
    @app.get("/v1/stream")
    async def stream(request: Request, ids: str | None = Query(None), p: Principal = Depends(require_auth)):
        idl = V.id_list(ids, s.max_ids, required=False)
        raw_last = request.headers.get("last-event-id")
        last_id: int | None = None
        if raw_last is not None and raw_last != "":
            if not LAST_EVENT_ID_RE.match(raw_last):
                raise ApiError("invalid_input", "Last-Event-ID must be a decimal of at most 20 digits.")
            last_id = int(raw_last)
        if streams.get(p.device_id, 0) >= s.max_streams_per_device:
            # Contract §13.5: tell the client why, then close.
            async def refuse():
                yield format_plain("status", {"closing": "too_many_streams",
                                              "max_streams": s.max_streams_per_device})
            return StreamingResponse(refuse(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})
        # Contract §14: the ids the phone sends on connect are its watchlist; the union over enrolled devices is
        # recorded continuously (stored per device, dropped after retention_watch_days or on revoke/purge).
        core.market.set_watched(p.device_id, idl, core.now_ms())
        core.universe.ensure_soon(idl)
        # SR-34: the slot and the bus subscription are released exactly once, whether the generator ran to its
        # finally, never started (client gone before http.response.start) or the response failed to send.
        released = {"done": False}
        sub = None

        def release() -> None:
            if released["done"]:
                return
            released["done"] = True
            if sub is not None:
                sub.close()
            streams[p.device_id] = max(0, streams.get(p.device_id, 1) - 1)
            monitor.notify_ids_changed()

        streams[p.device_id] = streams.get(p.device_id, 0) + 1
        try:
            sub, replay, resync = core.bus.subscribe(set(idl), last_id)
            monitor.notify_ids_changed()
        except BaseException:
            release()
            raise
        started = time.monotonic()

        async def gen():
            try:
                yield f"retry: 5000\n".encode()
                yield format_plain("status", {"connected": True, "resumed": last_id is not None and not resync,
                                              "resync": resync, "server_time": timeutil.fmt_ms(core.now()),
                                              "access_expires_at": timeutil.fmt(timeutil.from_ms(p.access_expires_ms))})
                for ev in replay:
                    yield format_event(ev)
                last_check = time.monotonic()
                while True:
                    remaining = (p.access_expires_ms - core.now_ms()) / 1000
                    lifetime = s.sse_max_seconds - (time.monotonic() - started)
                    if remaining <= 0:
                        yield format_plain("status", {"closing": "access_expired"})
                        return
                    if lifetime <= 0:
                        yield format_plain("status", {"closing": "shutdown", "reason": "max_duration"})
                        return
                    if time.monotonic() - last_check >= min(s.sse_heartbeat_s, 60):
                        last_check = time.monotonic()
                        if not core.auth.is_active(p.device_id, core.now_ms()):
                            yield format_plain("status", {"closing": "revoked"})
                            return
                    try:
                        ev = await asyncio.wait_for(sub.q.get(), timeout=max(0.01, min(s.sse_heartbeat_s, remaining,
                                                                                      lifetime)))
                        yield format_event(ev)
                    except asyncio.TimeoutError:
                        yield b": hb\n\n"
                    if sub.overflow:
                        yield format_plain("status", {"closing": "shutdown", "reason": "slow_consumer"})
                        return
            finally:
                release()

        return _ReleasingStream(gen(), release, media_type="text/event-stream",
                                headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    return app

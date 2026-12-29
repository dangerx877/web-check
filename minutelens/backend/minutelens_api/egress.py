"""The single outbound HTTP client, shared by every adapter (SR-06, SR-16).

Every request passes the allow-list transport:
  * scheme https, port 443 (or default), no userinfo, host in the union of the enabled adapters' `hosts`;
  * redirects are never followed: a 3xx response is turned into EgressBlocked (adapters map it to provider_unavailable);
  * response bodies are capped at max_response_bytes *after* decompression (we decode gzip/deflate ourselves with a
    bounded decompressor and refuse other encodings), so decompression bombs abort early;
  * TLS verification is always on (system/certifi CAs, TLS >= 1.2); connect and read timeouts are set.
Environment proxy variables are ignored (trust_env=False) so they cannot bypass the allow-list; an explicit forward
proxy can be configured with MINUTELENS_EGRESS_PROXY and the allow-list still applies."""
from __future__ import annotations

import contextvars
import logging
import ssl
import threading
import time
import zlib
from collections import Counter
from typing import AsyncIterator, Callable

import httpx

log = logging.getLogger("minutelens.egress")

blocked_counter: Counter[str] = Counter()


class EgressBlocked(httpx.RequestError):
    """Raised for a request to a host/scheme/port that is not approved, for a redirect, or for an oversized body."""


class BudgetExceeded(EgressBlocked):
    """The device's daily provider-call budget ran out in the middle of a provider call (SR-33)."""


class HostRateLimited(EgressBlocked):
    """The process-wide per-host limiter refused an upstream call (SR-33). retry_after_s says when to retry."""

    def __init__(self, message: str, *, request: httpx.Request, retry_after_s: float):
        super().__init__(message, request=request)
        self.retry_after_s = retry_after_s


class CallMeter:
    """Counts the upstream HTTP calls made during one Core.call (set through `current_meter`). The first call was
    reserved by the core before the adapter ran; every further call is charged through `charge(1)`, which returns
    0 when allowed or the seconds until the budget resets."""

    def __init__(self, charge: Callable[[int], float] | None = None):
        self.calls = 0
        self.charge = charge
        self.budget_wait: float | None = None
        self.host_wait: float | None = None

    def on_request(self, request: httpx.Request) -> None:
        self.calls += 1
        if self.calls > 1 and self.charge is not None:
            wait = self.charge(1)
            if wait:
                self.budget_wait = wait
                raise BudgetExceeded("daily provider-call budget exhausted", request=request)


current_meter: contextvars.ContextVar[CallMeter | None] = contextvars.ContextVar("minutelens_call_meter",
                                                                               default=None)


class HostLimiter:
    """One token bucket per upstream host, shared by every caller in the process (price REST, news adapters, the
    monitor). Configured as {"finnhub.io": (50, 60.0)} = 50 calls per 60 s."""

    def __init__(self, limits: dict[str, tuple[float, float]] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.limits = {_norm(h): v for h, v in (limits or {}).items()}
        self.clock = clock
        self._b: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def take(self, host: str) -> float:
        lim = self.limits.get(_norm(host))
        if lim is None:
            return 0.0
        cap, per_s = lim
        rate = cap / per_s
        now = self.clock()
        with self._lock:
            tokens, last = self._b.get(host, (cap, now))
            tokens = min(cap, tokens + (now - last) * rate)
            if tokens >= 1:
                self._b[host] = (tokens - 1, now)
                return 0.0
            self._b[host] = (tokens, now)
            return (1 - tokens) / rate


def parse_host_limits(spec: str | None) -> dict[str, tuple[float, float]]:
    """'finnhub.io=50/60,api.example.com=10/1' -> {host: (calls, seconds)}. Bad entries are ignored."""
    out: dict[str, tuple[float, float]] = {}
    for part in (spec or "").split(","):
        host, _, lim = part.strip().partition("=")
        n, _, sec = lim.partition("/")
        try:
            calls, per = float(n), float(sec or 60)
        except ValueError:
            continue
        if host and calls > 0 and per > 0:
            out[_norm(host)] = (calls, per)
    return out


def _norm(host: str) -> str:
    return host.strip().lower().rstrip(".")


class _CappedStream(httpx.AsyncByteStream):
    def __init__(self, inner: httpx.AsyncByteStream, encoding: str, cap: int, request: httpx.Request):
        self.inner, self.cap, self.request = inner, cap, request
        if encoding == "gzip":
            self.dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            self.dec = zlib.decompressobj()
        else:
            self.dec = None
        self.total = 0

    def _count(self, n: int) -> None:
        self.total += n
        if self.total > self.cap:
            blocked_counter["oversize"] += 1
            log.warning("egress: response from %s exceeded %d bytes; aborted", self.request.url.host, self.cap)
            raise EgressBlocked("response body too large", request=self.request)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self.inner:
            if self.dec is None:
                self._count(len(chunk))
                yield chunk
                continue
            data = self.dec.decompress(chunk, self.cap - self.total + 1)
            self._count(len(data))
            if self.dec.unconsumed_tail:
                self._count(self.cap + 1)
            yield data
        if self.dec is not None:
            tail = self.dec.flush()
            self._count(len(tail))
            if tail:
                yield tail

    async def aclose(self) -> None:
        await self.inner.aclose()


class AllowListTransport(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport, allowed_hosts: set[str] | frozenset[str],
                 max_response_bytes: int = 10 * 1024 * 1024, host_limiter: HostLimiter | None = None):
        self.inner = inner
        self.allowed = frozenset(_norm(h) for h in allowed_hosts if h)
        self.max_response_bytes = max_response_bytes
        self.host_limiter = host_limiter or HostLimiter()

    def _block(self, request: httpx.Request, why: str) -> None:
        blocked_counter[why] += 1
        log.warning("egress blocked (%s): host=%s", why, _norm(request.url.host or ""))
        raise EgressBlocked(f"egress blocked: {why}", request=request)

    def check(self, request: httpx.Request) -> None:
        url = request.url
        if url.scheme != "https":
            self._block(request, "scheme")
        if url.port not in (None, 443):
            self._block(request, "port")
        if url.userinfo:
            self._block(request, "userinfo")
        if _norm(url.host or "") not in self.allowed:
            self._block(request, "host")

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.check(request)
        meter = current_meter.get()
        host = _norm(request.url.host or "")
        wait = self.host_limiter.take(host)
        if wait:
            blocked_counter["host_rate"] += 1
            if meter is not None:
                meter.host_wait = wait
            raise HostRateLimited(f"upstream call limit for {host}", request=request, retry_after_s=wait)
        if meter is not None:
            meter.on_request(request)          # SR-33: the device budget is charged per upstream call
        request.headers["Accept-Encoding"] = "gzip, deflate"
        resp = await self.inner.handle_async_request(request)
        if 300 <= resp.status_code < 400:
            await resp.aclose()
            self._block(request, "redirect")
        enc = resp.headers.get("content-encoding", "identity").strip().lower()
        if enc not in ("identity", "", "gzip", "deflate"):
            await resp.aclose()
            self._block(request, "encoding")
        headers = [(k, v) for k, v in resp.headers.raw if k.lower() not in (b"content-encoding", b"content-length")]
        stream = _CappedStream(resp.stream, enc, self.max_response_bytes, request)  # type: ignore[arg-type]
        return httpx.Response(resp.status_code, headers=headers, stream=stream, extensions=resp.extensions,
                              request=request)

    async def aclose(self) -> None:
        await self.inner.aclose()


def build_client(allowed_hosts: set[str], *, timeout_s: float = 15.0, connect_timeout_s: float = 5.0,
                 proxy: str | None = None, inner: httpx.AsyncBaseTransport | None = None,
                 max_response_bytes: int = 10 * 1024 * 1024,
                 host_limits: dict[str, tuple[float, float]] | None = None) -> httpx.AsyncClient:
    if inner is None:
        ctx = ssl.create_default_context()          # CERT_REQUIRED + hostname checking
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        inner = httpx.AsyncHTTPTransport(verify=ctx, retries=0, proxy=proxy,
                                         limits=httpx.Limits(max_connections=20, max_keepalive_connections=10))
    transport = AllowListTransport(inner, allowed_hosts, max_response_bytes, HostLimiter(host_limits))
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout_s, connect=connect_timeout_s),
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "MinuteLens-backend/0.1"},
    )


class WebSocketBlocked(ConnectionError):
    """A websocket connect to a non-approved URL."""


def check_ws_url(url: str, allowed_hosts: set[str] | frozenset[str]) -> None:
    u = httpx.URL(url)
    host = _norm(u.host or "")
    allowed = frozenset(_norm(h) for h in allowed_hosts)
    why = None
    if u.scheme != "wss":
        why = "scheme"
    elif u.port not in (None, 443):
        why = "port"
    elif u.userinfo:
        why = "userinfo"
    elif host not in allowed:
        why = "host"
    if why:
        blocked_counter["ws_" + why] += 1
        log.warning("egress blocked (websocket %s): host=%s", why, host)
        raise WebSocketBlocked(f"websocket egress blocked: {why}")


def guard_ws_connect(connect, allowed_hosts: set[str] | frozenset[str]):
    """Wrap an adapter's websocket connect(url) so only wss://<declared host>:443 can be opened (SR-06)."""
    if getattr(connect, "_minutelens_guarded", False):
        return connect

    def guarded(url: str, *args, **kwargs):
        check_ws_url(url, allowed_hosts)
        return connect(url, *args, **kwargs)

    guarded._minutelens_guarded = True  # type: ignore[attr-defined]
    return guarded


def guard_adapters(adapters, allowed_hosts: set[str]) -> int:
    """Install the websocket guard on every adapter that opens websockets through a `_connect`/`connect` hook.
    Returns how many were guarded."""
    n = 0
    for a in adapters:
        for attr in ("_connect", "connect_ws"):
            fn = getattr(a, attr, None)
            if callable(fn):
                setattr(a, attr, guard_ws_connect(fn, allowed_hosts))
                n += 1
    return n


class _SafeWsConnect:
    """Websocket connect wrapper that never lets the URL (which may carry a provider token in its query, e.g.
    Finnhub `?token=`) escape in an exception message or traceback chain. Usable as `async with` or `await`."""

    def __init__(self, factory, url: str):
        self._factory, self._host = factory, _norm(httpx.URL(url).host or "")
        self._cm = None

    def _wrap(self, e: BaseException) -> ConnectionError:
        from .logsafe import redact
        return ConnectionError(f"websocket connect to {self._host} failed: {type(e).__name__}: {redact(str(e))}"[:300])

    async def __aenter__(self):
        try:
            self._cm = self._factory()
            return await self._cm.__aenter__()
        except Exception as e:  # noqa: BLE001
            raise self._wrap(e) from None

    async def __aexit__(self, *exc):
        return await self._cm.__aexit__(*exc) if self._cm is not None else False

    def __await__(self):
        async def run():
            try:
                return await self._factory()
            except Exception as e:  # noqa: BLE001
                raise self._wrap(e) from None
        return run().__await__()


def make_ws_connect(allowed_hosts: set[str] | frozenset[str], proxy: str | None = None, inner=None):
    """The core's websocket hook (contract §13.8): `connect(url, **kw)` checks the URL against the allow-list
    (wss, port 443, declared host) and opens it with TLS verification on and env proxies ignored."""
    allowed = frozenset(allowed_hosts)

    def connect(url: str, **kwargs):
        check_ws_url(url, allowed)
        if inner is not None:
            return _SafeWsConnect(lambda: inner(url, **kwargs), url)
        import websockets
        opts = {"open_timeout": 15, "ping_interval": 20, "ping_timeout": 20, "max_size": 2 ** 22,
                "proxy": proxy}            # None = no proxy (do not read HTTPS_PROXY from the environment)
        opts.update({k: v for k, v in kwargs.items() if k in ("open_timeout", "ping_interval", "ping_timeout",
                                                               "max_size", "additional_headers")})
        return _SafeWsConnect(lambda: websockets.connect(url, **opts), url)

    connect._minutelens_guarded = True  # type: ignore[attr-defined]
    return connect

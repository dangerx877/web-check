"""Outbound HTTP for connectors and integrations (``platform.http``).

Every request made by a connector should go through :class:`HttpClient` so that it gets:

* per-host **rate limiting** (token bucket; ``http.per_host_rate`` / ``http.host_rates`` / per client),
* **retries** with exponential backoff on 429/502/503/504 and transport errors, honouring
  ``Retry-After`` (seconds or HTTP date, capped by ``http.max_retry_after``),
* per-request **timeouts** plus an overall **deadline** (all retries and redirects),
* a **response size cap** on *decoded* bytes (bounded gzip/deflate decoder – decompression-bomb safe),
* optional **GET caching** with ETag/Last-Modified revalidation (``cache_ttl=``),
* a consistent, configurable **User-Agent** with contact string, proxy support,
* an **SSRF scope guard**: hosts resolving to private/loopback/link-local/reserved addresses are
  refused (every redirect hop too) unless ``allow_private`` or the host is allow-listed.

Tests inject a transport::

    p = Platform.for_testing(tmp_path, transport=httpx.MockTransport(handler))
    client = p.http.client("nvd", rate=50)
    data = client.get_json("https://services.nvd.nist.gov/rest/json/cves/2.0", params={...})
"""

from __future__ import annotations

import email.utils
import json as _json
import logging
import datetime as _dt
import random
import re
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

import httpx

from .config import HttpSettings

log = logging.getLogger(__name__)

RETRY_STATUSES = {429, 502, 503, 504}
IDEMPOTENT = {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class HttpError(Exception):
    pass


class ScopeError(HttpError):
    """Refused by the SSRF scope guard."""


class ResponseTooLarge(HttpError):
    pass


class DeadlineExceeded(HttpError):
    pass


class TransportError(HttpError):
    pass


class HttpStatusError(HttpError):
    def __init__(self, response: "HttpResponse"):
        self.response = response
        self.status = response.status
        super().__init__(f"HTTP {response.status} for {_safe_url(response.url)}")


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: httpx.Headers
    content: bytes
    elapsed: float = 0.0
    from_cache: bool = False
    revalidated: bool = False
    history: list[str] = field(default_factory=list)
    method: str = "GET"

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def encoding(self) -> str:
        ct = self.headers.get("content-type", "")
        for part in ct.split(";")[1:]:
            k, _, v = part.strip().partition("=")
            if k.lower() == "charset" and v:
                return v.strip('"\' ') or "utf-8"
        return "utf-8"

    @property
    def text(self) -> str:
        try:
            return self.content.decode(self.encoding, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return _json.loads(self.content.decode("utf-8-sig") if self.content else "null")

    def raise_for_status(self) -> "HttpResponse":
        if not self.ok:
            raise HttpStatusError(self)
        return self


# ---------------------------------------------------------- rate limiting --
class TokenBucket:
    """Thread-safe token bucket: ``rate`` tokens/second, capacity ``burst``."""

    def __init__(self, rate: float, burst: float = 1.0, *, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep):
        if rate <= 0:
            raise ValueError("rate must be > 0")
        self.rate = float(rate)
        self.burst = max(1.0, float(burst))
        self.tokens = self.burst
        self.clock = clock
        self.sleep = sleep
        self.updated = clock()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.updated) * self.rate)
        self.updated = now

    def reserve(self, n: float = 1.0) -> float:
        """Take ``n`` tokens (possibly going negative) and return how long the caller must wait."""
        with self._lock:
            self._refill()
            self.tokens -= n
            return 0.0 if self.tokens >= 0 else -self.tokens / self.rate

    def acquire(self, n: float = 1.0, timeout: float | None = None) -> bool:
        wait = self.reserve(n)
        if timeout is not None and wait > timeout:
            with self._lock:          # give the tokens back; caller gives up
                self.tokens += n
            return False
        if wait > 0:
            self.sleep(wait)
        return True

    def set_rate(self, rate: float, burst: float | None = None) -> None:
        with self._lock:
            self._refill()
            self.rate = float(rate)
            if burst is not None:
                self.burst = max(1.0, float(burst))
                self.tokens = min(self.tokens, self.burst)


class RateLimiters:
    """Per-host buckets shared by all clients of one factory (the stricter rate wins)."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep):
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = threading.Lock()
        self.clock, self.sleep = clock, sleep

    def get(self, host: str, rate: float, burst: float) -> TokenBucket:
        with self._lock:
            b = self._buckets.get(host)
            if b is None:
                b = self._buckets[host] = TokenBucket(rate, burst, clock=self.clock, sleep=self.sleep)
            elif rate < b.rate:
                b.set_rate(rate, min(burst, b.burst))
            return b


# ------------------------------------------------------------ scope guard --
def _ip_is_non_public(ip: str) -> bool:
    from ..core.context import ip_is_non_public
    return ip_is_non_public(ip)


def default_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({i[4][0] for i in infos})


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    if not value:
        return None
    v = value.strip()
    if v.isdigit():
        return float(v)
    try:
        dt = email.utils.parsedate_to_datetime(v)
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:   # "-0000" / zone-less forms: HTTP-dates are always UTC (RFC 9110 §5.6.7)
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return max(0.0, dt.timestamp() - (now if now is not None else time.time()))


# ----------------------------------------------------------------- client --
class HttpClient:
    """A configured client (one per connector is typical). Thread-safe."""

    def __init__(self, factory: "HttpClientFactory", name: str = "default", *, rate: float | None = None,
                 burst: float | None = None, allow_private: bool | None = None, allow_hosts: Iterable[str] = (),
                 cache_ttl: float | None = None, headers: Mapping[str, str] | None = None,
                 max_bytes: int | None = None, verify: bool | str | None = None):
        self.factory = factory
        self.settings = factory.settings
        self.name = name
        self.rate = rate
        self.burst = burst
        self.allow_private = self.settings.allow_private if allow_private is None else allow_private
        self.allow_hosts = {h.lower() for h in (*self.settings.allow_private_hosts, *allow_hosts)}
        self.default_cache_ttl = cache_ttl
        self.headers = dict(headers or {})
        self.max_bytes = max_bytes or self.settings.max_response_bytes
        self._client = factory._make_httpx_client(verify)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------- helpers --
    def _bucket(self, host: str) -> TokenBucket:
        st = self.settings
        rate = self.rate or st.host_rates.get(host) or st.per_host_rate
        burst = self.burst or (1 if (self.rate or st.host_rates.get(host)) else st.per_host_burst)
        return self.factory.limiters.get(host, rate, burst)

    def check_scope(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise ScopeError(f"refusing non-http(s) URL scheme {parts.scheme!r}")
        host = (parts.hostname or "").lower()
        if not host:
            raise ScopeError("URL has no host")
        if self.allow_private or host in self.allow_hosts:
            return
        import ipaddress

        from ..core.target import canonical_ipv4
        try:
            ipaddress.ip_address(host.strip("[]").split("%")[0])
            ips = [host.strip("[]")]
        except ValueError:
            try:
                canon = canonical_ipv4(host)       # 0177.0.0.1, 0x7f.1, 2130706433: what getaddrinfo would dial
            except ValueError:
                raise ScopeError(f"refusing malformed numeric host {host!r}") from None
            ips = [canon] if canon else self.factory.resolver(host)
        bad = [ip for ip in ips if _ip_is_non_public(ip)]
        if bad:
            raise ScopeError(f"refusing request to {host}: resolves to non-public address {bad[0]} "
                             "(set allow_private or allow-list the host if this is intended)")

    def _cache_key(self, url: str, headers: Mapping[str, str]) -> str:
        accept = {k.lower(): v for k, v in headers.items()}.get("accept", "")
        return f"{self.name}|GET|{url}|accept={accept}"

    # ------------------------------------------------------- request --
    def request(self, method: str, url: str, *, params: Mapping[str, Any] | None = None,
                headers: Mapping[str, str] | None = None, json: Any = None, data: Any = None,
                content: bytes | None = None, timeout: float | None = None, deadline: float | None = None,
                max_bytes: int | None = None, cache_ttl: float | None = None, retries: int | None = None,
                follow_redirects: bool = True) -> HttpResponse:
        """Perform a request. Non-2xx responses are *returned* (use ``raise_for_status()``)."""
        method = method.upper()
        clock, sleep = self.factory.clock, self.factory.sleep
        start = clock()
        end = start + (deadline or self.settings.deadline)
        if params:
            sep = "&" if urllib.parse.urlsplit(url).query else "?"
            url = url + sep + urllib.parse.urlencode(
                [(k, v) for k, v in params.items() if v is not None], doseq=True)
        hdrs = {**self.headers, **(headers or {})}
        ttl = cache_ttl if cache_ttl is not None else self.default_cache_ttl
        cache = self.factory.cache if (method == "GET" and ttl and ttl > 0) else None
        cached = None
        if cache is not None:
            key = self._cache_key(url, hdrs)
            cached = cache.get_entry("http", key, allow_stale=True)
            if cached is not None and not cached.stale:
                return self._from_cache(cached, url, method)
            if cached is not None:
                if cached.meta.get("etag"):
                    hdrs["If-None-Match"] = cached.meta["etag"]
                if cached.meta.get("last_modified"):
                    hdrs["If-Modified-Since"] = cached.meta["last_modified"]
        body = None
        if json is not None:
            body = _json.dumps(json).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        elif content is not None:
            body = content
        retries = self.settings.max_retries if retries is None else retries
        attempt = 0
        while True:
            remaining = end - clock()
            if remaining <= 0:
                raise DeadlineExceeded(f"deadline exceeded for {method} {_safe_url(url)}")
            try:
                resp = self._send(method, url, hdrs, body, data, timeout, end, max_bytes or self.max_bytes,
                                  follow_redirects)
            except (ScopeError, ResponseTooLarge, DeadlineExceeded):
                raise
            except httpx.TransportError as e:
                if attempt < retries and method in IDEMPOTENT:
                    wait = self._backoff(attempt)
                    if clock() + wait < end:
                        attempt += 1
                        log.info("%s %s transport error (%s); retry %d in %.1fs", method, _safe_url(url),
                                 type(e).__name__, attempt, wait)
                        sleep(wait)
                        continue
                raise TransportError(f"{type(e).__name__}: {_redact_urls(str(e))} ({method} {_safe_url(url)})") from e
            if resp.status in RETRY_STATUSES and attempt < retries and (resp.status == 429 or method in IDEMPOTENT):
                ra = parse_retry_after(resp.headers.get("retry-after"))
                wait = ra if ra is not None else self._backoff(attempt)
                if wait <= self.settings.max_retry_after and clock() + wait < end:
                    attempt += 1
                    log.info("%s %s -> %d; retry %d in %.1fs", method, _safe_url(url), resp.status, attempt, wait)
                    sleep(wait)
                    continue
            resp.elapsed = clock() - start
            break
        if cache is not None:
            key = self._cache_key(url, hdrs)
            if resp.status == 304 and cached is not None:
                cache.touch("http", key, ttl)
                r = self._from_cache(cached, url, method)
                r.revalidated, r.from_cache = True, True
                return r
            cc = resp.headers.get("cache-control", "").lower()
            if resp.status == 200 and "no-store" not in cc:
                cache.set("http", key, resp.content, ttl, meta={
                    "status": resp.status, "url": resp.url,
                    "headers": {k: v for k, v in resp.headers.items()
                                if k.lower() in ("content-type", "etag", "last-modified", "content-language")},
                    "etag": resp.headers.get("etag"), "last_modified": resp.headers.get("last-modified")})
        return resp

    def _from_cache(self, entry: Any, url: str, method: str) -> HttpResponse:
        m = entry.meta
        return HttpResponse(m.get("url", url), int(m.get("status", 200)), httpx.Headers(m.get("headers", {})),
                            entry.value, 0.0, from_cache=True, method=method)

    def _backoff(self, attempt: int) -> float:
        return self.settings.backoff_base * (2 ** attempt) * (1 + random.random() * 0.25)

    def _send(self, method: str, url: str, headers: dict, body: bytes | None, data: Any, timeout: float | None,
              end: float, max_bytes: int, follow: bool) -> HttpResponse:
        from ..core.context import _BoundedDecoder
        clock = self.factory.clock
        history: list[str] = []
        for _hop in range(self.settings.max_redirects + 1):
            self.check_scope(url)
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if not self._bucket(host).acquire(timeout=max(0.0, end - clock())):
                raise DeadlineExceeded(f"rate limit wait for {host} exceeds the deadline")
            t = min(timeout or self.settings.timeout, max(0.1, end - clock()))
            req = self._client.build_request(method, url, headers=headers, content=body, data=data,
                                             timeout=httpx.Timeout(t, connect=min(t, 10.0)))
            resp = self._client.send(req, stream=True)
            try:
                if follow and resp.status_code in REDIRECT_STATUSES and "location" in resp.headers:
                    nxt = urllib.parse.urljoin(url, resp.headers["location"])
                    if urllib.parse.urlsplit(nxt).scheme not in ("http", "https"):
                        raise ScopeError(f"refusing redirect to non-http(s) URL {_safe_url(nxt)!r}")
                    history.append(f"{resp.status_code} {_safe_url(url)} -> {_safe_url(nxt)}")
                    if resp.status_code == 303 or (resp.status_code in (301, 302) and method == "POST"):
                        method, body, data = "GET", None, None
                    if urllib.parse.urlsplit(nxt).hostname != urllib.parse.urlsplit(url).hostname:
                        headers = {k: v for k, v in headers.items()
                                   if k.lower() not in ("authorization", "cookie", "x-api-key", "apikey", "api-key")}
                    url = nxt
                    continue
                if resp.is_stream_consumed:
                    # content was pre-loaded (and already decoded) by the transport, e.g. httpx.MockTransport
                    data = resp.content
                    if len(data) > max_bytes:
                        raise ResponseTooLarge(f"response from {_safe_url(url)} exceeds {max_bytes} bytes")
                    return HttpResponse(str(resp.url), resp.status_code, resp.headers, data, 0.0,
                                        history=history, method=method)
                dec = _BoundedDecoder(resp.headers.get("content-encoding"))
                buf = bytearray()
                for chunk in resp.iter_raw():
                    if clock() > end:
                        raise DeadlineExceeded(f"deadline exceeded while reading {_safe_url(url)}")
                    buf += dec.feed(chunk, max_bytes + 1 - len(buf))
                    if len(buf) > max_bytes:
                        raise ResponseTooLarge(f"response from {_safe_url(url)} exceeds {max_bytes} bytes")
                return HttpResponse(str(resp.url), resp.status_code, resp.headers, bytes(buf), 0.0,
                                    history=history, method=method)
            finally:
                resp.close()
        raise HttpError(f"too many redirects for {_safe_url(url)}")

    # ------------------------------------------------------ shortcuts --
    def get(self, url: str, **kw: Any) -> HttpResponse:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw: Any) -> HttpResponse:
        return self.request("HEAD", url, **kw)

    def post(self, url: str, **kw: Any) -> HttpResponse:
        return self.request("POST", url, **kw)

    def get_json(self, url: str, **kw: Any) -> Any:
        hdrs = {"Accept": "application/json", **(kw.pop("headers", None) or {})}
        r = self.request("GET", url, headers=hdrs, **kw).raise_for_status()
        try:
            return r.json()
        except ValueError as e:
            raise HttpError(f"invalid JSON from {_safe_url(url)}: {e}") from None


_CRED_PARAM_PARTS = ("key", "token", "secret", "pass", "auth", "sig", "session", "credential")


def _safe_url(url: Any) -> str:
    """URL for logs/errors: credential-looking query values and ``user:password@`` masked."""
    url = str(url)
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "<unparseable URL>"
    if "@" in parts.netloc:
        parts = parts._replace(netloc="***@" + parts.netloc.rsplit("@", 1)[1])
    if parts.query:
        q = [(k, "***" if any(s in k.lower() for s in _CRED_PARAM_PARTS) else v)
             for k, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
        parts = parts._replace(query=urllib.parse.urlencode(q, safe="*"))
    return urllib.parse.urlunsplit(parts)


_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>]{1,4096}")


def _redact_urls(text: str) -> str:
    """Mask credentials in URLs embedded in third-party exception messages."""
    return _URL_IN_TEXT.sub(lambda m: _safe_url(m.group()), text)


class HttpClientFactory:
    """``platform.http`` – creates :class:`HttpClient` instances sharing rate limits, cache and transport."""

    def __init__(self, settings: HttpSettings, *, cache: Any = None, transport: httpx.BaseTransport | None = None,
                 resolver: Callable[[str], list[str]] | None = None, version: str = "",
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep):
        self.settings = settings
        self.cache = cache
        self.transport = transport
        self.resolver = resolver or default_resolver
        self.clock, self.sleep = clock, sleep
        self.limiters = RateLimiters(clock, sleep)
        self.version = version
        self._clients: list[HttpClient] = []
        self._lock = threading.Lock()

    @property
    def user_agent(self) -> str:
        if self.settings.user_agent:
            return self.settings.user_agent
        ua = f"WebCheckPro/{self.version or '3'}"
        return f"{ua} (+{self.settings.contact})" if self.settings.contact else f"{ua} (research/security tool)"

    def _make_httpx_client(self, verify: bool | str | None) -> httpx.Client:
        st = self.settings
        if verify is None:
            verify = st.ca_bundle or st.verify_tls
        kw: dict[str, Any] = dict(follow_redirects=False, verify=verify, timeout=st.timeout,
                                  headers={"User-Agent": self.user_agent, "Accept-Encoding": "gzip, deflate"},
                                  limits=httpx.Limits(max_connections=20, max_keepalive_connections=10))
        if self.transport is not None:
            kw["transport"] = self.transport
        elif st.proxy:
            kw["proxy"] = st.proxy
        return httpx.Client(**kw)

    def client(self, name: str = "default", **kw: Any) -> HttpClient:
        """New client; keyword args as :class:`HttpClient` (rate, burst, allow_private, allow_hosts,
        cache_ttl, headers, max_bytes, verify). Close it, or let ``platform.close()`` do so."""
        c = HttpClient(self, name, **kw)
        with self._lock:
            self._clients.append(c)
        return c

    def close(self) -> None:
        with self._lock:
            clients, self._clients = self._clients, []
        for c in clients:
            c.close()

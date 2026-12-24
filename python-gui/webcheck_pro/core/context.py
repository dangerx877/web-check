"""ScanContext: everything a module needs (target, HTTP, DNS, cache, logging, cancellation)."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import urllib.parse
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable

import dns.exception
import dns.resolver
import httpx

from .models import Intrusiveness
from .target import Target

USER_AGENT = "Mozilla/5.0 (compatible; WebCheckPro/2.0; +https://github.com/lissy93/web-check)"


@dataclass
class ScanConfig:
    profile: str = "standard"                     # passive | standard | active
    max_level: Intrusiveness = Intrusiveness.SAFE
    authorized: bool = False                      # user confirmed authorisation for ACTIVE modules
    timeout: float = 10.0                         # per HTTP request
    module_timeout: float = 90.0                  # per module (soft; engine stops waiting)
    workers: int = 6
    verify_tls: bool = True
    request_delay: float = 0.0                    # seconds between requests to the target (politeness)
    max_body: int = 3_000_000
    user_agent: str = USER_AGENT
    use_third_party: bool = True                  # crt.sh, ip-api, archive.org, ...
    request_deadline: float | None = None         # total wall-clock budget per request incl. redirects
                                                  # (None = max(30, 3 * timeout)); defeats slow-trickle bodies
    allow_private_redirects: bool | None = None   # follow/fetch off-target hosts resolving to private,
                                                  # loopback or link-local IPs? None = only if the target
                                                  # itself is private (lab use); False for public targets

    PROFILES = {
        "passive": Intrusiveness.PASSIVE,
        "standard": Intrusiveness.SAFE,
        "active": Intrusiveness.ACTIVE,
    }

    @classmethod
    def for_profile(cls, profile: str, **kw) -> "ScanConfig":
        if profile not in cls.PROFILES:
            raise ValueError(f"Unknown profile {profile!r}; choose from {list(cls.PROFILES)}")
        return cls(profile=profile, max_level=cls.PROFILES[profile], **kw)


@dataclass
class Response:
    """Simplified, cache-friendly HTTP response."""
    url: str
    status: int
    headers: httpx.Headers
    text: str
    content: bytes
    elapsed_ms: float
    history: list[str] = field(default_factory=list)   # "301 http://... -> https://..."
    cookies_raw: list[str] = field(default_factory=list)  # raw Set-Cookie values (final response)
    http_version: str = ""


class ScanCancelled(Exception):
    pass


class BlockedRequest(httpx.RequestError):
    """A request (or redirect hop) was refused by the scope policy (e.g. public target -> private IP)."""

    def __init__(self, message: str):
        super().__init__(message, request=None)


class RequestDeadlineExceeded(httpx.TimeoutException):
    """The total wall-clock budget for one request (all redirect hops + body) was exceeded."""

    def __init__(self, message: str):
        super().__init__(message, request=None)


def ip_is_non_public(ip: str) -> bool:
    """True for loopback / private / link-local / reserved / multicast / unspecified addresses
    (incl. IPv4-mapped IPv6 forms such as ::ffff:169.254.169.254)."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return True   # unparsable: be conservative
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        elif addr.sixtofour is not None:
            addr = addr.sixtofour
    return not addr.is_global or addr.is_multicast


def redirect_blocked(resolved_ips: list[str], allow_private: bool) -> bool:
    """Scope policy (pure): refuse a hop whose host resolves to ANY non-public address, unless allowed.
    An empty resolution is not blocked here (the connection attempt itself will fail)."""
    if allow_private:
        return False
    return any(ip_is_non_public(ip) for ip in resolved_ips)


class _BoundedDecoder:
    """Content-Encoding decoder that never produces more than the caller asks for per call
    (decompression-bomb safe). Supports identity/gzip/deflate; anything else is passed through raw
    (we only advertise gzip/deflate, so other encodings violate negotiation)."""

    def __init__(self, encoding: str | None):
        enc = (encoding or "").strip().lower()
        self.mode = enc if enc in ("gzip", "x-gzip", "deflate") else "identity"
        self._d = None
        if self.mode in ("gzip", "x-gzip"):
            self._d = zlib.decompressobj(zlib.MAX_WBITS | 16)
        elif self.mode == "deflate":
            self._d = None   # decided on first bytes (zlib-wrapped or raw deflate)

    def feed(self, data: bytes, max_out: int) -> bytes:
        if max_out <= 0 or not data:
            return b""
        if self.mode == "identity":
            return data[:max_out]
        if self._d is None:   # deflate: sniff zlib header
            self._d = zlib.decompressobj(zlib.MAX_WBITS if (data[0] & 0x0F) == 8 and
                                         ((data[0] << 8) | (data[1] if len(data) > 1 else 0)) % 31 == 0
                                         else -zlib.MAX_WBITS)
        out = bytearray()
        try:
            while data and len(out) < max_out and not self._d.eof:
                out += self._d.decompress(data, max_out - len(out))
                data = self._d.unconsumed_tail
        except zlib.error as e:
            raise httpx.DecodingError(f"invalid {self.mode} content: {e}", request=None) from None
        return bytes(out)


class ScanContext:
    def __init__(self, target: Target, config: ScanConfig | None = None,
                 log: Callable[[str], None] | None = None):
        self.target = target
        self.config = config or ScanConfig()
        self._log = log or (lambda msg: None)
        self.cancel_event = threading.Event()
        self._cache: dict[str, Any] = {}
        self._cache_lock = threading.Lock()
        self._key_locks: dict[str, threading.Lock] = {}
        self._rate_lock = threading.Lock()
        self._last_request = 0.0
        self.request_count = 0
        self._count_lock = threading.Lock()
        self._clients_lock = threading.Lock()
        self._clients: dict[bool, httpx.Client] = {}
        self.client = self._client(bool(self.config.verify_tls))
        self.resolver = dns.resolver.Resolver()
        self.resolver.lifetime = 6.0
        self.resolver.timeout = 3.0

    # ---------------------------------------------------------------- misc --
    def log(self, msg: str) -> None:
        self._log(msg)

    def check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise ScanCancelled()

    def close(self) -> None:
        with self._clients_lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for c in clients:
            c.close()

    def _client(self, verify: bool) -> httpx.Client:
        with self._clients_lock:
            c = self._clients.get(verify)
            if c is None:
                c = httpx.Client(
                    timeout=self.config.timeout, verify=verify, follow_redirects=False,
                    headers={"User-Agent": self.config.user_agent, "Accept": "*/*",
                             # only encodings we can decode with a bounded output size
                             "Accept-Encoding": "gzip, deflate"},
                    limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
                )
                self._clients[verify] = c
            return c

    # ------------------------------------------------------------- scope --
    def _allow_private(self) -> bool:
        flag = self.config.allow_private_redirects
        if flag is not None:
            return bool(flag)
        return self.memo("scope:target_private", self._target_is_private)

    def _target_is_private(self) -> bool:
        t = self.target
        if t.is_private:
            return True
        if t.is_ip:
            return ip_is_non_public(t.host)
        ips = self._resolve_host(t.host)
        return bool(ips) and all(ip_is_non_public(ip) for ip in ips)

    @staticmethod
    def _resolve_host(host: str) -> list[str]:
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            return []
        return list(dict.fromkeys(str(i[4][0]) for i in infos))[:64]

    def check_scope(self, url: str) -> None:
        """Raise BlockedRequest if url points off the target host into private/loopback/link-local space
        while the target itself is public (SSRF guard for redirects and off-target probes)."""
        try:
            host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            raise BlockedRequest(f"malformed URL refused: {url[:200]!r}") from None
        if not host or host == self.target.host or self._allow_private():
            return
        ips = self.memo(f"scope:resolve:{host}", lambda: self._resolve_host(host))
        if redirect_blocked(ips, False):
            raise BlockedRequest(f"refusing request to {host} ({', '.join(ips[:3])}): non-public address "
                                 "reached from a public target (set allow_private_redirects to override)")

    def memo(self, key: str, factory: Callable[[], Any]) -> Any:
        """Compute once per scan (thread-safe, per key). Exceptions are cached too."""
        with self._cache_lock:
            if key in self._cache:
                return self._unwrap(self._cache[key])
            lock = self._key_locks.setdefault(key, threading.Lock())
        with lock:
            with self._cache_lock:
                if key in self._cache:
                    return self._unwrap(self._cache[key])
            try:
                value: Any = factory()
            except Exception as e:  # noqa: BLE001
                value = _Failure(e)
            with self._cache_lock:
                self._cache[key] = value
            return self._unwrap(value)

    @staticmethod
    def _unwrap(v):
        if isinstance(v, _Failure):
            raise v.exc
        return v

    # ---------------------------------------------------------------- HTTP --
    def request(self, method: str, url: str, *, follow_redirects: bool = True, max_redirects: int = 8,
                headers: dict[str, str] | None = None, max_body: int | None = None,
                verify: bool | None = None) -> Response:
        """HTTP request with manual redirect tracking, scope (SSRF) policy, a decoded-body cap
        (decompression-bomb safe), a total wall-clock deadline, politeness delay and cancellation."""
        self.check_cancelled()
        limit = max(1, max_body or self.config.max_body)
        history: list[str] = []
        client = self._client(self.config.verify_tls if verify is None else bool(verify))
        budget = self.config.request_deadline or max(30.0, 3 * float(self.config.timeout))
        deadline = time.monotonic() + budget
        for _ in range(max_redirects + 1):
            self.check_scope(url)
            self._throttle()
            if time.monotonic() > deadline:
                raise RequestDeadlineExceeded(f"request exceeded {budget:g}s total deadline")
            start = time.perf_counter()
            with client.stream(method, url, headers=headers) as r:
                buf = bytearray()
                if method.upper() != "HEAD":
                    dec = _BoundedDecoder(r.headers.get("content-encoding"))
                    for chunk in r.iter_raw():
                        buf += dec.feed(chunk, limit - len(buf))
                        if len(buf) >= limit:
                            break
                        if time.monotonic() > deadline:
                            raise RequestDeadlineExceeded(f"request exceeded {budget:g}s total deadline "
                                                          f"({len(buf)} bytes received)")
                        self.check_cancelled()
                elapsed = (time.perf_counter() - start) * 1000
                with self._count_lock:
                    self.request_count += 1
                if follow_redirects and r.is_redirect and "location" in r.headers:
                    try:
                        nxt = str(r.url.join(r.headers["location"]))
                    except (httpx.InvalidURL, ValueError) as e:
                        raise BlockedRequest(f"invalid redirect location: {e}") from None
                    if not nxt.lower().startswith(("http://", "https://")):
                        raise BlockedRequest(f"refusing non-HTTP redirect to {nxt[:100]!r}")
                    history.append(f"{r.status_code} {r.url} -> {nxt}")
                    url = nxt
                    continue
                content = bytes(buf[:limit])
                enc = r.charset_encoding or "utf-8"
                try:
                    text = content.decode(enc, errors="replace")
                except LookupError:
                    text = content.decode("utf-8", errors="replace")
                return Response(url=str(r.url), status=r.status_code, headers=r.headers, text=text,
                                content=content, elapsed_ms=round(elapsed, 1), history=history,
                                cookies_raw=r.headers.get_list("set-cookie"), http_version=r.http_version)
        raise httpx.TooManyRedirects(f"More than {max_redirects} redirects", request=None)

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def main_page(self) -> Response:
        """The target's main page, fetched once and shared by all modules."""
        return self.memo("main_page", lambda: self.get(self.target.url))

    def url(self, path: str) -> str:
        """Absolute URL for a path on the target's origin."""
        return self.target.origin + (path if path.startswith("/") else "/" + path)

    def _throttle(self) -> None:
        if self.config.request_delay <= 0:
            return
        with self._rate_lock:
            wait = self._last_request + self.config.request_delay - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last_request = time.monotonic()

    # ----------------------------------------------------------------- DNS --
    def dns(self, name: str, rtype: str) -> list[str]:
        """Resolve a record type; returns [] for NXDOMAIN/NoAnswer, raises on timeouts/SERVFAIL."""
        self.check_cancelled()

        def q():
            try:
                ans = self.resolver.resolve(name, rtype, raise_on_no_answer=False)
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            if ans.rrset is None:
                return []
            return [r.to_text() for r in ans.rrset]
        return self.memo(f"dns:{name}:{rtype}", q)


class _Failure:
    def __init__(self, exc: Exception):
        self.exc = exc

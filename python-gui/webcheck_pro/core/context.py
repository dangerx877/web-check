"""ScanContext: everything a module needs (target, HTTP, DNS, cache, logging, cancellation)."""

from __future__ import annotations

import threading
import time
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
        self.client = httpx.Client(
            timeout=self.config.timeout, verify=self.config.verify_tls, follow_redirects=False,
            headers={"User-Agent": self.config.user_agent, "Accept": "*/*"},
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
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
        self.client.close()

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
        """HTTP request with manual redirect tracking, body cap, politeness delay and cancellation."""
        self.check_cancelled()
        limit = max_body or self.config.max_body
        history: list[str] = []
        client = self.client
        if verify is False and self.config.verify_tls:
            client = httpx.Client(timeout=self.config.timeout, verify=False, follow_redirects=False,
                                  headers={"User-Agent": self.config.user_agent})
        try:
            for _ in range(max_redirects + 1):
                self._throttle()
                start = time.perf_counter()
                with client.stream(method, url, headers=headers) as r:
                    buf = bytearray()
                    if method.upper() != "HEAD":
                        for chunk in r.iter_bytes():
                            buf.extend(chunk)
                            if len(buf) >= limit:
                                break
                    elapsed = (time.perf_counter() - start) * 1000
                    self.request_count += 1
                    if follow_redirects and r.is_redirect and "location" in r.headers:
                        nxt = str(r.url.join(r.headers["location"]))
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
        finally:
            if client is not self.client:
                client.close()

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

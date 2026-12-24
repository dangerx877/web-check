"""Polite fetching on top of ``platform.http``: per-host pacing (rate + Crawl-delay), manual redirect
tracking (chains, loops, scope), robots.txt cache, error classification."""

from __future__ import annotations

import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable

from webcheck_pro.platform.http import (DeadlineExceeded, HttpClient, HttpError, ResponseTooLarge, ScopeError,
                                        TransportError)

from .robots import MAX_ROBOTS_BYTES, RobotsRules
from .urls import host_of, try_canonicalize

REDIRECTS = {301, 302, 303, 307, 308}
MAX_HOPS = 10


@dataclass
class FetchResult:
    url: str
    method: str = "GET"
    status: int | None = None
    final_url: str = ""
    chain: list[dict[str, Any]] = field(default_factory=list)   # [{"url", "status", "location"}]
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""
    elapsed_ms: float | None = None
    category: str = ""              # "" ok / http_4xx / http_5xx / timeout / dns_error / connection_error /
    error: str = ""                 # tls_error / scope_blocked / redirect_loop / too_many_redirects /
    stopped_at_scope: bool = False  # too_large / robots_disallowed / invalid_url / error

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300 and not self.category

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()


def classify_status(status: int | None) -> str:
    if status is None:
        return "error"
    if 200 <= status < 300:
        return ""
    if 300 <= status < 400:
        return "redirect"
    if 400 <= status < 500:
        return "http_4xx"
    return "http_5xx"


def classify_exception(e: BaseException) -> str:
    msg = f"{type(e).__name__} {e}".lower()
    if isinstance(e, ScopeError):
        return "scope_blocked"
    if isinstance(e, ResponseTooLarge):
        return "too_large"
    if isinstance(e, DeadlineExceeded) or "timeout" in msg or "timed out" in msg:
        return "timeout"
    if any(s in msg for s in ("name or service not known", "nodename nor servname", "getaddrinfo",
                              "name resolution", "no address associated", "errno -2", "errno -3", "errno 11001")):
        return "dns_error"
    if any(s in msg for s in ("ssl", "certificate", "tls")):
        return "tls_error"
    if isinstance(e, (TransportError, OSError)) or "connect" in msg or "connection" in msg:
        return "connection_error"
    return "error"


class HostPacer:
    """Minimum interval between request *starts* per host; waits are interruptible."""

    def __init__(self, default_interval: float, cancel: threading.Event | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.default_interval = max(0.0, default_interval)
        self.intervals: dict[str, float] = {}
        self._next: dict[str, float] = {}
        self._lock = threading.Lock()
        self.cancel = cancel or threading.Event()
        self.clock = clock
        self.requests: dict[str, int] = {}

    def set_interval(self, host: str, interval: float) -> None:
        with self._lock:
            self.intervals[host] = max(0.0, interval)

    def interval(self, host: str) -> float:
        return self.intervals.get(host, self.default_interval)

    def wait(self, host: str) -> bool:
        """Reserve the next slot for ``host`` and sleep until it; False if cancelled meanwhile."""
        with self._lock:
            now = self.clock()
            slot = max(now, self._next.get(host, 0.0))
            self._next[host] = slot + self.interval(host)
            self.requests[host] = self.requests.get(host, 0) + 1
        delay = slot - self.clock()
        if delay > 0:
            return not self.cancel.wait(delay)
        return not self.cancel.is_set()


class Fetcher:
    def __init__(self, client: HttpClient, pacer: HostPacer, *, user_agent: str, timeout: float = 20.0,
                 max_bytes: int = 5_000_000, accept: str = "text/html,application/xhtml+xml,application/xml;q=0.9,"
                 "*/*;q=0.5"):
        self.client = client
        self.pacer = pacer
        self.user_agent = user_agent
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.accept = accept

    def fetch(self, url: str, *, method: str = "GET", max_bytes: int | None = None,
              hop_allowed: Callable[[str], str | None] | None = None, max_hops: int = MAX_HOPS) -> FetchResult:
        """Fetch with manual redirects. ``hop_allowed(next_url)`` may return a category string to
        stop following (e.g. ``"robots_disallowed"``/``"out_of_scope"``); the chain is still recorded."""
        res = FetchResult(url=url, method=method)
        cur = url
        seen = {url}
        start = time.monotonic()
        headers = {"User-Agent": self.user_agent, "Accept": self.accept}
        try:
            for _hop in range(max_hops + 1):
                host = host_of(cur)
                if not self.pacer.wait(host):
                    res.category, res.error = "cancelled", "cancelled"
                    return res
                r = self.client.request(method, cur, headers=headers, timeout=self.timeout,
                                        deadline=self.timeout * 2 + 5, max_bytes=max_bytes or self.max_bytes,
                                        retries=1, follow_redirects=False)
                res.status = r.status
                res.headers = {k.lower(): v for k, v in r.headers.items()}
                if r.status in REDIRECTS and r.headers.get("location"):
                    loc = r.headers["location"][:4096]
                    nxt = try_canonicalize(loc, cur, strip_tracking=False, sort_query=False)
                    res.chain.append({"url": cur, "status": r.status, "location": nxt or loc})
                    if nxt is None:
                        res.category, res.error = "invalid_redirect", f"invalid redirect target {loc[:200]!r}"
                        res.final_url = cur
                        return res
                    if nxt in seen:
                        res.category, res.error = "redirect_loop", f"redirect loop via {nxt}"
                        res.final_url = nxt
                        return res
                    seen.add(nxt)
                    if hop_allowed is not None:
                        why = hop_allowed(nxt)
                        if why:
                            res.final_url, res.stopped_at_scope = nxt, True
                            if why not in ("out_of_scope", "already_fetched"):
                                res.category, res.error = why, f"redirect target {why.replace('_', ' ')}"
                            return res
                    cur = nxt
                    continue
                res.content = r.content
                res.final_url = cur
                res.category = classify_status(r.status)
                if res.category == "redirect":       # 3xx without Location (e.g. 304/300)
                    res.category = ""
                return res
            res.category, res.error = "too_many_redirects", f"more than {max_hops} redirects"
            res.final_url = cur
            return res
        except HttpError as e:
            res.category, res.error = classify_exception(e), str(e)[:500]
            res.final_url = res.final_url or cur
            return res
        except Exception as e:  # noqa: BLE001 - hostile servers can trigger odd httpx/h11 errors
            res.category, res.error = classify_exception(e), f"{type(e).__name__}: {e}"[:500]
            res.final_url = res.final_url or cur
            return res
        finally:
            res.elapsed_ms = round((time.monotonic() - start) * 1000, 1)


class RobotsCache:
    """robots.txt per origin (scheme://host:port), fetched once per crawl."""

    def __init__(self, fetcher: Fetcher, user_agent: str, enabled: bool = True):
        self.fetcher = fetcher
        self.user_agent = user_agent
        self.enabled = enabled
        self._rules: dict[str, RobotsRules] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._lock = threading.Lock()

    @staticmethod
    def origin(url: str) -> str:
        p = urllib.parse.urlsplit(url)
        return f"{p.scheme}://{p.netloc}"

    def rules(self, url: str) -> RobotsRules:
        origin = self.origin(url)
        with self._lock:
            if origin in self._rules:
                return self._rules[origin]
            lk = self._locks.setdefault(origin, threading.Lock())
        with lk:
            with self._lock:
                if origin in self._rules:
                    return self._rules[origin]
            rules = self._fetch(origin)
            with self._lock:
                self._rules[origin] = rules
            return rules

    def _fetch(self, origin: str) -> RobotsRules:
        r = self.fetcher.fetch(origin + "/robots.txt", max_bytes=MAX_ROBOTS_BYTES * 4, max_hops=5)
        if r.category == "too_large":
            return RobotsRules.disallow_all(None, "robots.txt too large")
        if r.status is None:
            if r.category == "scope_blocked":
                return RobotsRules.disallow_all(None, r.error)
            # unreachable host: RFC 9309 says assume complete disallow
            return RobotsRules.disallow_all(None, f"robots.txt unreachable ({r.category}): {r.error[:200]}")
        if 200 <= r.status < 300:
            return RobotsRules.parse(r.content, r.status)
        if r.status == 429:
            return RobotsRules.disallow_all(r.status, "robots.txt rate limited (HTTP 429)")
        if 400 <= r.status < 500:
            return RobotsRules.allow_all(r.status, "no robots.txt")
        if r.status in REDIRECTS:
            return RobotsRules.allow_all(r.status, "robots.txt redirect not followed")
        return RobotsRules.disallow_all(r.status, f"robots.txt returned HTTP {r.status}")

    def allowed(self, url: str) -> bool:
        if not self.enabled:
            return True
        return self.rules(url).can_fetch(self.user_agent, url)

    def known(self) -> dict[str, RobotsRules]:
        with self._lock:
            return dict(self._rules)

    def preload(self, origin: str, rules: RobotsRules) -> None:
        with self._lock:
            self._rules[origin] = rules

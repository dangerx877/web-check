"""Polite fetching on top of ``platform.http``: per-host pacing (rate + Crawl-delay), adaptive
throttling (Scrapy AutoThrottle-style latency tracking, ``Retry-After`` / 429 / 503 back-off), manual
redirect tracking (chains, loops, scope), robots.txt cache (RFC 9309), error classification."""

from __future__ import annotations

import datetime
import email.utils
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
BACKOFF_STATUSES = {429, 503}
MAX_BACKOFF = 600.0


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
    if status == 429:
        return "rate_limited"           # the server is throttling us: not evidence of a broken link
    if 400 <= status < 500:
        return "http_4xx"
    if status >= 600:
        return "error"                  # non-standard (e.g. 999 anti-bot responses)
    return "http_5xx"


def parse_retry_after(value: str | None, now: float | None = None) -> float | None:
    """``Retry-After`` (RFC 9110 §10.2.3): delta-seconds or an HTTP-date -> seconds to wait."""
    v = (value or "").strip()[:100]
    if not v:
        return None
    if v.isdigit():
        return float(min(int(v), 10**7))
    try:
        when = email.utils.parsedate_to_datetime(v)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:              # "-0000" zone: RFC 5322 says UTC with unknown local zone
        when = when.replace(tzinfo=datetime.timezone.utc)
    return max(0.0, when.timestamp() - (time.time() if now is None else now))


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
    """Minimum interval between request *starts* per host; waits are interruptible.

    The effective interval is ``max(configured interval, throttle)``. With ``auto_throttle`` the
    throttle follows the server's latency like Scrapy's AutoThrottle (target concurrency 1: new delay
    = mean of old delay and the last latency; error responses never lower it), so a slow server is
    automatically given more room. ``backoff()`` handles 429/503: it honours ``Retry-After`` (capped)
    or doubles the throttle, and pushes the host's next slot out."""

    def __init__(self, default_interval: float, cancel: threading.Event | None = None,
                 clock: Callable[[], float] = time.monotonic, *, auto_throttle: bool = False,
                 max_delay: float = 60.0):
        self.default_interval = max(0.0, default_interval)
        self.intervals: dict[str, float] = {}
        self.throttle: dict[str, float] = {}
        self._next: dict[str, float] = {}
        self._lock = threading.Lock()
        self.cancel = cancel or threading.Event()
        self.clock = clock
        self.requests: dict[str, int] = {}
        self.auto_throttle = auto_throttle
        self.max_delay = max(0.0, max_delay)
        self.backoffs: dict[str, int] = {}

    def set_interval(self, host: str, interval: float) -> None:
        with self._lock:
            self.intervals[host] = max(0.0, interval)

    def interval(self, host: str) -> float:
        return max(self.intervals.get(host, self.default_interval), self.throttle.get(host, 0.0))

    def observe(self, host: str, latency: float, status: int | None) -> None:
        """Feed one response's latency (seconds) into the AutoThrottle estimate."""
        if not self.auto_throttle or latency < 0:
            return
        with self._lock:
            old = self.throttle.get(host, 0.0)
            new = min((old + latency) / 2.0, self.max_delay)
            if status is None or not 200 <= status < 400:
                new = max(new, old)           # errors (often fast) must not speed us up
            self.throttle[host] = new

    def backoff(self, host: str, retry_after: float | None) -> float:
        """Slow down after 429/503; returns the pause (seconds) applied before the next request."""
        with self._lock:
            base = max(self.intervals.get(host, self.default_interval), self.throttle.get(host, 0.0), 0.5)
            cap = max(self.max_delay, base)
            pause = min(retry_after, cap) if retry_after is not None else min(base * 2, cap)
            self.throttle[host] = min(max(self.throttle.get(host, 0.0), base * 2), cap)
            self._next[host] = max(self._next.get(host, 0.0), self.clock() + pause)
            self.backoffs[host] = self.backoffs.get(host, 0) + 1
            return pause

    def wait(self, host: str) -> bool:
        """Sleep until ``host`` may receive the next request; False if cancelled meanwhile.

        Spacing is measured between the moments requests are actually *released*, not between reserved
        slots: a worker that wakes up late (busy machine, coarse timers) pushes the following request out
        instead of letting it go early, so the gap a server sees never shrinks below the interval because
        of our own scheduling."""
        while True:
            with self._lock:
                now = self.clock()
                ready = self._next.get(host, 0.0)
                if now >= ready:
                    self._next[host] = now + self.interval(host)
                    self.requests[host] = self.requests.get(host, 0) + 1
                    return not self.cancel.is_set()
                delay = ready - now
            if self.cancel.wait(delay):
                return False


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
              hop_allowed: Callable[[str], str | None] | None = None, max_hops: int = MAX_HOPS,
              extra_headers: dict[str, str] | None = None) -> FetchResult:
        """Fetch with manual redirects. ``hop_allowed(next_url)`` may return a category string to
        stop following (e.g. ``"robots_disallowed"``/``"out_of_scope"``); the chain is still recorded."""
        res = FetchResult(url=url, method=method)
        cur = url
        seen = {url}
        start = time.monotonic()
        headers = {"User-Agent": self.user_agent, "Accept": self.accept, **(extra_headers or {})}
        try:
            for _hop in range(max_hops + 1):
                host = host_of(cur)
                if not self.pacer.wait(host):
                    res.category, res.error = "cancelled", "cancelled"
                    return res
                t_req = time.monotonic()
                r = self.client.request(method, cur, headers=headers, timeout=self.timeout,
                                        deadline=self.timeout * 2 + 5, max_bytes=max_bytes or self.max_bytes,
                                        retries=1, follow_redirects=False)
                self.pacer.observe(host, time.monotonic() - t_req, r.status)
                if r.status in BACKOFF_STATUSES:
                    self.pacer.backoff(host, parse_retry_after(r.headers.get("retry-after")))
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
            # RFC 9309 §2.5: parse at least the first 500 KiB. Ask for just that much; a server that
            # ignores Range and sends the whole oversized file leaves us with the conservative choice.
            r = self.fetcher.fetch(origin + "/robots.txt", max_bytes=MAX_ROBOTS_BYTES * 4, max_hops=5,
                                   extra_headers={"Range": f"bytes=0-{MAX_ROBOTS_BYTES - 1}"})
            if r.status == 206:
                return RobotsRules.parse(r.content[:MAX_ROBOTS_BYTES], 200)
            if r.category == "too_large":
                return RobotsRules.disallow_all(None, "robots.txt too large (server ignored Range)")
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

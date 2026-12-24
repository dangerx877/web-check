"""ScanContext: everything a module needs (target, HTTP, DNS, cache, logging, cancellation).

Request pipeline of :meth:`ScanContext.request` (modelled on nuclei / ZAP / projectdiscovery httpx):

    cancellation (scan-wide and per-module) -> scope (SSRF) pre-check -> request budget ->
    per-host politeness delay -> send (DNS resolved once per host and *pinned* at connect time) ->
    bounded, decompression-bomb safe body read -> retries with backoff on transient errors / 429 / 503
    (opt-in, idempotent methods only) -> manual redirects (re-checked per hop, credentials dropped
    across origins) -> charset detection (BOM, header, <meta>, UTF-8, windows-1252)
"""

from __future__ import annotations

import codecs
import ipaddress
import os
import random
import re
import socket
import threading
import time
import urllib.parse
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Iterator, NamedTuple

import dns.exception
import dns.resolver
import httpcore
import httpx

from .models import Intrusiveness
from .target import Target, canonical_ipv4, ip_is_non_public

__all__ = ["USER_AGENT", "ScanConfig", "Response", "ScanCancelled", "BlockedRequest", "RequestDeadlineExceeded",
           "RequestBudgetExceeded", "ScanContext", "ip_is_non_public", "redirect_blocked", "detect_encoding",
           "decode_body", "IDEMPOTENT_METHODS", "DnsAnswer"]

USER_AGENT = "Mozilla/5.0 (compatible; WebCheckPro/2.0; +https://github.com/lissy93/web-check)"
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
RETRY_STATUSES = frozenset({429, 503})
_CREDENTIAL_HEADERS = ("authorization", "cookie", "proxy-authorization")


_PORT_RANGE = re.compile(r"([0-9]{1,5})(?:-([0-9]{1,5}))?")
PORT_SPEC_KEYWORDS = ("default", "top100", "top-100", "top1000", "top-1000")


def validate_port_spec(spec: Any) -> str | None:
    """Normalise and check a port specification: '' / 'default' -> None, 'top100' / 'top1000' (nmap's most
    common ports), or comma-separated ports and ranges ('22,80,8000-8100', 1..65535, low <= high).
    Raises ValueError for anything else."""
    if spec is None:
        return None
    if isinstance(spec, (list, tuple, set, frozenset)):
        spec = ",".join(str(p) for p in spec)
    if not isinstance(spec, str):
        raise ValueError("port specification must be text")
    s = re.sub(r"\s+", "", spec).lower()
    if s in ("", "default"):
        return None
    if s in PORT_SPEC_KEYWORDS:
        return s.replace("-", "")
    if len(s) > 2000:
        raise ValueError("port specification too long")
    for part in s.split(","):
        m = _PORT_RANGE.fullmatch(part)
        if not m:
            raise ValueError(f"invalid port specification: {part[:30]!r}")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= lo <= hi <= 65535:
            raise ValueError(f"invalid port range: {part[:30]!r}")
    return s


@dataclass
class ScanConfig:
    profile: str = "standard"                     # passive | standard | active
    max_level: Intrusiveness = Intrusiveness.SAFE
    authorized: bool = False                      # user confirmed authorisation for ACTIVE modules
    timeout: float = 10.0                         # per HTTP request
    module_timeout: float = 90.0                  # per module (the module's ctx calls are cancelled after it)
    workers: int = 6
    verify_tls: bool = True
    request_delay: float = 0.0                    # seconds between requests to the same host (politeness)
    max_body: int = 3_000_000
    user_agent: str = USER_AGENT
    use_third_party: bool = True                  # crt.sh, ip-api, archive.org, ...
    request_deadline: float | None = None         # total wall-clock budget per request incl. redirects
                                                  # (None = max(30, 3 * timeout)); defeats slow-trickle bodies
    allow_private_redirects: bool | None = None   # follow/fetch off-target hosts resolving to private,
                                                  # loopback or link-local IPs? None = only if the target
                                                  # itself is private (lab use); False for public targets
    max_requests: int | None = None               # request budget for the target host (None = unlimited)
    retries: int = 0                              # extra attempts on transient errors / 429 / 503 (GET/HEAD/..)
    retry_backoff: float = 0.5                    # base of the exponential backoff (seconds, with jitter)
    max_retry_after: float = 10.0                 # cap for a server's Retry-After
    proxy: str | None = None                      # http(s)://[user:pass@]host:port for all requests
    trust_env: bool = True                        # honour HTTP(S)_PROXY / NO_PROXY / SSL_CERT_FILE
    scan_timeout: float | None = None             # wall-clock limit for the whole scan (None = none)
    port_spec: str | None = None                  # port_scan ports: None/"default", "top100", "top1000" or
                                                  # "22,80,8000-8100" (port_scan caps the list at 2048)
    nmap_xml: str | bytes | None = None           # nmap -oX file (path, or the XML bytes) whose open ports
                                                  # on the target's own addresses port_scan re-verifies

    PROFILES = {
        "passive": Intrusiveness.PASSIVE,
        "standard": Intrusiveness.SAFE,
        "active": Intrusiveness.ACTIVE,
    }

    def __post_init__(self) -> None:
        if self.port_spec is not None:
            self.port_spec = validate_port_spec(self.port_spec)
        if self.nmap_xml is not None:
            if isinstance(self.nmap_xml, os.PathLike):
                self.nmap_xml = os.fspath(self.nmap_xml)
            if isinstance(self.nmap_xml, bytearray):
                self.nmap_xml = bytes(self.nmap_xml)
            if not isinstance(self.nmap_xml, (str, bytes)):
                raise ValueError("nmap_xml must be a file path or the XML bytes")
            if isinstance(self.nmap_xml, str) and ("\x00" in self.nmap_xml or len(self.nmap_xml) > 4096):
                raise ValueError("invalid nmap_xml path")
            if not self.nmap_xml:
                self.nmap_xml = None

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
    encoding: str = ""                                  # charset used to decode .text
    truncated: bool = False                             # body was cut at max_body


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


class RequestBudgetExceeded(httpx.RequestError):
    """ScanConfig.max_requests requests have already been sent to the target host."""

    def __init__(self, message: str):
        super().__init__(message, request=None)


def redirect_blocked(resolved_ips: list[str], allow_private: bool) -> bool:
    """Scope policy (pure): refuse a hop whose host resolves to ANY non-public address, unless allowed.
    An empty resolution is not blocked here (the connection attempt itself will fail)."""
    if allow_private:
        return False
    return any(ip_is_non_public(ip) for ip in resolved_ips)


# ----------------------------------------------------------------------------- encodings --
_META_CHARSET = re.compile(rb"""<meta[^>]{0,512}?charset\s{0,8}=\s{0,8}["']?\s{0,8}([a-zA-Z0-9_.:-]{1,40})""", re.I)
# WHATWG Encoding Standard: these labels decode as windows-1252 in browsers.
_WIN1252_ALIASES = {"iso-8859-1", "iso8859-1", "latin1", "latin-1", "l1", "us-ascii", "ascii", "cp819",
                    "iso_8859-1", "ibm819", "x-cp1252", "windows-1252", "cp1252"}
_NOT_WEB_CHARSETS = {"unicode-escape", "raw-unicode-escape", "unicode_escape", "raw_unicode_escape", "punycode",
                     "idna", "utf-7", "undefined", "rot-13", "rot13"}
_BOMS = ((codecs.BOM_UTF8, "utf-8-sig"), (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


def _norm_charset(label: str | None) -> str | None:
    label = (label or "").strip().strip("\"'").lower()
    if not label:
        return None
    if label in _WIN1252_ALIASES:
        return "cp1252"
    if label in ("utf-16", "utf-16le", "utf-16be"):       # WHATWG: <meta> can't select UTF-16; headers can
        return label
    if label in ("x-user-defined", "replacement"):
        return None
    try:
        info = codecs.lookup(label)
    except LookupError:
        return None
    if not getattr(info, "_is_text_encoding", True):     # bytes-to-bytes codecs (zlib, base64, hex...)
        return None
    return None if info.name in _NOT_WEB_CHARSETS else info.name


def detect_encoding(content: bytes, header_charset: str | None = None, content_type: str = "") -> str:
    """Charset for a body, in WHATWG precedence order: BOM > Content-Type charset > <meta charset> prescan
    (first 1024 bytes, HTML only) > UTF-8 if the bytes are valid UTF-8 > windows-1252."""
    for bom, name in _BOMS:
        if content.startswith(bom):
            return name
    enc = _norm_charset(header_charset)
    if enc:
        return enc
    ct = (content_type or "").lower()
    if "html" in ct or not ct:
        m = _META_CHARSET.search(content[:1024])
        if m:
            enc = _norm_charset(m.group(1).decode("ascii", "ignore"))
            if enc and not enc.startswith("utf-16"):
                return enc
    sample = content[:65536]
    try:
        sample.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError as e:
        if e.start >= len(sample) - 3:                 # cut in the middle of a multi-byte sequence
            return "utf-8"
    return "cp1252"


def decode_body(content: bytes, header_charset: str | None = None, content_type: str = "") -> tuple[str, str]:
    """(text, encoding) - never raises; undecodable bytes become U+FFFD."""
    enc = detect_encoding(content, header_charset, content_type)
    try:
        return content.decode(enc, errors="replace"), enc
    except LookupError:
        return content.decode("utf-8", errors="replace"), "utf-8"


def _retry_after_seconds(value: str | None, cap: float) -> float | None:
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return min(cap, float(value))
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if when is None:
        return None
    import datetime as _dt
    now = _dt.datetime.now(when.tzinfo or _dt.timezone.utc)
    return max(0.0, min(cap, (when - now).total_seconds()))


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


class _GuardedBackend(httpcore.SyncBackend):
    """Network backend for direct (non-proxied) connections: resolves each host ONCE per scan through
    ScanContext and connects to those pinned addresses only, after applying the scope policy to the
    exact IP being dialled. This closes the DNS-rebinding window between the scope pre-check and
    the connection (TOCTOU) and catches every numeric host spelling getaddrinfo would accept."""

    def __init__(self, ctx: "ScanContext"):
        self._ctx = ctx

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        ips = self._ctx._connect_ips(host)
        last: Exception | None = None
        for ip in ips[:4]:
            try:
                return super().connect_tcp(ip, port, timeout=timeout, local_address=local_address,
                                           socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as e:
                last = e
        raise last or httpcore.ConnectError(f"no address to connect to for {host}")


@dataclass
class _Raw:
    url: str
    status: int
    headers: httpx.Headers
    content: bytes
    elapsed_ms: float
    http_version: str
    is_redirect: bool
    truncated: bool


class ScanContext:
    def __init__(self, target: Target, config: ScanConfig | None = None,
                 log: Callable[[str], None] | None = None):
        self.target = target
        self.config = config or ScanConfig()
        self._log = log or (lambda msg: None)
        self.cancel_event = threading.Event()
        self._local = threading.local()               # per-thread module cancel token
        self._cache: dict[str, Any] = {}
        self._cache_lock = threading.Lock()
        self._key_locks: dict[str, threading.Lock] = {}
        self._rate_lock = threading.Lock()
        self._host_last: dict[str, float] = {}
        self._host_locks: dict[str, threading.Lock] = {}
        self._last_request = 0.0
        self.request_count = 0                        # all requests sent (target + third parties)
        self.target_request_count = 0                 # requests sent to the target host (budgeted)
        self.blocked_count = 0                        # requests refused by the scope policy
        self.retry_count = 0
        self._count_lock = threading.Lock()
        self._clients_lock = threading.Lock()
        self._clients: dict[bool, httpx.Client] = {}
        self.pinning_active = False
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
        token = getattr(self._local, "cancel", None)
        if token is not None and token.is_set():
            raise ScanCancelled()

    @contextmanager
    def module_scope(self, cancel: threading.Event) -> Iterator[None]:
        """Bind a per-module cancel token to the current thread (used by the engine: when a module
        exceeds module_timeout its token is set, so its next ctx call raises ScanCancelled instead of
        letting an abandoned module keep sending requests)."""
        prev = getattr(self._local, "cancel", None)
        self._local.cancel = cancel
        try:
            yield
        finally:
            self._local.cancel = prev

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
                kw: dict[str, Any] = {}
                if self.config.proxy:
                    kw["proxy"] = self.config.proxy
                c = httpx.Client(
                    timeout=self.config.timeout, verify=verify, follow_redirects=False,
                    headers={"User-Agent": self.config.user_agent, "Accept": "*/*",
                             # only encodings we can decode with a bounded output size
                             "Accept-Encoding": "gzip, deflate"},
                    limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
                    trust_env=bool(self.config.trust_env), **kw,
                )
                self._install_guard(c)
                self._clients[verify] = c
            return c

    def _install_guard(self, client: httpx.Client) -> None:
        """Put _GuardedBackend under every *direct* connection pool of the client. Proxied pools keep
        the default backend: they dial the proxy, which resolves the target itself (the scope
        pre-check in check_scope still applies to every URL and redirect hop)."""
        backend = _GuardedBackend(self)
        transports = [client._transport, *client._mounts.values()]  # noqa: SLF001 - no public hook
        for tr in transports:
            pool = getattr(tr, "_pool", None)
            if type(pool) is httpcore.ConnectionPool and hasattr(pool, "_network_backend"):
                pool._network_backend = backend  # noqa: SLF001
        try:   # is the target itself reached directly (pinned) or through a proxy?
            tr = client._transport_for_url(httpx.URL(self.target.url))  # noqa: SLF001
            self.pinning_active = getattr(getattr(tr, "_pool", None), "_network_backend", None) is backend
        except Exception:  # noqa: BLE001 - private API changed: report "not pinned"
            self.pinning_active = False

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
        ips = self._pinned(t.host)
        return bool(ips) and all(ip_is_non_public(ip) for ip in ips)

    @staticmethod
    def _canonical_host(host: str) -> str:
        host = (host or "").strip().strip("[]").lower().rstrip(".")
        try:
            ipaddress.ip_address(host.split("%", 1)[0])
            return host
        except ValueError:
            pass
        try:
            canon = canonical_ipv4(host)
        except ValueError:
            return host
        return canon or host

    @staticmethod
    def _resolve_host(host: str) -> list[str]:
        try:
            ipaddress.ip_address(host.split("%", 1)[0])
            return [host]
        except ValueError:
            pass
        try:
            canon = canonical_ipv4(host)
        except ValueError:
            return []
        if canon:
            return [canon]
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError, OSError):
            return []
        return list(dict.fromkeys(str(i[4][0]).split("%", 1)[0] for i in infos))[:64]

    def _pinned(self, host: str) -> list[str]:
        """The addresses of host, resolved once per scan (the same answer is used for the scope
        decision and for the connection)."""
        host = self._canonical_host(host)
        return self.memo(f"scope:resolve:{host}", lambda: self._resolve_host(host))

    def _connect_ips(self, host: str) -> list[str]:
        """Addresses the guarded backend may dial for host, after the scope policy."""
        canon = self._canonical_host(host)
        ips = self._pinned(canon)
        if not ips:
            raise httpcore.ConnectError(f"could not resolve {canon!r}")
        if self._allow_private():
            return ips
        public = [ip for ip in ips if not ip_is_non_public(ip)]
        if canon == self._canonical_host(self.target.host) and not public:
            return ips          # the user deliberately targeted an internal host
        if not public:
            with self._count_lock:
                self.blocked_count += 1
            raise BlockedRequest(f"refusing connection to {canon} ({', '.join(ips[:3])}): non-public address "
                                 "reached from a public target (set allow_private_redirects to override)")
        return public           # mixed answers: never dial the private ones

    def check_scope(self, url: str) -> None:
        """Raise BlockedRequest if url points off the target host into private/loopback/link-local space
        while the target itself is public (SSRF guard for redirects and off-target probes)."""
        try:
            host = self._canonical_host(urllib.parse.urlsplit(url).hostname or "")
        except ValueError:
            raise BlockedRequest(f"malformed URL refused: {url[:200]!r}") from None
        if not host or host == self._canonical_host(self.target.host) or self._allow_private():
            return
        ips = self._pinned(host)
        if redirect_blocked(ips, False):
            with self._count_lock:
                self.blocked_count += 1
            raise BlockedRequest(f"refusing request to {host} ({', '.join(ips[:3])}): non-public address "
                                 "reached from a public target (set allow_private_redirects to override)")

    def memo(self, key: str, factory: Callable[[], Any]) -> Any:
        """Compute once per scan (thread-safe, per key). Exceptions are cached too, except cancellation
        (a cancelled or timed-out module must not poison a shared value for the other modules)."""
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
            except ScanCancelled:
                raise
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
    def _reserve(self, host: str) -> None:
        """Count a request about to be sent; enforce the target request budget."""
        is_target = self._canonical_host(host) == self._canonical_host(self.target.host)
        with self._count_lock:
            if is_target:
                cap = self.config.max_requests
                if cap is not None and self.target_request_count >= cap:
                    raise RequestBudgetExceeded(f"request budget of {cap} requests to {self.target.host} "
                                                "exhausted")
                self.target_request_count += 1
            self.request_count += 1

    def _fetch_once(self, client: httpx.Client, method: str, url: str, headers: dict[str, str] | None,
                    limit: int, deadline: float, budget: float) -> _Raw:
        start = time.perf_counter()
        with client.stream(method, url, headers=headers) as r:
            buf = bytearray()
            truncated = False
            if method.upper() != "HEAD":
                dec = _BoundedDecoder(r.headers.get("content-encoding"))
                for chunk in r.iter_raw():
                    buf += dec.feed(chunk, limit - len(buf))
                    if len(buf) >= limit:
                        truncated = True
                        break
                    if time.monotonic() > deadline:
                        raise RequestDeadlineExceeded(f"request exceeded {budget:g}s total deadline "
                                                      f"({len(buf)} bytes received)")
                    self.check_cancelled()
            elapsed = (time.perf_counter() - start) * 1000
            return _Raw(url=str(r.url), status=r.status_code, headers=r.headers, content=bytes(buf[:limit]),
                        elapsed_ms=round(elapsed, 1), http_version=r.http_version, is_redirect=r.is_redirect,
                        truncated=truncated)

    def _backoff(self, attempt: int, retry_after: float | None, deadline: float) -> bool:
        """Sleep before retry `attempt` (1-based); False if the request deadline would be exceeded."""
        if retry_after is not None:
            delay = retry_after
        else:
            base = max(0.0, float(self.config.retry_backoff)) * (2 ** (attempt - 1))
            delay = base * (0.5 + random.random() / 2)   # noqa: S311 - jitter, not crypto
        if time.monotonic() + delay > deadline:
            return False
        end = time.monotonic() + delay
        while True:
            self.check_cancelled()
            left = end - time.monotonic()
            if left <= 0:
                return True
            time.sleep(min(0.2, left))

    def _send(self, client: httpx.Client, method: str, url: str, headers: dict[str, str] | None,
              limit: int, deadline: float, budget: float) -> _Raw:
        """One hop with optional retries (idempotent methods only)."""
        host = urllib.parse.urlsplit(url).hostname or ""
        retries = max(0, int(self.config.retries)) if method.upper() in IDEMPOTENT_METHODS else 0
        attempt = 0
        while True:
            self._throttle(host)
            if time.monotonic() > deadline:
                raise RequestDeadlineExceeded(f"request exceeded {budget:g}s total deadline")
            self._reserve(host)
            try:
                raw = self._fetch_once(client, method, url, headers, limit, deadline, budget)
            except (BlockedRequest, RequestDeadlineExceeded, RequestBudgetExceeded):
                raise
            except httpx.RemoteProtocolError as e:
                if "location header" in str(e).lower():     # httpx refuses to parse a hostile Location
                    raise BlockedRequest(f"invalid redirect location from {host}: {str(e)[:200]}") from None
                if attempt >= retries or not self._backoff(attempt + 1, None, deadline):
                    raise
                attempt += 1
                with self._count_lock:
                    self.retry_count += 1
                continue
            except (httpx.TransportError, httpx.DecodingError) as e:
                if attempt >= retries or isinstance(e, (httpx.UnsupportedProtocol, httpx.ProxyError)):
                    raise
                attempt += 1
                if not self._backoff(attempt, None, deadline):
                    raise
                with self._count_lock:
                    self.retry_count += 1
                continue
            if raw.status in RETRY_STATUSES and attempt < retries:
                ra = _retry_after_seconds(raw.headers.get("retry-after"), float(self.config.max_retry_after))
                attempt += 1
                if self._backoff(attempt, ra, deadline):
                    with self._count_lock:
                        self.retry_count += 1
                    continue
            return raw

    def request(self, method: str, url: str, *, follow_redirects: bool = True, max_redirects: int = 8,
                headers: dict[str, str] | None = None, max_body: int | None = None,
                verify: bool | None = None) -> Response:
        """HTTP request with manual redirect tracking, scope (SSRF) policy, a decoded-body cap
        (decompression-bomb safe), a total wall-clock deadline, request budget, per-host politeness
        delay, optional retries, charset detection and cancellation."""
        self.check_cancelled()
        limit = max(1, max_body or self.config.max_body)
        history: list[str] = []
        client = self._client(self.config.verify_tls if verify is None else bool(verify))
        budget = self.config.request_deadline or max(30.0, 3 * float(self.config.timeout))
        deadline = time.monotonic() + budget
        hdrs = dict(headers) if headers else None
        for _ in range(max_redirects + 1):
            self.check_scope(url)
            raw = self._send(client, method, url, hdrs, limit, deadline, budget)
            if follow_redirects and raw.is_redirect and "location" in raw.headers:
                try:
                    nxt = str(httpx.URL(raw.url).join(raw.headers["location"]))
                except (httpx.InvalidURL, ValueError) as e:
                    raise BlockedRequest(f"invalid redirect location: {e}") from None
                if not nxt.lower().startswith(("http://", "https://")):
                    raise BlockedRequest(f"refusing non-HTTP redirect to {nxt[:100]!r}")
                history.append(f"{raw.status} {raw.url} -> {nxt}")
                # RFC 9110 15.4 / browsers: 303 -> GET; 301/302 after POST -> GET
                if (raw.status == 303 and method.upper() != "HEAD") or \
                        (raw.status in (301, 302) and method.upper() == "POST"):
                    method = "GET"
                if hdrs and _origin(nxt) != _origin(raw.url):
                    # never forward credentials a module set for one origin to another (httpx/curl do the same)
                    hdrs = {k: v for k, v in hdrs.items() if k.lower() not in _CREDENTIAL_HEADERS} or None
                url = nxt
                continue
            text, enc = decode_body(raw.content, _charset_of(raw.headers), raw.headers.get("content-type", ""))
            return Response(url=raw.url, status=raw.status, headers=raw.headers, text=text,
                            content=raw.content, elapsed_ms=raw.elapsed_ms, history=history,
                            cookies_raw=raw.headers.get_list("set-cookie"), http_version=raw.http_version,
                            encoding=enc, truncated=raw.truncated)
        raise httpx.TooManyRedirects(f"More than {max_redirects} redirects", request=None)

    def get(self, url: str, **kw) -> Response:
        return self.request("GET", url, **kw)

    def cached_get(self, url: str, **kw) -> Response:
        """GET deduplicated across modules: identical requests (same URL and options) are sent once per
        scan and the Response (or the error) is shared. Use it for idempotent resources that several
        modules read (robots.txt, security.txt, sitemap.xml, ...), not for probes that must hit the
        server each time."""
        key = "http:GET:" + url + ":" + repr(sorted((k, repr(v)) for k, v in kw.items()))
        return self.memo(key, lambda: self.get(url, **kw))

    def main_page(self) -> Response:
        """The target's main page, fetched once and shared by all modules."""
        return self.memo("main_page", lambda: self.get(self.target.url))

    def url(self, path: str) -> str:
        """Absolute URL for a path on the target's origin."""
        return self.target.origin + (path if path.startswith("/") else "/" + path)

    def _throttle(self, host: str = "") -> None:
        """Politeness: at least request_delay seconds between two requests to the same host
        (per host, like nuclei's per-host rate limit; third-party APIs don't slow the target down)."""
        delay = self.config.request_delay
        if delay <= 0:
            return
        key = self._canonical_host(host) or self.target.host
        with self._rate_lock:
            lock = self._host_locks.setdefault(key, threading.Lock())
        with lock:
            wait = self._host_last.get(key, 0.0) + delay - time.monotonic()
            while wait > 0:
                self.check_cancelled()
                time.sleep(min(0.2, wait))
                wait = self._host_last.get(key, 0.0) + delay - time.monotonic()
            self._host_last[key] = time.monotonic()

    # ----------------------------------------------------------------- DNS --
    def dns(self, name: str, rtype: str) -> list[str]:
        """Resolve a record type; returns [] for NXDOMAIN/NoAnswer, raises on timeouts/SERVFAIL.
        Use dns_lookup() to tell NXDOMAIN (name does not exist) from NODATA (no record of this type)."""
        return list(self.dns_lookup(name, rtype).records)

    def dns_lookup(self, name: str, rtype: str) -> "DnsAnswer":
        """Like dns(), but returns DnsAnswer(records, status) with status 'ok', 'nxdomain' or 'nodata'.
        Definitive answers are cached per scan; transient failures (timeout, SERVFAIL, no reachable
        nameserver) are raised and NOT cached, so a later call retries."""
        self.check_cancelled()
        key = f"dnsl:{name.lower().rstrip('.')}:{rtype.upper()}"
        with self._cache_lock:
            hit = self._cache.get(key)
        if isinstance(hit, DnsAnswer):
            return hit
        try:
            ans = self.resolver.resolve(name, rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            result = DnsAnswer((), "nxdomain")
        except dns.resolver.NoAnswer:
            result = DnsAnswer((), "nodata")
        else:
            if ans.rrset is None:
                result = DnsAnswer((), "nodata")
            else:
                result = DnsAnswer(tuple(r.to_text() for r in ans.rrset), "ok")
        with self._cache_lock:
            self._cache[key] = result
        return result


class DnsAnswer(NamedTuple):
    records: tuple[str, ...]
    status: str                 # "ok" | "nxdomain" | "nodata"

    @property
    def exists(self) -> bool:
        """False only for NXDOMAIN (the name does not exist at all)."""
        return self.status != "nxdomain"


def _origin(url: str) -> tuple[str, str, int | None]:
    try:
        p = urllib.parse.urlsplit(url)
        scheme = p.scheme.lower()
        return scheme, (p.hostname or "").lower(), p.port or (443 if scheme == "https" else 80)
    except ValueError:
        return "", url, None


def _charset_of(headers: httpx.Headers) -> str | None:
    ct = headers.get("content-type", "")
    for part in ct.split(";")[1:]:
        k, _, v = part.strip().partition("=")
        if k.strip().lower() == "charset" and v.strip():
            return v.strip().strip("\"'")
    return None


class _Failure:
    def __init__(self, exc: Exception):
        self.exc = exc

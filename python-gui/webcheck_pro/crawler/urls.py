"""URL canonicalisation, tracking-parameter stripping, crawl scope and ReDoS-safe URL filters (pure).

    canonicalize(url, ...)      -> str      normalised absolute http(s) URL (raises InvalidUrl)
    try_canonicalize(url, ...)  -> str|None
    url_hash(url)               -> str      32-hex digest used as a compact unique key
    compile_safe_regex(pat)     -> Pattern  refuses over-long / catastrophic-backtracking patterns
    CrawlScope                  -> host + include/exclude filtering
"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable, Sequence

MAX_URL_LENGTH = 2048
MAX_REGEX_LENGTH = 300
MAX_REGEX_COUNT = 50

#: query parameters removed by default (analytics / click identifiers that never change content)
TRACKING_PARAMS = frozenset({
    "fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "msclkid", "yclid", "igshid", "mc_cid", "mc_eid",
    "_ga", "_gl", "_hsenc", "_hsmi", "__hssc", "__hstc", "__hsfp", "mkt_tok", "oly_anon_id", "oly_enc_id",
    "vero_id", "twclid", "ttclid", "li_fat_id", "s_cid", "srsltid",
})
TRACKING_PREFIXES = ("utm_", "pk_", "mtm_", "ga_")

_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
_QUERY_SAFE = "/?:@!$'()*+,;-._~%"
_DEFAULT_PORTS = {"http": 80, "https": 443}


class InvalidUrl(ValueError):
    pass


def _normalize_pct(s: str) -> str:
    """Upper-case percent escapes and decode escaped unreserved characters (RFC 3986 §6.2.2)."""
    def fix(m: re.Match) -> str:
        ch = chr(int(m.group(1), 16))
        return ch if ch in _UNRESERVED else "%" + m.group(1).upper()
    return _PCT_RE.sub(fix, s)


def remove_dot_segments(path: str) -> str:
    """RFC 3986 §5.2.4."""
    if "." not in path:
        return path
    out: list[str] = []
    segs = path.split("/")
    for i, seg in enumerate(segs):
        if seg == "..":
            if len(out) > 1:
                out.pop()
            if i == len(segs) - 1:
                out.append("")
        elif seg == ".":
            if i == len(segs) - 1:
                out.append("")
        else:
            out.append(seg)
    res = "/".join(out)
    if path.startswith("/") and not res.startswith("/"):
        res = "/" + res
    return res or "/"


def normalize_host(host: str) -> str:
    host = (host or "").strip().rstrip(".").lower()
    if not host:
        raise InvalidUrl("URL has no host")
    if host.startswith("[") or ":" in host:      # IPv6 literal
        import ipaddress
        try:
            return f"[{ipaddress.IPv6Address(host.strip('[]').split('%')[0]).compressed}]"
        except ValueError:
            raise InvalidUrl(f"invalid IPv6 host {host!r}") from None
    if any(ord(c) > 127 for c in host):
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as e:
            raise InvalidUrl(f"invalid internationalised host name: {e}") from None
    if len(host) > 253 or not re.fullmatch(r"[a-z0-9_.\-]+", host):
        raise InvalidUrl(f"invalid host {host!r}")
    return host


def is_tracking_param(name: str, extra: Iterable[str] = ()) -> bool:
    n = name.lower()
    return n in TRACKING_PARAMS or n.startswith(TRACKING_PREFIXES) or n in {e.lower() for e in extra}


def canonicalize(url: str, base: str | None = None, *, strip_tracking: bool = True, sort_query: bool = True,
                 drop_query: bool = False, extra_tracking: Sequence[str] = ()) -> str:
    """Normalise ``url`` (optionally relative to ``base``): lower-case scheme/host, IDN→punycode,
    default port removed, credentials removed, dot segments resolved, percent-encoding normalised,
    tracking parameters stripped, query sorted, fragment removed."""
    if url is None:
        raise InvalidUrl("empty URL")
    url = url.strip().replace("\\", "/") if url.strip().lower().startswith(("http:\\", "https:\\")) else url.strip()
    url = "".join(ch for ch in url if ch not in "\t\r\n")
    if not url:
        raise InvalidUrl("empty URL")
    if base:
        url = urllib.parse.urljoin(base, url)
    if len(url) > MAX_URL_LENGTH * 2:
        raise InvalidUrl("URL too long")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as e:
        raise InvalidUrl(str(e)) from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidUrl(f"unsupported scheme {scheme or '(none)'!r}")
    host = normalize_host(parts.hostname or "")
    netloc = host if port in (None, _DEFAULT_PORTS[scheme]) else f"{host}:{port}"
    path = urllib.parse.quote(_normalize_pct(parts.path or "/"), safe=_PATH_SAFE)
    path = remove_dot_segments(path) or "/"
    query = ""
    if parts.query and not drop_query:
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True, max_num_fields=500)
        if strip_tracking:
            pairs = [(k, v) for k, v in pairs if not is_tracking_param(k, extra_tracking)]
        if sort_query:
            pairs.sort()
        query = urllib.parse.urlencode(pairs, quote_via=urllib.parse.quote, safe=_QUERY_SAFE.replace("%", ""))
    out = urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
    if len(out) > MAX_URL_LENGTH:
        raise InvalidUrl("URL too long")
    return out


def try_canonicalize(url: str, base: str | None = None, **kw) -> str | None:
    try:
        return canonicalize(url, base, **kw)
    except (InvalidUrl, ValueError):
        return None


def url_hash(url: str) -> str:
    return hashlib.blake2b(url.encode("utf-8", "surrogatepass"), digest_size=16).hexdigest()


def host_of(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def site_key(host: str) -> str:
    """Site identifier for grouping crawls: host without a leading ``www.``."""
    host = (host or "").lower().rstrip(".")
    return host[4:] if host.startswith("www.") and host.count(".") >= 2 else host


# -------------------------------------------------------------- regex safety --
class UnsafeRegex(ValueError):
    pass


def _parser():
    try:
        import re._parser as p          # Python 3.11+
    except ImportError:                 # pragma: no cover - Python 3.10
        import sre_parse as p           # type: ignore[no-redef]
    return p


def _analyse(sub, depth: int = 0) -> tuple[bool, bool]:
    """Return (contains_unbounded_repeat, dangerous) for a parsed subpattern."""
    c = _parser()
    rep_ops = {c.MAX_REPEAT, c.MIN_REPEAT, getattr(c, "POSSESSIVE_REPEAT", c.MAX_REPEAT)}
    has_repeat = False
    if depth > 50:
        return True, True
    for op, av in sub:
        if op in rep_ops:
            _lo, hi, inner = av
            inner_rep, bad = _analyse(inner, depth + 1)
            if bad:
                return True, True
            unbounded = hi == c.MAXREPEAT or hi > 100
            if (unbounded and (inner_rep or _has_branch(inner))) or (hi > 1 and inner_rep):
                return True, True       # nested quantifier / quantified alternation: (a+)+ (a|aa)*
            has_repeat = has_repeat or unbounded or inner_rep
        elif op == c.SUBPATTERN:
            r, bad = _analyse(av[-1], depth + 1)
            if bad:
                return True, True
            has_repeat = has_repeat or r
        elif op == c.BRANCH:
            for alt in av[1]:
                r, bad = _analyse(alt, depth + 1)
                if bad:
                    return True, True
                has_repeat = has_repeat or r
        elif op in (c.GROUPREF, c.GROUPREF_EXISTS):
            return has_repeat, True     # backreferences are not allowed
        elif op in (c.ASSERT, c.ASSERT_NOT):
            r, bad = _analyse(av[1], depth + 1)
            if bad:
                return True, True
            has_repeat = has_repeat or r
    return has_repeat, False


def _has_branch(sub) -> bool:
    c = _parser()
    for op, av in sub:
        if op == c.BRANCH:
            return True
        if op == c.SUBPATTERN and _has_branch(av[-1]):
            return True
    return False


def compile_safe_regex(pattern: str) -> re.Pattern:
    """Compile a user-supplied URL filter, refusing patterns prone to catastrophic backtracking
    (nested unbounded quantifiers, quantified alternations, backreferences) and over-long ones."""
    if not isinstance(pattern, str) or not pattern:
        raise UnsafeRegex("empty pattern")
    if len(pattern) > MAX_REGEX_LENGTH:
        raise UnsafeRegex(f"pattern longer than {MAX_REGEX_LENGTH} characters")
    try:
        parsed = _parser().parse(pattern)
    except re.error as e:
        raise UnsafeRegex(f"invalid regular expression: {e}") from None
    _, bad = _analyse(list(parsed))
    if bad:
        raise UnsafeRegex(f"pattern {pattern!r} may cause catastrophic backtracking "
                          "(nested quantifiers, quantified alternation or backreference)")
    try:
        return re.compile(pattern)
    except re.error as e:  # pragma: no cover - parse succeeded
        raise UnsafeRegex(f"invalid regular expression: {e}") from None


# --------------------------------------------------------------------- scope --
@dataclass
class CrawlScope:
    """Decides whether a canonical URL may be crawled."""

    hosts: set[str]
    include_subdomains: bool = False
    include: list[re.Pattern] = field(default_factory=list)
    exclude: list[re.Pattern] = field(default_factory=list)

    @classmethod
    def build(cls, seeds: Sequence[str], allowed_domains: Sequence[str] = (), *, include_subdomains: bool = False,
              same_site: bool = True, include_patterns: Sequence[str] = (),
              exclude_patterns: Sequence[str] = ()) -> "CrawlScope":
        hosts: set[str] = set()
        for s in seeds:
            h = host_of(s)
            if h:
                hosts.add(h)
                if same_site:
                    apex = site_key(h)
                    hosts.update({apex, "www." + apex})
        for d in allowed_domains:
            hosts.add(normalize_host(d.strip().lstrip("*.")))
        return cls(hosts, include_subdomains, [compile_safe_regex(p) for p in include_patterns],
                   [compile_safe_regex(p) for p in exclude_patterns])

    def host_allowed(self, host: str) -> bool:
        host = host.lower()
        if host in self.hosts:
            return True
        return self.include_subdomains and any(host.endswith("." + h) for h in self.hosts)

    def filters_allow(self, url: str) -> bool:
        u = url[:MAX_URL_LENGTH]
        if self.include and not any(p.search(u) for p in self.include):
            return False
        return not any(p.search(u) for p in self.exclude)

    def allows(self, url: str) -> bool:
        return self.host_allowed(host_of(url)) and self.filters_allow(url)

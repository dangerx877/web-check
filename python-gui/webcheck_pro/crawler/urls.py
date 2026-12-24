"""URL canonicalisation, tracking-parameter stripping, crawl scope and ReDoS-safe URL filters (pure).

    canonicalize(url, ...)      -> str      normalised absolute http(s) URL (raises InvalidUrl)
    try_canonicalize(url, ...)  -> str|None
    url_hash(url)               -> str      32-hex digest used as a compact unique key
    compile_safe_regex(pat)     -> Pattern  refuses over-long / catastrophic-backtracking patterns
    CrawlScope                  -> host + include/exclude filtering
    trap_reason(url, ...)       -> str      why a URL looks like a crawl trap ("" if it does not)
    url_template(url)           -> str      URL shape (digits folded, query values dropped) for trap budgets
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

#: session identifiers removed with the tracking parameters. Rules follow Heritrix's
#: ``StripSessionIDs`` / ``StripSessionCFIDs`` canonicalisation rules (Apache-2.0; re-implemented):
#: names that are always session ids, and names that are only stripped when the value looks like one.
SESSION_PARAMS = frozenset({"jsessionid", "phpsessid", "aspsessionid", "cfid", "cftoken", "sessionid",
                            "session_id", "sid_token"})
_SESSION_VALUE_PARAMS = {"sid": re.compile(r"[0-9A-Za-z]{32}"), "s": re.compile(r"[0-9a-f]{32}")}
_ASPSESSION = re.compile(r"aspsessionid[a-z]{8}", re.I)
_PATH_SESSION = re.compile(r";(?:jsessionid|phpsessid|sid)=[^/;?#]{0,200}", re.I)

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
        host = _to_ascii_host(host)
    if len(host) > 253 or not re.fullmatch(r"[a-z0-9_.\-]+", host):
        raise InvalidUrl(f"invalid host {host!r}")
    return host


def _to_ascii_host(host: str) -> str:
    """IDN → punycode. Prefers IDNA 2008 + UTS #46 non-transitional processing (what browsers do:
    ``faß.de`` → ``xn--fa-hia.de``) via the ``idna`` package that ships with httpx; falls back to the
    standard library's IDNA 2003 codec."""
    try:
        import idna  # type: ignore[import-untyped]
    except ImportError:  # pragma: no cover - idna is an httpx dependency
        idna = None
    if idna is not None:
        try:
            return idna.encode(host, uts46=True, transitional=False).decode("ascii")
        except (idna.IDNAError, UnicodeError, ValueError):
            pass
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as e:
        raise InvalidUrl(f"invalid internationalised host name: {e}") from None


def is_tracking_param(name: str, extra: Iterable[str] = ()) -> bool:
    n = name.lower()
    return n in TRACKING_PARAMS or n.startswith(TRACKING_PREFIXES) or n in {e.lower() for e in extra}


def is_session_param(name: str, value: str = "") -> bool:
    n = name.lower()
    if n in SESSION_PARAMS or _ASPSESSION.fullmatch(n):
        return True
    rx = _SESSION_VALUE_PARAMS.get(n)
    return bool(rx and rx.fullmatch(value))


def _split_query(query: str, limit: int = 500) -> list[tuple[str, str | None]]:
    """Split a raw query into (name, value) pairs *without* decoding: ``+`` and ``%2B`` keep their
    distinct meanings, ``a`` and ``a=`` stay distinct (value ``None`` vs ``""``)."""
    out: list[tuple[str, str | None]] = []
    for part in query.split("&"):
        if not part:
            continue
        if len(out) >= limit:
            raise InvalidUrl(f"more than {limit} query parameters")
        k, eq, v = part.partition("=")
        out.append((k, v if eq else None))
    return out


def _norm_component(s: str) -> str:
    return urllib.parse.quote(_normalize_pct(s), safe=_QUERY_SAFE + "=")


def _decoded(s: str) -> str:
    return urllib.parse.unquote_plus(s)


def canonicalize(url: str, base: str | None = None, *, strip_tracking: bool = True, sort_query: bool = True,
                 drop_query: bool = False, extra_tracking: Sequence[str] = ()) -> str:
    """Normalise ``url`` (optionally relative to ``base``): lower-case scheme/host, IDN→punycode,
    default port removed, credentials removed, dot segments resolved, percent-encoding normalised,
    backslashes in the path treated as ``/`` (as browsers do), tracking parameters and session ids
    stripped, query sorted, fragment removed. Query values are never decoded and re-encoded, so
    ``+`` / ``%2B`` / ``%20`` keep their distinct meanings."""
    if url is None:
        raise InvalidUrl("empty URL")
    url = "".join(ch for ch in url.strip() if ch not in "\t\r\n")
    if not url:
        raise InvalidUrl("empty URL")
    url = _fix_backslashes(url, base)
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
    raw_path = parts.path or "/"
    if strip_tracking and ";" in raw_path:
        raw_path = _PATH_SESSION.sub("", raw_path) or "/"
    path = urllib.parse.quote(_normalize_pct(raw_path), safe=_PATH_SAFE)
    path = remove_dot_segments(path) or "/"
    query = ""
    if parts.query and not drop_query:
        pairs = [(_norm_component(k), None if v is None else _norm_component(v))
                 for k, v in _split_query(parts.query)]
        if strip_tracking:
            pairs = [(k, v) for k, v in pairs if not is_tracking_param(_decoded(k), extra_tracking)
                     and not is_session_param(_decoded(k), _decoded(v or ""))]
        if sort_query:
            pairs.sort(key=lambda kv: (kv[0], kv[1] is not None, kv[1] or ""))
        query = "&".join(k if v is None else f"{k}={v}" for k, v in pairs)
    out = urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
    if len(out) > MAX_URL_LENGTH:
        raise InvalidUrl("URL too long")
    return out


def _fix_backslashes(url: str, base: str | None) -> str:
    """WHATWG URL parsing treats ``\\`` like ``/`` before the query in http(s) URLs."""
    if "\\" not in url:
        return url
    low = url.lower()
    if low.startswith(("http:", "https:")) or (base and base.lower().startswith(("http:", "https:"))
                                               and not re.match(r"^[a-z][a-z0-9+.\-]*:", low)):
        head, sep, rest = url.partition("?")
        head, hsep, frag = head.partition("#")
        return head.replace("\\", "/") + hsep + frag + sep + rest
    return url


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


# --------------------------------------------------------------- crawl traps --
_DIGITS = re.compile(r"\d+")


def trap_reason(url: str, *, max_path_segments: int = 20, max_segment_repeats: int = 2,
                max_query_params: int = 25) -> str:
    """Return why ``url`` looks like a crawl trap, or ``""``.

    Heuristics from Heritrix's ``TooManyPathSegmentsDecideRule`` (default 20 segments) and
    ``PathologicalPathDecideRule`` (a path segment repeated more than twice: ``/a/b/a/b/a/b``,
    typical of relative-link loops), plus a cap on the number of query parameters (faceted-search
    combinatorics). A value of 0 disables a check."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return "unparsable URL"
    segs = [x for x in parts.path.split("/") if x]
    if max_path_segments and len(segs) > max_path_segments:
        return f"more than {max_path_segments} path segments"
    if max_segment_repeats and len(segs) > max_segment_repeats:
        counts: dict[str, int] = {}
        for seg in segs:
            counts[seg] = counts.get(seg, 0) + 1
            if counts[seg] > max_segment_repeats:
                return f"path segment {seg[:40]!r} repeated more than {max_segment_repeats} times"
    if max_query_params and parts.query and parts.query.count("&") + 1 > max_query_params:
        return f"more than {max_query_params} query parameters"
    return ""


def url_template(url: str) -> str:
    """Shape of a URL for per-pattern budgets: host + path with digit runs folded to ``0`` + sorted
    query parameter *names*. ``/cal?y=2031&m=4`` and ``/cal?m=5&y=2032`` share a template, which is
    how endless calendars and parameter permutations are bounded."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return url[:200]
    names = sorted({q.split("=", 1)[0] for q in parts.query.split("&") if q})[:30]
    return f"{parts.netloc}{_DIGITS.sub('0', parts.path)[:500]}?{'&'.join(names)}"

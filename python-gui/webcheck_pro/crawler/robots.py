"""robots.txt (RFC 9309) parsing and matching, plus robots meta / X-Robots-Tag directives (pure).

Why not only :mod:`urllib.robotparser`? It applies the *first* matching rule instead of the RFC's
*longest* match, does not understand the ``*`` / ``$`` wildcards used by most large sites, and treats
fetch failures differently from RFC 9309. This module implements the RFC (allow wins on equal length)
and additionally extracts ``Crawl-delay``, ``Request-rate`` and ``Sitemap`` lines. Matching splits a
pattern at ``*`` and locates the literal pieces with ``str.find`` (no regular expressions, no
backtracking → no ReDoS, linear in practice even for hostile files).

Behaviour follows RFC 9309 and Google's open-source reference parser (github.com/google/robotstxt,
Apache-2.0; semantics re-implemented here, no code copied): user-agent lines are reduced to their
product token (``Googlebot/2.1`` → ``googlebot``), common directive misspellings are accepted,
percent-encoded unreserved characters compare equal to their literal form, the longest match wins
and Allow wins a tie.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field

MAX_ROBOTS_BYTES = 512 * 1024        # RFC 9309: parse at least 500 KiB
MAX_RULES = 5000
MAX_PATTERN = 1000

#: directive spellings accepted besides the canonical ones (as Google's parser does)
_KEY_ALIASES = {
    "user-agent": "user-agent", "useragent": "user-agent", "user agent": "user-agent",
    "allow": "allow",
    "disallow": "disallow", "dissallow": "disallow", "dissalow": "disallow", "disalow": "disallow",
    "diasllow": "disallow", "disallaw": "disallow",
    "sitemap": "sitemap", "site-map": "sitemap",
    "crawl-delay": "crawl-delay", "crawldelay": "crawl-delay",
    "request-rate": "request-rate",
}
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")


@dataclass
class RobotsGroup:
    agents: list[str] = field(default_factory=list)
    rules: list[tuple[bool, str]] = field(default_factory=list)      # (allow, pattern)
    crawl_delay: float | None = None
    request_rate: float | None = None                                 # seconds per request


@dataclass
class RobotsRules:
    """Parsed robots.txt. ``mode``: ``rules`` (parsed), ``allow_all`` (4xx / missing),
    ``disallow_all`` (5xx / unreachable – RFC 9309 §2.3.1.4)."""

    groups: list[RobotsGroup] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)
    mode: str = "rules"
    status: int | None = None
    note: str = ""

    @classmethod
    def allow_all(cls, status: int | None = None, note: str = "") -> "RobotsRules":
        return cls(mode="allow_all", status=status, note=note)

    @classmethod
    def disallow_all(cls, status: int | None = None, note: str = "") -> "RobotsRules":
        return cls(mode="disallow_all", status=status, note=note)

    # --------------------------------------------------------------- parse --
    @classmethod
    def parse(cls, text: str | bytes, status: int | None = 200) -> "RobotsRules":
        if isinstance(text, bytes):
            text = text[:MAX_ROBOTS_BYTES].decode("utf-8", errors="replace")
        text = text[:MAX_ROBOTS_BYTES].lstrip("\ufeff")
        groups: list[RobotsGroup] = []
        sitemaps: list[str] = []
        cur: RobotsGroup | None = None
        last_was_agent = False
        nrules = 0
        for raw in text.splitlines():
            kv = _split_line(raw)
            if kv is None:
                continue
            key, val = kv
            if key == "user-agent":
                if cur is None or not last_was_agent:
                    cur = RobotsGroup()
                    groups.append(cur)
                cur.agents.append(_agent_token(val))
                last_was_agent = True
                continue
            if key == "sitemap":
                if val and len(sitemaps) < 100:
                    sitemaps.append(val)
                continue        # sitemap lines do not end a group's agent list per common practice
            if cur is None:
                continue
            if key in ("allow", "disallow"):
                last_was_agent = False          # only rules end a user-agent list (as Google's parser)
                if nrules >= MAX_RULES:
                    continue
                if key == "disallow" and not val:
                    continue                    # "Disallow:" = allow everything
                cur.rules.append((key == "allow", _normalise_pattern(val)[:MAX_PATTERN]))
                nrules += 1
            elif key == "crawl-delay":
                try:
                    d = float(val)
                    if 0 <= d < 86400:
                        cur.crawl_delay = d
                except ValueError:
                    pass
            elif key == "request-rate":
                m = re.fullmatch(r"\s*(\d{1,6})\s*/\s*(\d{1,6})\s*([smhd]?)\s*(?:\S.*)?", val)
                if m and int(m.group(1)) > 0:
                    mult = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(3)]
                    cur.request_rate = int(m.group(2)) * mult / int(m.group(1))
        return cls(groups=groups, sitemaps=sitemaps, mode="rules", status=status)

    # ------------------------------------------------------------- matching --
    def group_for(self, user_agent: str) -> RobotsGroup | None:
        """Rules for our product token (RFC 9309 §2.2.1: exact, case-insensitive token match; all
        groups naming it are merged); falls back to the merged ``*`` groups."""
        token = product_token(user_agent)
        agent = token if any(token in g.agents for g in self.groups) else "*"
        matching = [g for g in self.groups if agent in g.agents]
        if not matching:
            return None
        merged = RobotsGroup(agents=[agent])
        for g in matching:
            merged.rules.extend(g.rules)
            if merged.crawl_delay is None:
                merged.crawl_delay = g.crawl_delay
            if merged.request_rate is None:
                merged.request_rate = g.request_rate
        return merged

    def can_fetch(self, user_agent: str, url: str) -> bool:
        if self.mode == "allow_all":
            return True
        if self.mode == "disallow_all":
            return False
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            return False                    # unparsable URL (e.g. "http://[::1/x"): never fetchable
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        if path == "/robots.txt":
            return True
        g = self.group_for(user_agent)
        if g is None:
            return True
        best_len, allowed = -1, True
        target = _normalise_pattern(path)
        for allow, pat in g.rules:
            if pat and _wildcard_match(pat, target):
                ln = len(pat)
                if ln > best_len or (ln == best_len and allow):
                    best_len, allowed = ln, allow
        return allowed

    def crawl_delay(self, user_agent: str) -> float | None:
        """Effective minimum seconds between requests (max of Crawl-delay and Request-rate)."""
        if self.mode != "rules":
            return None
        g = self.group_for(user_agent)
        if g is None:
            return None
        vals = [v for v in (g.crawl_delay, g.request_rate) if v is not None]
        return max(vals) if vals else None

    def to_dict(self, user_agent: str = "") -> dict:
        g = self.group_for(user_agent) if (user_agent and self.mode == "rules") else None
        return {"mode": self.mode, "status": self.status, "note": self.note, "sitemaps": self.sitemaps[:100],
                "groups": len(self.groups), "matched_group": g.agents if g else None,
                "rules": len(g.rules) if g else 0, "crawl_delay": self.crawl_delay(user_agent) if user_agent else None}


def product_token(user_agent: str) -> str:
    """``"WebCheckPro/3.0 (+contact)"`` -> ``"webcheckpro"``."""
    tok = (user_agent or "").strip().split(" ", 1)[0].split("/", 1)[0].lower()
    return re.sub(r"[^a-z0-9_\-]", "", tok) or "*"


def _split_line(raw: str) -> tuple[str, str] | None:
    """``"Disallow: /x # c"`` -> ``("disallow", "/x")``; ``None`` for blank, comment or unknown lines.
    Like Google's parser, a missing colon is tolerated for known keys (``"Disallow /x"``)."""
    line = raw.split("#", 1)[0].strip()
    if not line:
        return None
    if ":" in line:
        key, _, val = line.partition(":")
    else:
        key, _, val = line.partition(" ")
        if not val.strip():
            key, _, val = line.partition("\t")
    key = " ".join(key.strip().lower().replace("_", "-").split())
    canon = _KEY_ALIASES.get(key)
    return None if canon is None else (canon, val.strip())


def _agent_token(val: str) -> str:
    """User-agent line value -> product token: the leading run of token characters (RFC 9309 §2.2.1;
    Google's parser does the same, without digits; digits are kept here so ``Bot2`` != ``Bot``, as in
    :func:`product_token`), ``"*"`` for the wildcard group."""
    v = val.strip()
    if v.startswith("*"):
        return "*"
    m = re.match(r"[A-Za-z0-9_\-]+", v)
    return m.group(0).lower() if m else v.lower()[:100]


def _normalise_pattern(p: str) -> str:
    """Bring patterns and request paths into one form (RFC 9309 §2.2.2): characters that are not
    URL-safe are percent-encoded, escapes of unreserved characters are decoded (``%7E`` == ``~``)
    and all other escapes are upper-cased (``%2f`` == ``%2F``). ``*`` and ``$`` stay literal."""
    p = urllib.parse.quote(p, safe="/?=&;:@!$'()*+,-._~%")

    def fix(m: re.Match) -> str:
        ch = chr(int(m.group(1), 16))
        return ch if ch in _UNRESERVED else "%" + m.group(1).upper()
    return _PCT_RE.sub(fix, p)


def _wildcard_match(pattern: str, path: str) -> bool:
    """Prefix match with ``*`` (any sequence) and trailing ``$`` (end anchor).

    Greedy leftmost matching of the literal pieces between ``*`` is exact for this pattern language
    and runs in (amortised) linear time via ``str.find``; there is no backtracking."""
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    pieces = pattern.split("*")
    first = pieces[0]
    if not path.startswith(first):
        return False
    if len(pieces) == 1:
        return len(path) == len(first) if anchored else True
    pos = len(first)
    for piece in pieces[1:-1]:
        if not piece:
            continue
        i = path.find(piece, pos)
        if i < 0:
            return False
        pos = i + len(piece)
    last = pieces[-1]
    if anchored:
        return path.endswith(last) and len(path) - len(last) >= pos
    return not last or path.find(last, pos) >= 0


# ------------------------------------------------------- page-level directives --
def parse_robots_directives(values: list[str], user_agent: str = "") -> dict[str, bool]:
    """Combine ``<meta name=robots>`` contents / ``X-Robots-Tag`` header values.

    Returns ``{"noindex": bool, "nofollow": bool, "noarchive": bool}``. Values prefixed with a user
    agent (``"googlebot: noindex"``) apply only if it is our product token."""
    token = product_token(user_agent) if user_agent else ""
    out = {"noindex": False, "nofollow": False, "noarchive": False, "nosnippet": False}
    for v in values[:20]:
        v = (v or "")[:500].strip().lower()
        if not v:
            continue
        m = re.match(r"^([a-z0-9_\-]+)\s*:\s*(.*)$", v)
        if m and m.group(1) not in ("unavailable_after", "max-snippet", "max-image-preview", "max-video-preview"):
            if m.group(1) not in (token, "robots", "*"):
                continue
            v = m.group(2)
        for d in re.split(r"[,\s]+", v):
            if d == "none":
                out["noindex"] = out["nofollow"] = True
            elif d in out:
                out[d] = True
    return out

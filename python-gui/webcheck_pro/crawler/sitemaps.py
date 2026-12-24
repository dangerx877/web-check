"""Sitemap parsing (sitemaps.org protocol 0.9): urlset, sitemap index, gzip, plain-text sitemaps,
``xhtml:link`` hreflang alternates, and RSS 2.0 / Atom 1.0 feeds (which search engines also accept as
sitemaps) (pure).

Only ``<loc>``/``<lastmod>``/... elements that are *direct children* of ``<url>``/``<sitemap>`` and in
the sitemap namespace (or no namespace) are read, so extension elements such as ``<image:loc>`` or
``<video:content_loc>`` never replace the page URL.

Hostile-input hardening: bounded gzip decompression, documents with DTDs / entity declarations are
refused (no XXE / entity expansion), streaming parse with entry caps, field length caps.
"""

from __future__ import annotations

import datetime as dt
import io
import re
import zlib
from dataclasses import dataclass, field
from typing import Any
from xml.etree import ElementTree as ET

MAX_SITEMAP_BYTES = 50 * 1024 * 1024        # protocol limit (uncompressed)
MAX_SITEMAP_ENTRIES = 50_000                # protocol limit per file
CHANGEFREQ = {"always", "hourly", "daily", "weekly", "monthly", "yearly", "never"}
_W3C_DATE = re.compile(
    r"^\d{4}(-\d{2}(-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2})?)?)?)?$")


_DTD_RE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST)", re.I)
#: namespaces whose <loc>/<lastmod>/... are sitemap fields ("" = no namespace; old Google namespaces)
SITEMAP_NS = {"", "http://www.sitemaps.org/schemas/sitemap/0.9", "http://www.google.com/schemas/sitemap/0.84",
              "http://www.google.com/schemas/sitemap/0.9"}
XHTML_NS = "http://www.w3.org/1999/xhtml"
ATOM_NS = "http://www.w3.org/2005/Atom"
MAX_ALTERNATES = 100


class SitemapError(ValueError):
    pass


@dataclass
class SitemapEntry:
    loc: str
    lastmod: str = ""
    changefreq: str = ""
    priority: float | None = None
    problems: list[str] = field(default_factory=list)
    alternates: list[dict[str, str]] = field(default_factory=list)   # [{"hreflang", "href"}]
    warnings: list[str] = field(default_factory=list)                 # advisory; entry stays valid

    @property
    def valid(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict[str, Any]:
        return {"loc": self.loc, "lastmod": self.lastmod, "changefreq": self.changefreq,
                "priority": self.priority, "problems": self.problems, "valid": self.valid,
                "alternates": self.alternates, "warnings": self.warnings}


@dataclass
class Sitemap:
    url: str
    kind: str                                  # "urlset" | "index" | "text" | "rss" | "atom" | "invalid"
    entries: list[SitemapEntry] = field(default_factory=list)       # urlset / text entries
    sitemaps: list[SitemapEntry] = field(default_factory=list)      # index children
    problems: list[str] = field(default_factory=list)
    truncated: bool = False
    compressed: bool = False
    size: int = 0


def gunzip_bounded(data: bytes, limit: int = MAX_SITEMAP_BYTES) -> bytes:
    """Decompress gzip data, refusing to produce more than ``limit`` bytes."""
    d = zlib.decompressobj(zlib.MAX_WBITS | 16)
    out = bytearray()
    buf = data
    try:
        while buf and not d.eof:
            out += d.decompress(buf, limit + 1 - len(out))
            if len(out) > limit:
                raise SitemapError(f"decompressed sitemap exceeds {limit} bytes")
            buf = d.unconsumed_tail
    except zlib.error as e:
        raise SitemapError(f"invalid gzip data: {e}") from None
    return bytes(out)


def is_gzip(data: bytes) -> bool:
    return data[:2] == b"\x1f\x8b"


def valid_w3c_datetime(s: str) -> bool:
    if not _W3C_DATE.match(s):
        return False
    try:
        y = int(s[:4])
        if len(s) >= 10:
            dt.date(y, int(s[5:7]), int(s[8:10]))
        elif len(s) >= 7 and not 1 <= int(s[5:7]) <= 12:
            return False
    except ValueError:
        return False
    return True


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def _ns(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if isinstance(tag, str) and tag.startswith("{") else ""


def parse_sitemap(data: bytes, url: str = "", *, max_entries: int = MAX_SITEMAP_ENTRIES,
                  max_bytes: int = MAX_SITEMAP_BYTES) -> Sitemap:
    """Parse sitemap bytes (gzip detected by magic number). Never raises for malformed content:
    problems are reported in :attr:`Sitemap.problems` / per entry."""
    compressed = is_gzip(data)
    if compressed:
        try:
            data = gunzip_bounded(data, max_bytes)
        except SitemapError as e:
            return Sitemap(url, "invalid", problems=[str(e)], compressed=True)
    sm = Sitemap(url, "invalid", compressed=compressed, size=len(data))
    if len(data) > max_bytes:
        sm.problems.append(f"sitemap larger than {max_bytes} bytes (truncated)")
        data = data[:max_bytes]
        sm.truncated = True
    head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if not head.startswith(b"<"):
        return _parse_text(data, sm, max_entries)
    upper = data[:4096].upper()
    if b"<!DOCTYPE HTML" in upper or b"<HTML" in upper[:1024]:
        sm.problems.append("not a sitemap (HTML document)")
        return sm
    if _DTD_RE.search(data):              # anywhere: a prolog may be padded beyond any fixed window
        sm.problems.append("sitemap contains a DTD / entity declarations (refused)")
        return sm
    try:
        root_kind = ""
        depth = 0
        cur: dict[str, str] | None = None
        cur_depth = -1
        alternates: list[dict[str, str]] = []
        # Safe (bandit B314): input is size-capped and any DTD/entity declaration is rejected above, so no
        # entity expansion or external entity resolution can occur.
        for event, el in ET.iterparse(io.BytesIO(data), events=("start", "end")):  # nosec B314
            name = _local(el.tag)
            if event == "start":
                depth += 1
                if not root_kind:
                    root_kind = name
                    if name == "rss":
                        sm.kind = "rss"
                    elif name == "feed" and _ns(el.tag) == ATOM_NS:
                        sm.kind = "atom"
                    elif name in ("urlset", "sitemapindex"):
                        sm.kind = "urlset" if name == "urlset" else "index"
                    else:
                        sm.problems.append(f"unexpected root element <{name}>")
                        return sm
                elif cur is None and _is_record(sm.kind, name, depth):
                    cur, cur_depth, alternates = {}, depth, []
                elif cur is not None and sm.kind == "atom" and depth == cur_depth + 1 and name == "link":
                    rel = (el.get("rel") or "alternate").lower()
                    if rel == "alternate" and "loc" not in cur and el.get("href"):
                        cur["loc"] = el.get("href", "").strip()[:4096]
                elif (cur is not None and sm.kind == "urlset" and depth == cur_depth + 1 and name == "link"
                      and _ns(el.tag) == XHTML_NS and (el.get("rel") or "").lower() == "alternate"
                      and len(alternates) < MAX_ALTERNATES):
                    alternates.append({"hreflang": (el.get("hreflang") or "")[:35].strip(),
                                       "href": (el.get("href") or "")[:2048].strip()})
                continue
            depth -= 1
            if cur is not None and depth == cur_depth:
                field_name = _field(sm.kind, el)
                if field_name and field_name not in cur:
                    cur[field_name] = (el.text or "").strip()[:4096]
            elif cur is not None and depth == cur_depth - 1:
                target = sm.sitemaps if sm.kind == "index" else sm.entries
                if len(target) >= max_entries:
                    sm.truncated = True
                    sm.problems.append(f"more than {max_entries} entries (rest ignored)")
                    return sm
                e = _entry(cur)
                if sm.kind in ("rss", "atom") and e.lastmod and not valid_w3c_datetime(e.lastmod):
                    e.problems = [p for p in e.problems if not p.startswith("invalid <lastmod>")]
                    e.lastmod = ""          # feeds use RFC 822 dates; not a sitemap error
                e.alternates = _check_alternates(alternates, e) if sm.kind == "urlset" else []
                target.append(e)
                cur, cur_depth = None, -1
                el.clear()
            elif depth <= 1 and cur is None:
                el.clear()                  # keep memory flat for large files
    except (ET.ParseError, LookupError, ValueError) as e:
        # LookupError: unknown encoding= in the XML declaration; ValueError: undecodable bytes
        sm.problems.append(f"XML parse error: {e}")
        if sm.kind == "invalid":
            return sm
    if len(sm.entries) > MAX_SITEMAP_ENTRIES:
        sm.problems.append(f"more than {MAX_SITEMAP_ENTRIES} URLs (protocol limit)")
    return sm


def _is_record(kind: str, name: str, depth: int) -> bool:
    """Is this start tag one entry? urlset/<url>, index/<sitemap> at depth 2; rss/channel/<item> at
    depth 3; atom/<entry> at depth 2."""
    if kind == "urlset":
        return name == "url" and depth == 2
    if kind == "index":
        return name == "sitemap" and depth == 2
    if kind == "rss":
        return name == "item" and depth == 3
    if kind == "atom":
        return name == "entry" and depth == 2
    return False


def _field(kind: str, el: Any) -> str:
    """Map a direct child element of an entry to an entry field ('' = ignore)."""
    name = _local(el.tag)
    ns = _ns(el.tag)
    if kind in ("urlset", "index"):
        if ns in SITEMAP_NS and name in ("loc", "lastmod", "changefreq", "priority"):
            return name
        return ""
    if kind == "rss" and ns == "":
        return {"link": "loc", "pubdate": "lastmod"}.get(name, "")
    if kind == "atom" and ns == ATOM_NS:
        return {"updated": "lastmod"}.get(name, "")
    return ""


def _check_alternates(alts: list[dict[str, str]], e: SitemapEntry) -> list[dict[str, str]]:
    """Validate hreflang alternates (Google: absolute URLs, valid language code or x-default, and the
    page itself should be among them). Problems are recorded as warnings; the entry stays valid."""
    if not alts:
        return []
    out = []
    for a in alts:
        if not re.match(r"^https?://", a["href"], re.I):
            e.warnings.append(f"hreflang alternate {a['href'][:80]!r} is not an absolute URL")
            continue
        if not _HREFLANG.match(a["hreflang"]):
            e.warnings.append(f"invalid hreflang value {a['hreflang'][:20]!r}")
            continue
        out.append(a)
    if out and e.loc and not any(a["href"] == e.loc for a in out):
        e.warnings.append("hreflang alternates do not include the page itself")
    return out


_HREFLANG = re.compile(r"^(?:x-default|[A-Za-z]{2,3}(?:-[A-Za-z]{4})?(?:-(?:[A-Za-z]{2}|\d{3}))?)$")


def _entry(d: dict[str, str]) -> SitemapEntry:
    e = SitemapEntry(loc=d.get("loc", ""), lastmod=d.get("lastmod", ""), changefreq=d.get("changefreq", "").lower())
    if not e.loc:
        e.problems.append("missing <loc>")
    elif not re.match(r"^https?://[^\s/]+", e.loc, re.I):
        e.problems.append("<loc> is not an absolute http(s) URL")
    elif len(e.loc) > 2048:
        e.problems.append("<loc> longer than 2048 characters")
    if e.lastmod and not valid_w3c_datetime(e.lastmod):
        e.problems.append(f"invalid <lastmod> {e.lastmod[:40]!r} (W3C datetime expected)")
    if e.changefreq and e.changefreq not in CHANGEFREQ:
        e.problems.append(f"invalid <changefreq> {e.changefreq[:20]!r}")
    pr = d.get("priority", "")
    if pr:
        try:
            e.priority = float(pr)
            if not 0.0 <= e.priority <= 1.0:
                e.problems.append(f"<priority> {pr[:10]} outside 0.0–1.0")
        except ValueError:
            e.problems.append(f"invalid <priority> {pr[:10]!r}")
    return e


def _parse_text(data: bytes, sm: Sitemap, max_entries: int) -> Sitemap:
    sm.kind = "text"
    text = data.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if len(sm.entries) >= max_entries:
            sm.truncated = True
            sm.problems.append(f"more than {max_entries} entries (rest ignored)")
            break
        sm.entries.append(_entry({"loc": line}))
    if not any(e.valid for e in sm.entries):
        sm.kind, sm.entries = "invalid", []
        sm.problems.append("not a sitemap (no XML root and no URLs)")
    return sm

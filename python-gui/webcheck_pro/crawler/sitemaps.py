"""Sitemap parsing (sitemaps.org protocol 0.9): urlset, sitemap index, gzip, plain-text sitemaps (pure).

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


class SitemapError(ValueError):
    pass


@dataclass
class SitemapEntry:
    loc: str
    lastmod: str = ""
    changefreq: str = ""
    priority: float | None = None
    problems: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not self.problems

    def to_dict(self) -> dict[str, Any]:
        return {"loc": self.loc, "lastmod": self.lastmod, "changefreq": self.changefreq,
                "priority": self.priority, "problems": self.problems, "valid": self.valid}


@dataclass
class Sitemap:
    url: str
    kind: str                                  # "urlset" | "index" | "text" | "invalid"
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
        cur: dict[str, str] | None = None
        # Safe (bandit B314): input is size-capped and any DTD/entity declaration is rejected above, so no
        # entity expansion or external entity resolution can occur.
        for event, el in ET.iterparse(io.BytesIO(data), events=("start", "end")):  # nosec B314
            name = _local(el.tag)
            if event == "start":
                if not root_kind:
                    root_kind = name
                    if name not in ("urlset", "sitemapindex"):
                        sm.problems.append(f"unexpected root element <{name}>")
                        return sm
                    sm.kind = "urlset" if name == "urlset" else "index"
                elif name in ("url", "sitemap"):
                    cur = {}
                continue
            if cur is not None and name in ("loc", "lastmod", "changefreq", "priority"):
                cur[name] = (el.text or "").strip()[:4096]
            elif name in ("url", "sitemap") and cur is not None:
                target = sm.entries if sm.kind == "urlset" else sm.sitemaps
                expected = "url" if sm.kind == "urlset" else "sitemap"
                if name == expected:
                    if len(target) >= max_entries:
                        sm.truncated = True
                        sm.problems.append(f"more than {max_entries} entries (rest ignored)")
                        return sm
                    target.append(_entry(cur))
                cur = None
                el.clear()
    except ET.ParseError as e:
        sm.problems.append(f"XML parse error: {e}")
        if sm.kind == "invalid":
            return sm
    if len(sm.entries) > MAX_SITEMAP_ENTRIES:
        sm.problems.append(f"more than {MAX_SITEMAP_ENTRIES} URLs (protocol limit)")
    return sm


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

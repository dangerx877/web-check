"""Untrusted-text hygiene for news adapters (contract §6, §11).

Everything a provider returns is untrusted data. These helpers turn it into inert plain text and safe https URLs.
They never interpret the text: instructions embedded in a headline stay as literal characters that nobody executes.
"""
from __future__ import annotations

import html
import ipaddress
import re
import unicodedata
from html.parser import HTMLParser
from urllib.parse import urlsplit, urlunsplit

HEADLINE_MAX = 500
SUMMARY_MAX = 4000
URL_MAX = 2048

_DROP_CONTENT_TAGS = {"script", "style", "noscript", "template", "iframe", "object", "svg", "math", "head", "title"}
_BLOCK_TAGS = {"p", "br", "div", "li", "ul", "ol", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6",
               "blockquote", "section", "article", "table", "hr"}
_TAGLIKE = re.compile(r"<\s*/?\s*[A-Za-z!?][^<>]{0,500}>")
_WS = re.compile(r"\s+")


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):  # noqa: D401 - attributes (href, onclick, ...) are discarded
        if tag in _DROP_CONTENT_TAGS:
            self._skip += 1
        elif tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_startendtag(self, tag, attrs):
        if tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in _DROP_CONTENT_TAGS and self._skip:
            self._skip -= 1
        elif tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)

    def handle_comment(self, data):  # comments are dropped
        pass


def _strip_controls(s: str) -> str:
    out = []
    for ch in s:
        cat = unicodedata.category(ch)
        if cat == "Cc":                       # C0/C1 controls incl. \x00, ESC; newlines/tabs become spaces
            out.append(" " if ch in "\t\n\r\x0b\x0c\x85" else "")
        elif cat in ("Cf", "Cs", "Co", "Cn"):  # bidi overrides, zero-width chars, surrogates, private use, unassigned
            continue
        elif cat in ("Zl", "Zp"):
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def clean_text(raw: object, limit: int) -> str:
    """HTML/entities -> plain text, controls removed, whitespace collapsed, capped at `limit` code points."""
    if raw is None:
        return ""
    s = str(raw)
    if len(s) > limit * 20:                   # bound parser work on hostile input
        s = s[: limit * 20]
    p = _TextExtractor()
    try:
        p.feed(s)
        p.close()
        s = "".join(p.parts)
    except Exception:  # pragma: no cover - HTMLParser is lenient; fall back to a crude strip
        s = html.unescape(_TAGLIKE.sub(" ", s))
    # Double-encoded markup (&lt;script&gt;) decodes to tag-like text above; remove that too (defence in depth).
    s = _TAGLIKE.sub(" ", s)
    s = unicodedata.normalize("NFC", _strip_controls(s))
    s = _WS.sub(" ", s).strip()
    if len(s) > limit:
        s = s[: limit - 1].rstrip() + "\u2026"
    return s


def clean_headline(raw: object) -> str:
    return clean_text(raw, HEADLINE_MAX)


def clean_summary(raw: object) -> str | None:
    s = clean_text(raw, SUMMARY_MAX)
    return s or None


def _is_ip_literal(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # Numeric-looking hostnames that some resolvers treat as IPv4 ("127.1", "0x7f.0.0.1", "2130706433").
    last = h.rsplit(".", 1)[-1]
    return bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)", last))


def validate_url(raw: object) -> str | None:
    """Contract §12 SR-13. Returns a normalised URL, or None (the record's link is dropped).

    Valid only if: scheme https; no userinfo; host is a DNS name (not an IP literal, not localhost/.local, contains a
    dot); port absent or 443; <= 2048 chars; no whitespace, control, quote, angle-bracket or backslash characters.
    The URL is never fetched or resolved (SR-12). Exported for reuse by the core.
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or len(s) > URL_MAX:
        return None
    if any(unicodedata.category(c)[0] == "C" or c.isspace() or c in '<>"\\`{}|^' for c in s):
        return None
    try:
        parts = urlsplit(s)
        port = parts.port               # raises on a malformed port
    except ValueError:
        return None
    if parts.scheme.lower() != "https" or not parts.hostname or "@" in parts.netloc:
        return None
    if port not in (None, 443):
        return None
    host = parts.hostname.lower().rstrip(".")
    if _is_ip_literal(host) or "." not in host or host == "localhost" or host.endswith((".local", ".localhost")):
        return None
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", host):
        return None
    out = urlunsplit(("https", host, parts.path or "/", parts.query, parts.fragment))
    return out if len(out) <= URL_MAX else None


safe_https_url = validate_url   # backwards-compatible name used inside the adapters

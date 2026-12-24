"""Shared helpers for the security-test modules (HTML parsing, masking, versions, probes).

Everything here is pure / side-effect free except the small ``ctx``-based helpers at the bottom,
which always go through ``ctx.request`` and ``ctx.memo``.
"""

from __future__ import annotations

import re
import secrets
import urllib.parse
from dataclasses import dataclass, field
from ..._vendor.cpython_html import HTMLParser  # fixed tokenizer on every Python, see _vendor/cpython_html
from typing import Any

MAX_HTML = 2_000_000          # never parse more than this many characters of target HTML
MAX_TAGS = 20_000             # hard cap on recorded tags per page

OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
OWASP_WSTG = "https://owasp.org/www-project-web-security-testing-guide/"


def rand_token(n: int = 10) -> str:
    """Random lower-case alphanumeric token (used for probe markers / random paths)."""
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(secrets.choice(alphabet) for _ in range(n))


# --------------------------------------------------------------------------- HTML parsing --
@dataclass
class Tag:
    name: str
    attrs: dict[str, str]
    text: str = ""            # inline text (only collected for <script> and <title>)


@dataclass
class Form:
    action: str
    method: str
    has_password: bool = False
    inputs: list[str] = field(default_factory=list)


@dataclass
class Page:
    tags: list[Tag] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    comments: list[str] = field(default_factory=list)
    title: str = ""

    def find(self, *names: str) -> list[Tag]:
        return [t for t in self.tags if t.name in names]

    def meta(self, name: str) -> list[str]:
        """Values of <meta name=NAME content=...> (name match is case-insensitive)."""
        name = name.lower()
        return [t.attrs.get("content", "") for t in self.tags
                if t.name == "meta" and t.attrs.get("name", "").lower() == name]

    def meta_http_equiv(self, name: str) -> list[str]:
        name = name.lower()
        return [t.attrs.get("content", "") for t in self.tags
                if t.name == "meta" and t.attrs.get("http-equiv", "").lower() == name]


class _PageParser(HTMLParser):
    _TEXT_TAGS = {"script", "title"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self._text_tag: Tag | None = None
        self._text_buf: list[str] = []
        self._form: Form | None = None

    def handle_starttag(self, tag, attrs):
        if len(self.page.tags) >= MAX_TAGS:
            return
        a = {k.lower(): (v or "") for k, v in attrs if k}
        t = Tag(tag, a)
        self.page.tags.append(t)
        if tag in self._TEXT_TAGS:
            self._text_tag, self._text_buf = t, []
        if tag == "form":
            self._form = Form(action=a.get("action", ""), method=a.get("method", "get").lower())
            self.page.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            typ = a.get("type", "text").lower()
            self._form.inputs.append(typ)
            if typ == "password":
                self._form.has_password = True

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in self._TEXT_TAGS:
            self._finish_text()

    def handle_endtag(self, tag):
        if self._text_tag is not None and tag == self._text_tag.name:
            self._finish_text()
        if tag == "form":
            self._form = None

    def _finish_text(self):
        if self._text_tag is not None:
            self._text_tag.text = "".join(self._text_buf)[:500_000]
            if self._text_tag.name == "title" and not self.page.title:
                self.page.title = self._text_tag.text.strip()[:300]
        self._text_tag, self._text_buf = None, []

    def handle_data(self, data):
        if self._text_tag is not None and sum(map(len, self._text_buf)) < 500_000:
            self._text_buf.append(data)

    def handle_comment(self, data):
        if len(self.page.comments) < 500:
            self.page.comments.append(data[:2000])


def parse_html(html: str) -> Page:
    p = _PageParser()
    try:
        p.feed(html[:MAX_HTML])
        p.close()
    except Exception:  # noqa: BLE001 - malformed HTML must never crash a module
        pass
    p._finish_text()
    return p.page


# --------------------------------------------------------------------------- URL helpers --
def origin_of(url: str) -> str:
    """'scheme://host:port' of a URL; '' when the URL is malformed (bad port, broken IPv6 literal),
    which hostile pages can easily produce."""
    try:
        p = urllib.parse.urlsplit(url or "")
        scheme = (p.scheme or "").lower()
        host = (p.hostname or "").lower().rstrip(".")
        port = p.port or (443 if scheme == "https" else 80 if scheme == "http" else None)
    except ValueError:
        return ""
    return f"{scheme}://{host}:{port}"


def same_origin(a: str, b: str) -> bool:
    oa = origin_of(a)
    return bool(oa) and oa == origin_of(b)


def resolve(base: str, ref: str) -> str:
    try:
        return urllib.parse.urljoin(base, (ref or "").strip())
    except ValueError:
        return ""


MAX_SRCSET = 4096        # characters of one srcset attribute that are parsed
MAX_SRCSET_URLS = 32


def srcset_urls(value: str) -> list[str]:
    """URLs of an ``srcset`` attribute (HTML "parse a srcset attribute", descriptors dropped), linear."""
    s = (value or "")[:MAX_SRCSET]
    out: list[str] = []
    i, n = 0, len(s)
    while i < n and len(out) < MAX_SRCSET_URLS:
        while i < n and (s[i].isspace() or s[i] == ","):
            i += 1
        start = i
        while i < n and not s[i].isspace():
            i += 1
        url = s[start:i]
        ended = url.endswith(",")
        url = url.rstrip(",")
        if url:
            out.append(url)
        if ended:
            continue
        depth = 0                           # skip descriptors up to the next top-level comma
        while i < n:
            ch = s[i]
            if ch == "(":
                depth += 1
            elif ch == ")" and depth:
                depth -= 1
            elif ch == "," and not depth:
                break
            i += 1
    return out


#: <link rel=preload as=...> destinations that are images / media (upgradeable mixed content)
_PRELOAD_MEDIA = {"image": "img", "audio": "audio", "video": "video"}


def page_resources(page: Page, base: str) -> list[dict[str, Any]]:
    """All sub-resources referenced by the page: [{kind, tag, url, integrity, active}].

    Covers scripts, stylesheets, preloads, icons and manifests, frames, objects/embeds, media ``src``,
    ``srcset`` candidates (kind ``srcset``), ``<video poster>`` (kind ``poster``) and
    ``<input type=image>`` (kind ``input-image``)."""
    out = []

    def add_ref(tag: Tag, ref: str, kind: str, active: bool):
        ref = (ref or "").strip()
        if not ref or ref.lower().startswith(("data:", "javascript:", "#", "about:", "blob:")):
            return
        out.append({"kind": kind, "tag": tag.name, "raw": ref, "url": resolve(base, ref),
                    "integrity": tag.attrs.get("integrity", ""), "active": active})

    def add(tag: Tag, attr: str, kind: str, active: bool):
        add_ref(tag, tag.attrs.get(attr, ""), kind, active)

    for t in page.tags:
        n = t.name
        if n == "script":
            add(t, "src", "script", True)
        elif n == "link":
            rel = set(t.attrs.get("rel", "").lower().split())
            as_ = t.attrs.get("as", "").strip().lower()
            if "stylesheet" in rel:
                add(t, "href", "stylesheet", True)
            elif "modulepreload" in rel or ("preload" in rel and as_ in ("script", "style")):
                add(t, "href", "preload", True)
            elif "preload" in rel and as_ in _PRELOAD_MEDIA:
                add(t, "href", _PRELOAD_MEDIA[as_], False)
            elif "preload" in rel:
                add(t, "href", "preload", True)     # font, fetch, track, document, ...: blockable
            elif "manifest" in rel:
                add(t, "href", "manifest", True)
            elif rel & {"icon", "apple-touch-icon", "apple-touch-icon-precomposed", "mask-icon"}:
                add(t, "href", "icon", False)
            if "preload" in rel and as_ == "image" and t.attrs.get("imagesrcset"):
                for u in srcset_urls(t.attrs["imagesrcset"]):
                    add_ref(t, u, "srcset", True)
        elif n in ("iframe", "frame"):
            add(t, "src", "iframe", True)
        elif n == "object":
            add(t, "data", "object", True)
        elif n == "embed":
            add(t, "src", "embed", True)
        elif n == "input":
            if t.attrs.get("type", "").strip().lower() == "image":
                add(t, "src", "input-image", False)
        elif n in ("img", "audio", "video", "source", "track"):
            add(t, "src", n, False)
            if n == "video":
                add(t, "poster", "poster", False)
            if n in ("img", "source") and t.attrs.get("srcset"):
                # Mixed Content Level 2: image-set requests are blockable, not upgradeable
                for u in srcset_urls(t.attrs["srcset"]):
                    add_ref(t, u, "srcset", True)
    return out


# --------------------------------------------------------------------------- masking --
def mask_secret(value: str, keep: int = 4) -> str:
    """Mask a secret: keep the first `keep` chars, replace the rest with '*' (max 12 stars)."""
    value = value or ""
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * min(12, len(value) - keep)


_ASSIGN_RE = re.compile(r"^(\s*[\"']?[\w.\-\[\]]+[\"']?\s*(?:=|:)\s*)(.*)$")


def redact(text: str, limit: int = 200) -> str:
    """Redact secret-looking values: for every `key=value` / `key: value` line keep the key and the
    first 2 characters of the value. Private-key bodies are dropped entirely."""
    text = (text or "")[: max(limit * 4, 2000)]
    out_lines = []
    in_key = False
    for line in text.splitlines():
        if "-----BEGIN" in line:
            in_key = "PRIVATE" in line or "KEY" in line
            out_lines.append(line.strip())
            continue
        if "-----END" in line:
            in_key = False
            out_lines.append(line.strip())
            continue
        if in_key:
            if not out_lines or out_lines[-1] != "[redacted key material]":
                out_lines.append("[redacted key material]")
            continue
        m = _ASSIGN_RE.match(line)
        if m and m.group(2).strip():
            val = m.group(2).strip()
            out_lines.append(m.group(1) + val[:2] + "*" * min(8, max(0, len(val) - 2)))
        else:
            out_lines.append(_mask_inline_creds(line))
    return "\n".join(out_lines)[:limit]


def _mask_inline_creds(line: str) -> str:
    # https://user:password@host -> https://user:pa****@host
    return re.sub(r"(://[^:/\s@]{1,64}:)([^@\s]{1,128})@",
                  lambda m: m.group(1) + m.group(2)[:2] + "****@", line)


# --------------------------------------------------------------------------- versions --
_PRE_RANK = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -2, "rc": -1, "cr": -1}


def parse_version(s: str) -> tuple:
    """Parse '1.12.4', 'v3.0.0-rc1', '1.6.0.2', '2.29.4' into a comparable tuple.

    Releases compare greater than their pre-releases (3.0.0-beta1 < 3.0.0). Unknown suffixes
    are ignored. Tuple layout: (n1, n2, n3, n4, pre_rank, pre_num)."""
    s = (s or "").strip().lower().lstrip("v")
    m = re.match(r"^(\d+(?:\.\d+){0,3})(?:[.\-_+]?([a-z]+)\.?(\d*))?", s)
    if not m:
        raise ValueError(f"not a version: {s!r}")
    nums = [int(x) for x in m.group(1).split(".")]
    nums += [0] * (4 - len(nums))
    pre, pre_num = 0, 0
    if m.group(2):
        rank = _PRE_RANK.get(m.group(2))
        if rank is not None:
            pre = rank
            pre_num = int(m.group(3) or 0)
    return tuple(nums[:4]) + (pre, pre_num)


def compare_versions(a: str, b: str) -> int:
    pa, pb = parse_version(a), parse_version(b)
    return (pa > pb) - (pa < pb)


def version_in_range(version: str, below: str | None = None, at_or_above: str | None = None) -> bool:
    """retire.js-style range check: at_or_above <= version < below (either bound optional)."""
    try:
        if below is not None and compare_versions(version, below) >= 0:
            return False
        if at_or_above is not None and compare_versions(version, at_or_above) < 0:
            return False
    except ValueError:
        return False
    return True


# --------------------------------------------------------------------------- ctx helpers --
def safe_request(ctx, method: str, url: str, **kw):
    """ctx.request that returns None on network errors (cancellation still propagates)."""
    from webcheck_pro.core.context import ScanCancelled
    try:
        return ctx.request(method, url, **kw)
    except ScanCancelled:
        raise
    except Exception as e:  # noqa: BLE001
        ctx.log(f"request {method} {url} failed: {type(e).__name__}: {e}")
        return None


def main_page_parsed(ctx) -> tuple[Any, Page]:
    """(Response, Page) of the main page, parsed once per scan."""
    r = ctx.main_page()
    page = ctx.memo("sec:page", lambda: parse_html(r.text if _is_htmlish(r) else ""))
    return r, page


def _is_htmlish(r) -> bool:
    ct = (r.headers.get("content-type") or "").lower()
    return "html" in ct or (not ct and "<html" in r.text[:2000].lower())


def fetch_script(ctx, url: str, max_body: int = 500_000):
    """Fetch a same-origin script once per scan (shared by js_libraries and info_disclosure)."""
    return ctx.memo(f"sec:script:{url}",
                    lambda: safe_request(ctx, "GET", url, max_body=max_body))


def same_origin_scripts(ctx, page: Page, base: str, limit: int = 10) -> list[str]:
    urls = []
    for t in page.find("script"):
        src = t.attrs.get("src", "").strip()
        if not src:
            continue
        u = resolve(base, src)
        if u.startswith(("http://", "https://")) and same_origin(u, base) and u not in urls:
            urls.append(u)
        if len(urls) >= limit:
            break
    return urls


def cors_probe(ctx, origin: str, url: str | None = None):
    """GET ``url`` (default: the target URL) with an Origin header; memoised per (url, origin).
    Returns Response or None."""
    url = url or ctx.target.url
    return ctx.memo(f"sec:cors:{url}\x00{origin}",
                    lambda: safe_request(ctx, "GET", url, headers={"Origin": origin},
                                         follow_redirects=False, max_body=65536))

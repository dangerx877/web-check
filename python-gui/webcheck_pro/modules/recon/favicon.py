"""Favicon fingerprint: Shodan-compatible MurmurHash3 plus MD5/SHA-256, for pivoting to other hosts that
serve the same icon (same product, same organisation, phishing clones).

Shodan's ``http.favicon.hash`` (also used by FOFA ``icon_hash``) is the signed 32-bit MurmurHash3 (x86_32,
seed 0) of the icon bytes encoded with Python's ``base64.encodebytes`` (newline every 76 characters plus a
trailing newline). MurmurHash3 is public domain (Austin Appleby, https://github.com/aappleby/smhasher);
the pure-Python version below is checked against the ``mmh3`` package's published test values.
"""

from __future__ import annotations

import base64
import hashlib

from webcheck_pro.core.models import Category, Intrusiveness
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import host_of, is_same_site, main_page_html
from webcheck_pro.modules.recon.page_content import pick_icons

MAX_ICON = 1_000_000

_MASK = 0xFFFFFFFF


def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86_32, returned as a signed int (same as ``mmh3.hash``)."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & _MASK
    n = len(data)
    nblocks = n // 4
    for i in range(nblocks):
        k = int.from_bytes(data[4 * i:4 * i + 4], "little")
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        k = (k * c2) & _MASK
        h ^= k
        h = ((h << 13) | (h >> 19)) & _MASK
        h = (h * 5 + 0xE6546B64) & _MASK
    tail = data[4 * nblocks:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & _MASK
        k = ((k << 15) | (k >> 17)) & _MASK
        k = (k * c2) & _MASK
        h ^= k
    h ^= n
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & _MASK
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & _MASK
    h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h


def shodan_favicon_hash(icon: bytes) -> int:
    return murmur3_32(base64.encodebytes(icon))


def icon_format(data: bytes) -> str | None:
    """Image format from magic bytes; None for HTML/text (soft-404 pages are not icons)."""
    head = data[:512]
    if head.startswith(b"\x00\x00\x01\x00"):
        return "ico"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "webp"
    if head.startswith(b"BM"):
        return "bmp"
    low = head.lstrip().lower()
    if low.startswith(b"<svg") or (low.startswith(b"<?xml") and b"<svg" in data[:2048].lower()):
        return "svg"
    return None


def fingerprint(icon: bytes) -> dict:
    h = shodan_favicon_hash(icon)
    return {"mmh3": h, "md5": hashlib.md5(icon, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(icon).hexdigest(), "size": len(icon),
            "pivots": {"shodan": f"http.favicon.hash:{h}", "fofa": f'icon_hash="{h}"'}}


@register
class Favicon(BaseModule):
    name = "favicon"
    label = "Favicon Fingerprint"
    category = Category.RECON
    level = Intrusiveness.SAFE   # one extra GET for the icon on the target's own site
    description = "Favicon MurmurHash3 (Shodan/FOFA compatible), MD5 and SHA-256 for infrastructure pivoting."
    order = 66

    def run(self):
        r = self.ctx.main_page()
        page = main_page_html(self.ctx)
        apex, host = self.ctx.target.apex, host_of(r.url) or self.ctx.target.host
        declared = [i for i in pick_icons(page["link_tags"], r.url) if i["url"].startswith(("http://", "https://"))]
        candidates, skipped = [], []
        for i in declared:
            h = host_of(i["url"])
            if h == host or is_same_site(h, apex) or self.ctx.target.is_ip and h == self.ctx.target.host:
                candidates.append(i["url"])
            else:
                skipped.append(i["url"])        # third-party icon host: not fetched
        root = self.ctx.target.origin + "/favicon.ico"
        if root not in candidates:
            candidates.append(root)
        tried = []
        for url in candidates[:3]:
            self.ctx.check_cancelled()
            try:
                resp = self.ctx.get(url, max_body=MAX_ICON)
            except Exception as e:  # noqa: BLE001
                tried.append({"url": url, "error": f"{type(e).__name__}: {e}"[:150]})
                continue
            fmt = icon_format(resp.content) if resp.status == 200 else None
            tried.append({"url": url, "status": resp.status, "format": fmt})
            if fmt and len(resp.content) < MAX_ICON:
                out = {"url": url, "final_url": resp.url, "format": fmt,
                       "content_type": resp.headers.get("content-type"), "declared": bool(declared),
                       "third_party_icons_not_fetched": skipped[:5], "tried": tried}
                out.update(fingerprint(resp.content))
                return out
        raise Skip("no favicon found (" + ", ".join(f"{t['url']}: {t.get('status', t.get('error'))}"
                                                     for t in tried)[:300] + ")")

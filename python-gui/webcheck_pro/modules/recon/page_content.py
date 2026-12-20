"""Main-page content: SEO metadata, social cards, links, contacts, forms, iframes."""

from __future__ import annotations

import re

from webcheck_pro.core.models import Category, Intrusiveness
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import host_of, is_same_site, main_page_html, resolve_url

SOCIAL_DOMAINS = {
    "twitter.com": "Twitter/X", "x.com": "Twitter/X", "facebook.com": "Facebook", "fb.com": "Facebook",
    "instagram.com": "Instagram", "linkedin.com": "LinkedIn", "github.com": "GitHub", "gitlab.com": "GitLab",
    "youtube.com": "YouTube", "youtu.be": "YouTube", "tiktok.com": "TikTok", "reddit.com": "Reddit",
    "pinterest.com": "Pinterest", "t.me": "Telegram", "discord.gg": "Discord", "discord.com": "Discord",
    "medium.com": "Medium", "mastodon.social": "Mastodon", "threads.net": "Threads", "bsky.app": "Bluesky",
    "vimeo.com": "Vimeo", "twitch.tv": "Twitch", "wa.me": "WhatsApp",
}
_EMAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,5}\.[A-Za-z]{2,24}\b")
_PHONE_RE = re.compile(r"(?<![\w.+/:-])(?:\+\d{1,3}[ .-]?)?(?:\(\d{1,5}\)[ .-]?)?\d{2,5}(?:[ .-]\d{2,5}){1,4}(?![\w/:-])")
_DATE_RE = re.compile(r"^\d{4}[-./]\d{1,2}[-./]\d{1,2}$|^\d{1,2}[-./]\d{1,2}[-./]\d{2,4}$")
_IMG_TLDS = ("png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "css", "js")


def extract_emails(text: str, hrefs: list[str]) -> list[str]:
    out: set[str] = set()
    for h in hrefs:
        if h.lower().startswith("mailto:"):
            addr = h[7:].split("?", 1)[0].strip()
            if _EMAIL_RE.fullmatch(addr):
                out.add(addr.lower())
    for m in _EMAIL_RE.finditer(text[:300_000]):
        e = m.group(0).lower()
        if not e.rsplit(".", 1)[-1] in _IMG_TLDS:
            out.add(e)
        if len(out) >= 50:
            break
    return sorted(out)


def extract_phones(text: str, hrefs: list[str]) -> list[str]:
    out: list[str] = []
    for h in hrefs:
        if h.lower().startswith("tel:"):
            num = h[4:].strip()
            if 7 <= sum(c.isdigit() for c in num) <= 15 and num not in out:
                out.append(num[:30])
    for m in _PHONE_RE.finditer(text[:200_000]):
        s = m.group(0).strip()
        digits = sum(c.isdigit() for c in s)
        if not 9 <= digits <= 15 or _DATE_RE.match(s):
            continue
        if not (s.startswith("+") or "(" in s or re.search(r"\d[ .-]\d", s)):
            continue
        if s.count(".") >= 2 and " " not in s and not s.startswith("+"):   # 1.2.3.4-like versions / IPs
            continue
        if s not in out:
            out.append(s)
        if len(out) >= 20:
            break
    return out


def summarize_page(page: dict, base_url: str, apex: str) -> dict:
    meta = page["meta"]
    internal, external, ext_domains, socials = 0, 0, {}, {}
    hrefs = [lk["href"] for lk in page["links"]]
    for lk in page["links"]:
        url = resolve_url(base_url, lk["href"])
        if not url:
            continue
        h = host_of(url)
        if not h:
            continue
        if is_same_site(h, apex) or h == host_of(base_url):
            internal += 1
            continue
        external += 1
        ext_domains[h] = ext_domains.get(h, 0) + 1
        bare = h[4:] if h.startswith("www.") else h
        for dom, net in SOCIAL_DOMAINS.items():
            if bare == dom or bare.endswith("." + dom):
                socials.setdefault(url[:300], net)
    icons = [resolve_url(base_url, t.get("href", "")) for t in page["link_tags"]
             if "icon" in t.get("rel", "").lower() and t.get("href")]
    canonical = next((resolve_url(base_url, t.get("href", "")) for t in page["link_tags"]
                      if t.get("rel", "").lower() == "canonical"), None)
    forms = []
    for f in page["forms"][:30]:
        action = resolve_url(base_url, f["action"]) if f["action"] else base_url
        forms.append({"action": action, "method": f["method"].upper(), "has_password": f["has_password"],
                      "inputs": [i["name"] or i["type"] for i in f["inputs"]][:20],
                      "cross_origin": bool(action) and host_of(action) != host_of(base_url),
                      "insecure_action": action.startswith("http://")})
    og = {k: v for k, v in meta.items() if k.startswith("og:")}
    tw = {k: v for k, v in meta.items() if k.startswith("twitter:")}
    text = page["text"]
    return {
        "title": page["title"],
        "description": meta.get("description"),
        "keywords": meta.get("keywords"),
        "robots_meta": meta.get("robots"),
        "generator": meta.get("generator"),
        "viewport": meta.get("viewport"),
        "charset": meta.get("charset"),
        "canonical": canonical,
        "language": page["lang"] or meta.get("content-language"),
        "favicon": icons[0] if icons else resolve_url(base_url, "/favicon.ico"),
        "open_graph": og,
        "twitter_card": tw,
        "headings": [f"{h['tag']}: {h['text']}" for h in page["headings"] if h["tag"] in ("h1", "h2")][:10],
        "links": {"internal": internal, "external": external, "total": internal + external},
        "external_domains": dict(sorted(ext_domains.items(), key=lambda kv: -kv[1])[:50]),
        "social_profiles": [{"network": n, "url": u} for u, n in list(socials.items())[:30]],
        "emails": extract_emails(text, hrefs),
        "phone_numbers": extract_phones(text, hrefs),
        "forms": forms,
        "iframes": [resolve_url(base_url, s) or s for s in page["iframes"]][:30],
        "scripts": {"external": len(page["scripts"]), "inline": len(page["inline_scripts"])},
        "images": len(page["images"]),
        "comments_count": len(page["comments"]),
        "comments_sample": [" ".join(c.split())[:150] for c in page["comments"][:10]],
        "word_count": len(text.split()),
    }


@register
class PageContent(BaseModule):
    name = "page_content"
    label = "Page Content"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Title, meta tags, social cards, headings, links, social profiles, emails, phones, forms, iframes."
    order = 65

    def run(self):
        r = self.ctx.main_page()
        page = main_page_html(self.ctx)
        data = summarize_page(page, r.url, self.ctx.target.apex)
        data["final_url"] = r.url
        data["content_type"] = r.headers.get("content-type")
        return data

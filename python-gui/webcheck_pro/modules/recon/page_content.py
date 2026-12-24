"""Main-page content: SEO metadata, social cards, structured data (JSON-LD / microdata), links, organisation
contacts, forms, iframes.

People-data policy: only *role* mailboxes (info@, security@, ...) are listed; other e-mail addresses are
counted, never listed. Phone numbers come only from ``tel:`` links and the organisation's own schema.org
JSON-LD (business numbers the organisation publishes); free text is not harvested. JSON-LD ``Person``
objects are counted by type, their properties are not extracted.
"""

from __future__ import annotations

import json
import re
from ..._vendor.cpython_html import HTMLParser  # fixed tokenizer on every Python, see _vendor/cpython_html

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import host_of, is_same_site, main_page_html, resolve_url

try:
    from webcheck_pro.ai.entities import ROLE_MAILBOXES as _ROLE_MAILBOXES
except Exception:  # noqa: BLE001 - optional module; keep a local copy of the essentials
    _ROLE_MAILBOXES = frozenset()
ROLE_MAILBOXES = frozenset(_ROLE_MAILBOXES) | frozenset(
    "info contact contacts sales support security press media pr admin hello office enquiries enquiry "
    "inquiries abuse privacy legal hr careers jobs noc webmaster postmaster hostmaster billing accounts help "
    "helpdesk service customerservice marketing partners investors ir compliance dpo gdpr psirt cert csirt "
    "team mail general reception orders feedback newsletter booking bookings reservations".split())

SOCIAL_DOMAINS = {
    "twitter.com": "Twitter/X", "x.com": "Twitter/X", "facebook.com": "Facebook", "fb.com": "Facebook",
    "instagram.com": "Instagram", "linkedin.com": "LinkedIn", "github.com": "GitHub", "gitlab.com": "GitLab",
    "youtube.com": "YouTube", "youtu.be": "YouTube", "tiktok.com": "TikTok", "reddit.com": "Reddit",
    "pinterest.com": "Pinterest", "t.me": "Telegram", "discord.gg": "Discord", "discord.com": "Discord",
    "medium.com": "Medium", "mastodon.social": "Mastodon", "threads.net": "Threads", "bsky.app": "Bluesky",
    "vimeo.com": "Vimeo", "twitch.tv": "Twitch", "wa.me": "WhatsApp",
}
_EMAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,5}\.[A-Za-z]{2,24}\b")
_IMG_TLDS = ("png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "css", "js")
MAX_JSONLD_BLOCKS = 20
MAX_JSONLD_CHARS = 200_000
ORG_TYPES = {"organization", "corporation", "localbusiness", "ngo", "governmentorganization",
             "educationalorganization", "newsmediaorganization", "onlinebusiness", "onlinestore", "store",
             "medicalorganization", "airline", "library", "sportsorganization", "researchorganization",
             "website", "brand"}


def is_role_mailbox(addr: str) -> bool:
    """info@, security@, support+web@, press-office@ ... (every word of the local part is a role word)."""
    local = addr.split("@", 1)[0].lower().split("+", 1)[0]
    parts = [p for p in re.split(r"[._-]", local[:64]) if p]
    return bool(parts) and all(p in ROLE_MAILBOXES for p in parts)


def find_emails(text: str, hrefs: list[str]) -> list[str]:
    """Every syntactically valid address in mailto: links and text (bounded); not filtered."""
    out: set[str] = set()
    for h in hrefs:
        if h.lower().startswith("mailto:"):
            for addr in h[7:].split("?", 1)[0].split(","):
                addr = addr.strip()
                if _EMAIL_RE.fullmatch(addr):
                    out.add(addr.lower())
    for m in _EMAIL_RE.finditer(text[:300_000]):
        e = m.group(0).lower()
        if e.rsplit(".", 1)[-1] not in _IMG_TLDS:
            out.add(e)
        if len(out) >= 200:
            break
    return sorted(out)


def extract_emails(text: str, hrefs: list[str]) -> list[str]:
    """Role mailboxes only (people-data policy)."""
    return [e for e in find_emails(text, hrefs) if is_role_mailbox(e)][:50]


def extract_phones(hrefs: list[str], org_phones: list[str] | None = None) -> list[str]:
    """Phone numbers from tel: links plus numbers in the organisation's JSON-LD; never from free text."""
    out: list[str] = []
    for num in [h[4:] for h in hrefs if h.lower().startswith("tel:")] + list(org_phones or []):
        num = str(num).strip()[:30]
        if 7 <= sum(c.isdigit() for c in num) <= 15 and num not in out:
            out.append(num)
        if len(out) >= 20:
            break
    return out


# ------------------------------------------------------------------ structured data --
class _StructParser(HTMLParser):
    """Collects JSON-LD script bodies, microdata item types and <base href>, with size limits."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.jsonld: list[str] = []
        self.itemtypes: list[str] = []
        self.base = ""
        self._buf: list[str] | None = None
        self._size = 0

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        a = {k.lower(): (v or "") for k, v in attrs[:50] if k}
        if t == "script" and a.get("type", "").split(";")[0].strip().lower() == "application/ld+json" \
                and len(self.jsonld) < MAX_JSONLD_BLOCKS:
            self._buf, self._size = [], 0
        elif t == "base" and not self.base and a.get("href"):
            self.base = a["href"][:500]
        if "itemtype" in a and len(self.itemtypes) < 50:
            for it in a["itemtype"].split()[:5]:
                name = it.rstrip("/").rsplit("/", 1)[-1][:60]
                if name and name not in self.itemtypes:
                    self.itemtypes.append(name)

    def handle_data(self, data):
        if self._buf is not None and self._size < MAX_JSONLD_CHARS:
            self._buf.append(data[:MAX_JSONLD_CHARS - self._size])
            self._size += len(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._buf is not None:
            self.jsonld.append("".join(self._buf))
            self._buf = None


def parse_structured(html: str) -> dict:
    p = _StructParser()
    try:
        p.feed((html or "")[:1_500_000])
        p.close()
    except Exception:  # noqa: BLE001
        pass
    return {"jsonld": p.jsonld, "itemtypes": p.itemtypes, "base": p.base}


def _ld_items(obj, out: list, depth: int = 0) -> None:
    """Flatten JSON-LD (lists, @graph) into a bounded list of dict nodes."""
    if depth > 4 or len(out) >= 100:
        return
    if isinstance(obj, list):
        for x in obj[:50]:
            _ld_items(x, out, depth + 1)
    elif isinstance(obj, dict):
        out.append(obj)
        if isinstance(obj.get("@graph"), list):
            _ld_items(obj["@graph"], out, depth + 1)


def _types(node: dict) -> list[str]:
    t = node.get("@type")
    vals = t if isinstance(t, list) else [t]
    return [str(v).rsplit("/", 1)[-1][:60] for v in vals[:5] if isinstance(v, str) and v]


def _text(v) -> str:
    if isinstance(v, dict):
        v = v.get("url") or v.get("@id") or v.get("name") or ""
    if isinstance(v, list):
        v = v[0] if v else ""
    return str(v)[:300].strip() if isinstance(v, (str, int, float)) else ""


def _list(v) -> list:
    return v[:30] if isinstance(v, list) else ([v] if v not in (None, "") else [])


def summarize_jsonld(blocks: list[str]) -> dict:
    """Types present, parse errors and the organisation's self-published identity (name, url, logo, sameAs,
    contact points). Person nodes are counted, never extracted."""
    types: dict[str, int] = {}
    errors = 0
    org: dict = {}
    for raw in blocks[:MAX_JSONLD_BLOCKS]:
        try:
            data = json.loads(raw.strip().removeprefix("<!--").removesuffix("-->"))
        except (ValueError, RecursionError):
            errors += 1
            continue
        nodes: list = []
        _ld_items(data, nodes)
        for n in nodes:
            ts = _types(n)
            for t in ts:
                types[t] = types.get(t, 0) + 1
            if not org and any(t.lower() in ORG_TYPES - {"website"} for t in ts):
                org = _org_from(n, ts)
    return {"types": dict(sorted(types.items(), key=lambda kv: -kv[1])[:30]), "parse_errors": errors,
            "organization": org or None}


def _org_from(n: dict, ts: list[str]) -> dict:
    phones, emails, contact_points = [], [], []
    for t in _list(n.get("telephone")):
        if _text(t):
            phones.append(_text(t))
    for e in _list(n.get("email")):
        if _text(e):
            emails.append(_text(e).removeprefix("mailto:"))
    for cp in _list(n.get("contactPoint"))[:10]:
        if isinstance(cp, dict):
            item = {"type": _text(cp.get("contactType")), "telephone": _text(cp.get("telephone")),
                    "email": _text(cp.get("email")).removeprefix("mailto:"), "url": _text(cp.get("url"))}
            contact_points.append({k: v for k, v in item.items() if v})
            if item["telephone"]:
                phones.append(item["telephone"])
    return {"type": ts[0], "name": _text(n.get("name")), "legal_name": _text(n.get("legalName")),
            "url": _text(n.get("url")), "logo": _text(n.get("logo")),
            "same_as": [s for s in (_text(x) for x in _list(n.get("sameAs"))) if s.startswith("http")][:20],
            "telephone": list(dict.fromkeys(phones))[:10], "email": list(dict.fromkeys(emails))[:10],
            "contact_points": contact_points, "founding_date": _text(n.get("foundingDate"))}


def _rel_tokens(tag: dict) -> set[str]:
    return set(tag.get("rel", "").lower().split())


def pick_icons(link_tags: list[dict], base_url: str) -> list[dict]:
    """Declared icons in preference order: icon / shortcut icon, then apple-touch-icon; mask-icon ignored."""
    icons = []
    for t in link_tags[:200]:
        rel = _rel_tokens(t)
        if not t.get("href") or "mask-icon" in rel:
            continue
        if "icon" in rel or "apple-touch-icon" in rel or "apple-touch-icon-precomposed" in rel:
            url = resolve_url(base_url, t["href"])
            if url or t["href"].lower().startswith("data:"):
                icons.append({"url": url or "data:", "rel": " ".join(sorted(rel)), "sizes": t.get("sizes", "")[:40],
                              "type": t.get("type", "")[:60], "apple": "icon" not in rel})
    icons.sort(key=lambda i: i["apple"])
    return icons[:10]


def seo_summary(page: dict, meta: dict, canonical: str | None, final_url: str, x_robots: str | None) -> dict:
    robots = " ".join(filter(None, [(meta.get("robots") or ""), (meta.get("googlebot") or ""),
                                    (x_robots or "")])).lower()
    title, desc = page["title"], meta.get("description") or ""
    return {
        "title_length": len(title),
        "description_length": len(desc),
        "h1_count": sum(1 for h in page["headings"] if h["tag"] == "h1"),
        "noindex": "noindex" in robots or "none" in robots.replace(",", " ").split(),
        "nofollow": "nofollow" in robots,
        "canonical_is_self": (canonical or "").rstrip("/") == final_url.rstrip("/") if canonical else None,
        "x_robots_tag": x_robots,
    }


def summarize_page(page: dict, base_url: str, apex: str, html: str | None = None,
                   headers: dict | None = None) -> dict:
    headers = headers or {}
    page_url = base_url
    meta = page["meta"]
    struct = parse_structured(html) if html else {"jsonld": [], "itemtypes": [], "base": ""}
    if struct["base"]:                      # <base href> changes how every relative URL resolves
        base_url = resolve_url(base_url, struct["base"]) or base_url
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
    icons = pick_icons(page["link_tags"], base_url)
    canonical = next((resolve_url(base_url, t.get("href", "")) for t in page["link_tags"]
                      if "canonical" in _rel_tokens(t)), None)
    alternates = [{"hreflang": t.get("hreflang", "")[:20], "url": resolve_url(base_url, t.get("href", ""))}
                  for t in page["link_tags"] if "alternate" in _rel_tokens(t) and t.get("hreflang")][:50]
    feeds = [resolve_url(base_url, t.get("href", "")) for t in page["link_tags"]
             if "alternate" in _rel_tokens(t) and t.get("type", "").lower() in
             ("application/rss+xml", "application/atom+xml", "application/feed+json")][:10]
    manifest = next((resolve_url(base_url, t.get("href", "")) for t in page["link_tags"]
                     if "manifest" in _rel_tokens(t)), None)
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
    ld = summarize_jsonld(struct["jsonld"])
    org = ld["organization"] or {}
    all_emails = find_emails(text, hrefs)
    role_emails = [e for e in all_emails if is_role_mailbox(e)]
    for e in org.get("email", []):          # the organisation's self-published contact address
        if _EMAIL_RE.fullmatch(e) and e.lower() not in role_emails:
            role_emails.append(e.lower())
    ctype = headers.get("content-type") or ""
    charset = meta.get("charset") or (ctype.split("charset=", 1)[1].split(";")[0].strip()[:40]
                                      if "charset=" in ctype.lower() else None)
    return {
        "title": page["title"],
        "description": meta.get("description"),
        "keywords": meta.get("keywords"),
        "robots_meta": meta.get("robots"),
        "generator": meta.get("generator"),
        "viewport": meta.get("viewport"),
        "theme_color": meta.get("theme-color"),
        "charset": charset,
        "canonical": canonical,
        "base_href": struct["base"] or None,
        "language": page["lang"] or meta.get("content-language") or headers.get("content-language"),
        "hreflang_alternates": alternates,
        "feeds": feeds,
        "manifest": manifest,
        "favicon": icons[0]["url"] if icons and icons[0]["url"] != "data:" else resolve_url(base_url, "/favicon.ico"),
        "icons": icons,
        "open_graph": og,
        "twitter_card": tw,
        "structured_data": {"jsonld_blocks": len(struct["jsonld"]), "jsonld_types": ld["types"],
                            "jsonld_parse_errors": ld["parse_errors"], "microdata_types": struct["itemtypes"]},
        "organization": org or None,
        "seo": seo_summary(page, meta, canonical, page_url, headers.get("x-robots-tag")),
        "headings": [f"{h['tag']}: {h['text']}" for h in page["headings"] if h["tag"] in ("h1", "h2")][:10],
        "links": {"internal": internal, "external": external, "total": internal + external},
        "external_domains": dict(sorted(ext_domains.items(), key=lambda kv: -kv[1])[:50]),
        "social_profiles": [{"network": n, "url": u} for u, n in list(socials.items())[:30]],
        "emails": sorted(role_emails)[:50],
        "other_emails_omitted": len(all_emails) - len([e for e in all_emails if is_role_mailbox(e)]),
        "phone_numbers": extract_phones(hrefs, org.get("telephone")),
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
    description = ("Title, meta tags, social cards, structured data (JSON-LD/microdata), headings, links, social "
                   "profiles, organisation contacts (role mailboxes only), forms, iframes.")
    order = 65

    def run(self):
        r = self.ctx.main_page()
        page = main_page_html(self.ctx)
        hdrs = {k: r.headers.get(k) for k in ("content-type", "content-language", "x-robots-tag")
                if r.headers.get(k)}
        data = summarize_page(page, r.url, self.ctx.target.apex, html=r.text, headers=hdrs)
        data["final_url"] = r.url
        data["content_type"] = r.headers.get("content-type")
        if data["seo"]["noindex"] and 200 <= r.status < 300:
            self.add("Main page excluded from search engines (noindex)", Severity.INFO,
                     "The main page tells search engines not to index it. This is correct for staging or "
                     "private sites but a common accident on production sites.",
                     evidence=f"robots meta: {data['robots_meta']!r}; X-Robots-Tag: {data['seo']['x_robots_tag']!r}",
                     recommendation="Remove the noindex directive if the site should appear in search results.",
                     references=["https://developers.google.com/search/docs/crawling-indexing/block-indexing"])
        return data

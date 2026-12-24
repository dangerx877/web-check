"""Bounded HTML extraction for crawled pages (pure; content is treated as hostile).

``extract_page(html, url)`` returns a :class:`PageExtract` with title, meta description / robots /
canonical / hreflang, headings outline, language, links (anchor text, rel, kind), images (alt),
scripts, stylesheets, iframes, structured data (JSON-LD, Microdata, RDFa Lite, OpenGraph, Twitter
cards) and boilerplate-reduced main text for indexing. Every list and string is capped.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from .._vendor.cpython_html import HTMLParser  # fixed tokenizer on every Python, see _vendor/cpython_html
from typing import Any

MAX_HTML_CHARS = 3_000_000
MAX_LINKS = 5000
MAX_ITEMS = 500
MAX_JSONLD_BLOCKS = 30
MAX_JSONLD_CHARS = 1_000_000
MAX_STRUCT_ITEMS = 200
MAX_PROPS = 100
MAX_DEPTH = 256

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
BLOCK = {"p", "div", "section", "article", "main", "li", "ul", "ol", "table", "tr", "td", "th", "br", "h1", "h2",
         "h3", "h4", "h5", "h6", "header", "footer", "nav", "aside", "blockquote", "pre", "dd", "dt", "figure",
         "figcaption", "form", "hr", "address"}
SKIP_TEXT = {"script", "style", "noscript", "template", "svg", "math", "head", "object", "canvas", "select", "option"}
BOILERPLATE = {"nav", "header", "footer", "aside", "form", "button", "menu", "dialog"}
BOILER_ROLES = {"navigation", "banner", "contentinfo", "complementary", "search", "menu", "menubar", "dialog"}
BOILER_CLASS = re.compile(r"(?:^|[\s_-])(nav|navbar|menu|footer|header|sidebar|breadcrumbs?|cookie|banner|share|"
                          r"social|related|comments?|advert|ads?)(?:$|[\s_-])", re.I)
MAIN_TAGS = {"main", "article"}
HEADINGS = ("h1", "h2", "h3", "h4", "h5", "h6")


@dataclass
class Link:
    url: str                       # raw href (resolved later by the caller)
    kind: str = "a"                # a | img | script | css | iframe | canonical | hreflang | media | form
    text: str = ""
    rel: str = ""
    nofollow: bool = False


@dataclass
class PageExtract:
    title: str = ""
    meta_description: str = ""
    meta_robots: str = ""
    meta_keywords: str = ""
    canonical: str = ""
    base_href: str = ""
    lang: str = ""
    charset: str = ""
    viewport: str = ""
    hreflang: list[dict[str, str]] = field(default_factory=list)
    headings: list[dict[str, Any]] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    images: list[dict[str, Any]] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    styles: list[str] = field(default_factory=list)
    inline_scripts: int = 0
    inline_styles: int = 0
    iframes: list[str] = field(default_factory=list)
    opengraph: dict[str, Any] = field(default_factory=dict)
    twitter: dict[str, Any] = field(default_factory=dict)
    jsonld: list[Any] = field(default_factory=list)
    jsonld_errors: list[str] = field(default_factory=list)
    microdata: list[dict[str, Any]] = field(default_factory=list)
    rdfa: list[dict[str, Any]] = field(default_factory=list)
    text: str = ""                 # all visible text
    main_text: str = ""            # boilerplate-reduced text (used for indexing / duplicates / diffs)
    word_count: int = 0
    meta_refresh: str = ""

    def structured_types(self) -> list[str]:
        types: list[str] = []

        def walk_ld(o: Any, depth: int = 0) -> None:
            if depth > 20 or len(types) > 200:
                return
            if isinstance(o, dict):
                t = o.get("@type")
                for x in (t if isinstance(t, list) else [t]):
                    if isinstance(x, str):
                        types.append(x)
                for v in o.values():
                    walk_ld(v, depth + 1)
            elif isinstance(o, list):
                for v in o:
                    walk_ld(v, depth + 1)
        walk_ld(self.jsonld)
        for it in self.microdata + self.rdfa:
            for t in it.get("type", []):
                types.append(t.rsplit("/", 1)[-1])
        return sorted(set(types))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("text", None)
        d.pop("main_text", None)
        return d


def _clean(s: str, limit: int = 1000) -> str:
    return re.sub(r"\s+", " ", s or "").strip()[:limit]


class _Item:
    __slots__ = ("types", "id", "props", "kind")

    def __init__(self, kind: str, types: list[str], iid: str = ""):
        self.kind, self.types, self.id = kind, types, iid
        self.props: dict[str, list[Any]] = {}

    def add(self, name: str, value: Any) -> None:
        if len(self.props) >= MAX_PROPS and name not in self.props:
            return
        vals = self.props.setdefault(name, [])
        if len(vals) < 20:
            vals.append(value)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"type": self.types, "properties": {}}
        if self.id:
            out["id"] = self.id
        for k, vs in self.props.items():
            vv = [v.to_dict() if isinstance(v, _Item) else v for v in vs]
            out["properties"][k] = vv[0] if len(vv) == 1 else vv
        return out


class _Frame:
    __slots__ = ("tag", "boiler", "main", "skip", "md_item", "md_prop", "rdfa_item", "rdfa_prop", "text",
                 "heading", "link")

    def __init__(self, tag: str):
        self.tag = tag
        self.boiler = self.main = self.skip = False
        self.md_item: _Item | None = None          # item created by this element
        self.md_prop: list[str] | None = None      # itemprop names whose value is this element's text
        self.rdfa_item: _Item | None = None
        self.rdfa_prop: list[str] | None = None
        self.text: list[str] | None = None
        self.heading: dict[str, Any] | None = None
        self.link: Link | None = None


class _Extractor(HTMLParser):
    def __init__(self, ua_token: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self.p = PageExtract()
        self.stack: list[_Frame] = []
        self.boiler_depth = 0
        self.main_depth = 0
        self.skip_depth = 0
        self.in_title = False
        self.all_text: list[str] = []
        self.main_text: list[str] = []
        self.content_text: list[str] = []
        self.text_len = 0
        self.md_stack: list[_Item] = []
        self.rdfa_stack: list[_Item] = []
        self.rdfa_vocab = ""
        self.cur_jsonld: list[str] | None = None
        self.cur_jsonld_len = 0
        self.robots_values: list[str] = []
        self.ua_token = ua_token
        self.collect_texts: list[list[str]] = []    # open text collectors (props / headings / links)

    # ------------------------------------------------------------ helpers --
    @staticmethod
    def _attrs(attrs: list) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in attrs[:60]:
            if k and k.lower() not in out:
                out[k.lower()] = (v or "")[:4000]
        return out

    def _emit_text(self, data: str) -> None:
        if self.text_len > 2_000_000:
            return
        self.text_len += len(data)
        self.all_text.append(data)
        if not self.boiler_depth:
            self.content_text.append(data)
            if self.main_depth:
                self.main_text.append(data)

    def _block_break(self) -> None:
        for lst in (self.all_text, self.content_text, self.main_text):
            if lst and lst[-1] != "\n":
                lst.append("\n")

    # ------------------------------------------------------------- events --
    def handle_starttag(self, tag: str, attrs: list) -> None:
        t = tag.lower()
        a = self._attrs(attrs)
        p = self.p
        void = t in VOID
        fr = _Frame(t)
        if t in BLOCK:
            self._block_break()
        if t == "html":
            p.lang = p.lang or _clean(a.get("lang", "") or a.get("xml:lang", ""), 35)
        elif t == "title" and not p.title and not self.stack_has("svg"):
            self.in_title = True
        elif t == "base" and a.get("href") and not p.base_href:
            p.base_href = a["href"][:2048]
        elif t == "meta":
            self._meta(a)
        elif t == "link":
            self._link_tag(a)
        elif t == "a" or t == "area":
            if "href" in a and len(p.links) < MAX_LINKS:
                rel = _clean(a.get("rel", ""), 100).lower()
                lk = Link(a["href"][:4096], "a", "", rel, "nofollow" in rel.split() or "ugc" in rel.split()
                          or "sponsored" in rel.split())
                p.links.append(lk)
                if t == "a" and not void:
                    fr.link = lk
                    fr.text = []
        elif t == "img":
            if len(p.images) < MAX_ITEMS:
                src = a.get("src") or a.get("data-src") or ""
                p.images.append({"src": src[:2048], "alt": a.get("alt"), "has_alt": "alt" in a,
                                 "width": a.get("width", ""), "height": a.get("height", ""),
                                 "loading": a.get("loading", "")})
                if src and len(p.links) < MAX_LINKS:
                    p.links.append(Link(src[:4096], "img"))
        elif t == "script":
            typ = a.get("type", "").lower().split(";")[0].strip()
            if typ == "application/ld+json":
                self.cur_jsonld, self.cur_jsonld_len = [], 0
            elif a.get("src"):
                if len(p.scripts) < MAX_ITEMS:
                    p.scripts.append(a["src"][:2048])
                    if len(p.links) < MAX_LINKS:
                        p.links.append(Link(a["src"][:4096], "script"))
            else:
                p.inline_scripts += 1
        elif t == "style":
            p.inline_styles += 1
        elif t in ("iframe", "frame"):
            if a.get("src") and len(p.iframes) < 100:
                p.iframes.append(a["src"][:2048])
                if len(p.links) < MAX_LINKS:
                    p.links.append(Link(a["src"][:4096], "iframe"))
        elif t in ("video", "audio", "source") and a.get("src") and len(p.links) < MAX_LINKS:
            p.links.append(Link(a["src"][:4096], "media"))
        elif t in HEADINGS and len(p.headings) < MAX_ITEMS:
            fr.heading = {"level": int(t[1]), "text": ""}
            p.headings.append(fr.heading)
            fr.text = fr.text if fr.text is not None else []

        # main-text classification
        role = a.get("role", "").lower()
        if t in SKIP_TEXT:
            fr.skip = True
        if (t in BOILERPLATE or role in BOILER_ROLES or BOILER_CLASS.search(a.get("class", "")[:300] + " " +
                                                                         a.get("id", "")[:100])) \
                and t not in ("html", "body", "main", "article"):
            fr.boiler = True
        if t in MAIN_TAGS or role == "main":
            fr.main = True
        if "hidden" in a or "display:none" in a.get("style", "").replace(" ", "").lower():
            fr.skip = True

        self._structured_start(t, a, fr)

        if void:
            self._structured_end(fr, "")
            return
        if len(self.stack) >= MAX_DEPTH:
            return
        self.stack.append(fr)
        if fr.boiler:
            self.boiler_depth += 1
        if fr.main:
            self.main_depth += 1
        if fr.skip:
            self.skip_depth += 1

    def stack_has(self, tag: str) -> bool:
        return any(f.tag == tag for f in self.stack)

    def handle_startendtag(self, tag: str, attrs: list) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        if t == "script" and self.cur_jsonld is not None:
            self._finish_jsonld()
        if t in BLOCK:
            self._block_break()
        if t in VOID:
            return
        idx = None
        for i in range(len(self.stack) - 1, max(-1, len(self.stack) - 40), -1):
            if self.stack[i].tag == t:
                idx = i
                break
        if idx is None:
            return
        while len(self.stack) > idx:
            self._pop()

    def _pop(self) -> None:
        fr = self.stack.pop()
        if fr.boiler:
            self.boiler_depth -= 1
        if fr.main:
            self.main_depth -= 1
        if fr.skip:
            self.skip_depth -= 1
        txt = _clean("".join(fr.text), 2000) if fr.text is not None else ""
        if fr.link is not None:
            fr.link.text = txt[:300]
        if fr.heading is not None:
            fr.heading["text"] = txt[:300]
        self._structured_end(fr, txt)

    def handle_data(self, data: str) -> None:
        if self.cur_jsonld is not None:
            if self.cur_jsonld_len < MAX_JSONLD_CHARS:
                self.cur_jsonld.append(data)
                self.cur_jsonld_len += len(data)
            return
        if self.in_title and len(self.p.title) < 2000:
            self.p.title += data
            return
        if self.skip_depth:
            return
        for fr in self.stack[-MAX_DEPTH:]:
            if fr.text is not None and sum(map(len, fr.text)) < 4000:
                fr.text.append(data)
        self._emit_text(data)

    # ------------------------------------------------------------- meta --
    def _meta(self, a: dict[str, str]) -> None:
        p = self.p
        name = a.get("name", "").lower().strip()
        prop = a.get("property", "").lower().strip()
        content = a.get("content", "")
        if a.get("charset"):
            p.charset = a["charset"][:40]
        he = a.get("http-equiv", "").lower()
        if he == "content-language" and not p.lang:
            p.lang = _clean(content, 35)
        elif he == "refresh":
            p.meta_refresh = content[:500]
        elif he == "content-type" and "charset=" in content.lower():
            p.charset = content.lower().split("charset=", 1)[1].strip()[:40]
        if name == "description" and not p.meta_description:
            p.meta_description = _clean(content, 2000)
        elif name == "keywords":
            p.meta_keywords = _clean(content, 1000)
        elif name == "viewport":
            p.viewport = _clean(content, 300)
        elif name in ("robots", self.ua_token) and self.ua_token:
            self.robots_values.append(content)
            p.meta_robots = _clean(", ".join(self.robots_values), 500)
        elif name == "robots":
            self.robots_values.append(content)
            p.meta_robots = _clean(", ".join(self.robots_values), 500)
        for key, target in (("og:", p.opengraph), ("twitter:", p.twitter)):
            k = prop if prop.startswith(key) else (name if name.startswith(key) else "")
            if k and len(target) < 100:
                v = _clean(content, 2000)
                if k in target:
                    prev = target[k]
                    target[k] = (prev if isinstance(prev, list) else [prev]) + [v]
                else:
                    target[k] = v

    def _link_tag(self, a: dict[str, str]) -> None:
        p = self.p
        rel = set(a.get("rel", "").lower().split())
        href = a.get("href", "")[:4096]
        if not href:
            return
        if "canonical" in rel and not p.canonical:
            p.canonical = href
            p.links.append(Link(href, "canonical"))
        if "alternate" in rel and a.get("hreflang") and len(p.hreflang) < 300:
            p.hreflang.append({"hreflang": a["hreflang"][:35], "href": href})
            p.links.append(Link(href, "hreflang"))
        if "stylesheet" in rel and len(p.styles) < MAX_ITEMS:
            p.styles.append(href)
            p.links.append(Link(href, "css"))

    # ------------------------------------------------------- structured --
    def _structured_start(self, t: str, a: dict[str, str], fr: _Frame) -> None:
        # Microdata
        if "itemscope" in a and len(self.p.microdata) + len(self.md_stack) < MAX_STRUCT_ITEMS:
            item = _Item("microdata", a.get("itemtype", "").split()[:5], a.get("itemid", "")[:500])
            props = a.get("itemprop", "").split()[:5]
            if props and self.md_stack:
                for n in props:
                    self.md_stack[-1].add(n, item)
            elif not self.md_stack:
                self.p.microdata.append(item)        # type: ignore[arg-type]
            self.md_stack.append(item)
            fr.md_item = item
        elif "itemprop" in a and self.md_stack:
            names = a["itemprop"].split()[:5]
            val = _attr_value(t, a)
            if val is not None:
                for n in names:
                    self.md_stack[-1].add(n, val)
            else:
                fr.md_prop = names
                fr.text = fr.text if fr.text is not None else []
        # RDFa Lite
        if a.get("vocab"):
            self.rdfa_vocab = a["vocab"][:300]
        if "typeof" in a and len(self.p.rdfa) + len(self.rdfa_stack) < MAX_STRUCT_ITEMS:
            types = [self._rdfa_term(x) for x in a["typeof"].split()[:5]]
            item = _Item("rdfa", types, a.get("resource", "")[:500])
            props = a.get("property", "").split()[:5]
            if props and self.rdfa_stack:
                for n in props:
                    self.rdfa_stack[-1].add(n, item)
            elif not self.rdfa_stack:
                self.p.rdfa.append(item)              # type: ignore[arg-type]
            self.rdfa_stack.append(item)
            fr.rdfa_item = item
        elif "property" in a and self.rdfa_stack and not (t == "meta" and ":" in a["property"]):
            names = a["property"].split()[:5]
            val = a.get("content") if "content" in a else (a.get("resource") or a.get("href") or a.get("src"))
            if val is not None:
                for n in names:
                    self.rdfa_stack[-1].add(n, val[:2000])
            else:
                fr.rdfa_prop = names
                fr.text = fr.text if fr.text is not None else []

    def _rdfa_term(self, term: str) -> str:
        if "://" in term or ":" in term or not self.rdfa_vocab:
            return term[:300]
        return (self.rdfa_vocab.rstrip("/") + "/" + term)[:300]

    def _structured_end(self, fr: _Frame, txt: str) -> None:
        if fr.md_prop and self.md_stack:
            for n in fr.md_prop:
                self.md_stack[-1].add(n, txt[:2000])
        if fr.md_item is not None and self.md_stack and self.md_stack[-1] is fr.md_item:
            self.md_stack.pop()
        if fr.rdfa_prop and self.rdfa_stack:
            for n in fr.rdfa_prop:
                self.rdfa_stack[-1].add(n, txt[:2000])
        if fr.rdfa_item is not None and self.rdfa_stack and self.rdfa_stack[-1] is fr.rdfa_item:
            self.rdfa_stack.pop()

    def _finish_jsonld(self) -> None:
        raw = "".join(self.cur_jsonld or [])
        self.cur_jsonld = None
        if len(self.p.jsonld) >= MAX_JSONLD_BLOCKS:
            return
        if self.cur_jsonld_len >= MAX_JSONLD_CHARS:
            self.p.jsonld_errors.append(f"JSON-LD block larger than {MAX_JSONLD_CHARS} characters (ignored)")
            return
        raw = raw.strip()
        if raw.startswith("<!--"):
            raw = raw[4:]
        if raw.endswith("-->"):
            raw = raw[:-3]
        if not raw.strip():
            return
        try:
            if _json_depth(raw) > 64:
                raise ValueError("nesting deeper than 64 levels")
            self.p.jsonld.append(json.loads(raw))
        except (ValueError, RecursionError) as e:
            self.p.jsonld_errors.append(f"invalid JSON-LD: {str(e)[:200]}")

    # ------------------------------------------------------------ finish --
    def finish(self) -> PageExtract:
        while self.stack:
            self._pop()
        p = self.p
        p.title = _clean(p.title, 1000)
        p.microdata = [i.to_dict() for i in p.microdata]       # type: ignore[union-attr]
        p.rdfa = [i.to_dict() for i in p.rdfa]                 # type: ignore[union-attr]
        p.text = _norm_lines("".join(self.all_text))
        main = _norm_lines("".join(self.main_text))
        content = _norm_lines("".join(self.content_text))
        # prefer <main>/<article>; otherwise visible text minus navigation/header/footer boilerplate
        p.main_text = main if len(main.split()) >= 30 or (main and len(main) >= 0.5 * len(content)) else (
            content or p.text)
        p.word_count = len(re.findall(r"\w+", p.main_text))
        return p


def _attr_value(tag: str, a: dict[str, str]) -> str | None:
    """Microdata property value taken from an attribute (HTML spec §5.4)."""
    if tag == "meta":
        return a.get("content", "")[:2000]
    if tag in ("a", "area", "link"):
        return a.get("href", "")[:2048]
    if tag in ("img", "audio", "video", "source", "iframe", "embed", "track"):
        return a.get("src", "")[:2048]
    if tag == "object":
        return a.get("data", "")[:2048]
    if tag == "time" and "datetime" in a:
        return a["datetime"][:100]
    if tag in ("data", "meter") and "value" in a:
        return a["value"][:500]
    if "content" in a:
        return a["content"][:2000]
    return None


def _json_depth(s: str) -> int:
    """Maximum bracket nesting outside strings (cheap pre-check before json.loads)."""
    depth = best = 0
    in_str = esc = False
    for ch in s:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > best:
                best = depth
                if best > 64:
                    return best
        elif ch in "]}":
            depth -= 1
    return best


def _norm_lines(s: str) -> str:
    lines = (re.sub(r"[ \t\r\f\v\u00a0]+", " ", ln).strip() for ln in s.split("\n"))
    return "\n".join(ln for ln in lines if ln)


def extract_page(html: str, ua_token: str = "") -> PageExtract:
    """Parse ``html`` (truncated to :data:`MAX_HTML_CHARS`)."""
    ex = _Extractor(ua_token)
    try:
        ex.feed(html[:MAX_HTML_CHARS])
        ex.close()
    except (AssertionError, ValueError, RecursionError):     # malformed markup: keep what we have
        pass
    return ex.finish()

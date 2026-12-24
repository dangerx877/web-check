"""Helpers shared by research connectors: dates, names, safe XML, a tiny HTML DOM with a CSS-selector
subset, JSON-LD extraction and robots.txt checks. Everything treats input as hostile (size caps, no
regex backtracking hazards, no entity expansion)."""

from __future__ import annotations

import datetime as _dt
import json
import re
import unicodedata
import urllib.parse
import urllib.robotparser
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from .._vendor.cpython_html import HTMLParser  # fixed tokenizer on every Python, see _vendor/cpython_html
from typing import Any, Iterable, Iterator

MAX_HTML_CHARS = 3_000_000
MAX_NODES = 200_000

# ----------------------------------------------------------------------------- text / names --

_PUNCT_RE = re.compile(r"[^\w\s&]+", re.UNICODE)
_WS_RE = re.compile(r"\s+")


def clean(s: Any, limit: int = 2000) -> str:
    if s is None:
        return ""
    return _WS_RE.sub(" ", str(s)).strip()[:limit]


def norm_name(s: Any) -> str:
    """Case/diacritics/punctuation-insensitive key (``"Café  Müller GmbH."`` → ``"cafe muller gmbh"``)."""
    s = unicodedata.normalize("NFKD", clean(s, 1000))
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    s = _PUNCT_RE.sub(" ", s.casefold())
    return _WS_RE.sub(" ", s).strip()


def title_case_registry(name: str) -> str:
    """Registries often publish names in upper case; keep as published but collapse whitespace."""
    return clean(name, 500)


# ----------------------------------------------------------------------------------- dates --

_DATE_RE = re.compile(r"^(\d{4})(?:-(\d{1,2})(?:-(\d{1,2}))?)?")


def iso_date(value: Any) -> str:
    """Normalise many date shapes to ``YYYY[-MM[-DD]]`` ('' if unknown)."""
    if value is None or value == "":
        return ""
    if isinstance(value, _dt.datetime):
        return value.date().isoformat()
    if isinstance(value, _dt.date):
        return value.isoformat()
    if isinstance(value, (int, float)) and 1000 <= value <= 9999:
        return f"{int(value):04d}"
    if isinstance(value, dict):          # ORCID {"year": {"value": "2001"}, "month": …}
        y = (value.get("year") or {}).get("value") if isinstance(value.get("year"), dict) else value.get("year")
        m = (value.get("month") or {}).get("value") if isinstance(value.get("month"), dict) else value.get("month")
        d = (value.get("day") or {}).get("value") if isinstance(value.get("day"), dict) else value.get("day")
        parts = [p for p in (y, m, d) if p]
        return iso_date("-".join(str(p) for p in parts)) if y else ""
    if isinstance(value, (list, tuple)):  # Crossref date-parts [[2004, 1, 5]]
        parts = value[0] if value and isinstance(value[0], (list, tuple)) else value
        parts = [int(p) for p in parts if isinstance(p, (int, float, str)) and str(p).isdigit()]
        if not parts:
            return ""
        return "-".join([f"{parts[0]:04d}", *[f"{p:02d}" for p in parts[1:3]]])
    s = str(value).strip()
    if s.startswith("+") or s.startswith("-"):   # Wikidata "+1976-04-01T00:00:00Z"
        s = s[1:]
    m = _DATE_RE.match(s)
    if not m:
        return ""
    y, mo, d = m.group(1), m.group(2), m.group(3)
    out = y
    if mo and mo not in ("0", "00"):
        out += f"-{int(mo):02d}"
        if d and d not in ("0", "00"):
            out += f"-{int(d):02d}"
    return out


def epoch_ms_to_date(v: Any) -> str:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return ""
    if n > 10 ** 11:
        n //= 1000
    return _dt.datetime.fromtimestamp(n, _dt.timezone.utc).date().isoformat()


def to_float(v: Any) -> float | None:
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f == f else None   # NaN


def valid_coords(lat: Any, lon: Any) -> tuple[float, float] | None:
    la, lo = to_float(lat), to_float(lon)
    if la is None or lo is None or not (-90 <= la <= 90) or not (-180 <= lo <= 180):
        return None
    return la, lo


# ------------------------------------------------------------------------------------- XML --

class UnsafeXml(ValueError):
    pass


def safe_xml(data: bytes | str, limit: int = 5_000_000) -> ET.Element:
    """Parse XML refusing DTDs/entities (no XXE / billion laughs) and oversize input."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > limit:
        raise UnsafeXml("XML document too large")
    upper = data.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise UnsafeXml("XML with DTD/entities is refused")
    # Size capped and DOCTYPE/ENTITY declarations rejected above, so no entity expansion/XXE is possible.
    return ET.fromstring(data)  # nosec B314


def xml_text(el: ET.Element | None, path: str) -> str:
    if el is None:
        return ""
    found = el.find(path)
    if found is None:
        return ""
    # SEC ownership XML wraps many values as <x><value>…</value></x>
    v = found.find("value")
    return clean((v.text if v is not None else found.text) or "")


# ------------------------------------------------------------------------------------ HTML --

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
        "track", "wbr"}


@dataclass
class Node:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list["Node | str"] = field(default_factory=list)
    parent: "Node | None" = None

    def text(self, limit: int = 20000) -> str:
        out: list[str] = []
        n = 0

        def walk(node: "Node") -> None:
            nonlocal n
            for c in node.children:
                if n > limit:
                    return
                if isinstance(c, str):
                    out.append(c)
                    n += len(c)
                elif c.tag not in ("script", "style", "template"):
                    walk(c)
        walk(self)
        return clean(" ".join(out), limit)

    def iter(self) -> Iterator["Node"]:
        stack: list[Node] = [self]
        while stack:
            node = stack.pop()
            yield node
            stack.extend(reversed([c for c in node.children if isinstance(c, Node)]))

    @property
    def classes(self) -> set[str]:
        return set((self.attrs.get("class") or "").split())


class _DomBuilder(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = Node("#document")
        self.cur = self.root
        self.count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.count += 1
        if self.count > MAX_NODES:
            return
        node = Node(tag.lower(), {k.lower(): (v or "") for k, v in attrs}, [], self.cur)
        self.cur.children.append(node)
        if tag.lower() not in VOID:
            self.cur = node

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.count += 1
        if self.count <= MAX_NODES:
            self.cur.children.append(Node(tag.lower(), {k.lower(): (v or "") for k, v in attrs}, [], self.cur))

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        n: Node | None = self.cur
        while n is not None and n.tag != tag:
            n = n.parent
        if n is not None and n.parent is not None:
            self.cur = n.parent

    def handle_data(self, data: str) -> None:
        if self.count <= MAX_NODES and data:
            self.cur.children.append(data)


def parse_html(html: str) -> Node:
    b = _DomBuilder()
    b.feed(html[:MAX_HTML_CHARS])
    b.close()
    return b.root


# Supported selector subset: tag, *, .class, #id, [attr], [attr=value], [attr~=v], [attr^=v], [attr$=v],
# [attr*=v], compound (div.card[data-x]), descendant (space) and child (>) combinators, groups (a, b).
_SIMPLE_RE = re.compile(r"""\s*(>)?\s*([A-Za-z][A-Za-z0-9-]*|\*)?((?:[.#][A-Za-z0-9_-]+|\[[^\]]{1,200}\])*)""")
_PART_RE = re.compile(r"""([.#])([A-Za-z0-9_-]+)|\[\s*([A-Za-z_:][-A-Za-z0-9_:.]*)\s*(?:([~^$*]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]*))\s*)?\]""")


class SelectorError(ValueError):
    pass


@dataclass
class _Compound:
    combinator: str        # " " or ">"
    tag: str | None
    ids: list[str]
    classes: list[str]
    attrs: list[tuple[str, str | None, str]]   # (name, op, value)

    def matches(self, n: Node) -> bool:
        if self.tag and self.tag != "*" and n.tag != self.tag:
            return False
        if any(n.attrs.get("id") != i for i in self.ids):
            return False
        if self.classes and not set(self.classes) <= n.classes:
            return False
        for name, op, val in self.attrs:
            if name not in n.attrs:
                return False
            have = n.attrs[name]
            if op is None:
                continue
            if op == "=" and have != val:
                return False
            if op == "~=" and val not in have.split():
                return False
            if op == "^=" and not have.startswith(val):
                return False
            if op == "$=" and not have.endswith(val):
                return False
            if op == "*=" and val not in have:
                return False
        return True


def compile_selector(selector: str) -> list[list[_Compound]]:
    if not selector or len(selector) > 500:
        raise SelectorError("selector must be 1-500 characters")
    groups: list[list[_Compound]] = []
    for group in selector.split(","):
        group = group.strip()
        if not group:
            raise SelectorError(f"empty selector group in {selector!r}")
        comps: list[_Compound] = []
        pos = 0
        while pos < len(group):
            m = _SIMPLE_RE.match(group, pos)
            if not m or m.end() == pos:
                raise SelectorError(f"unsupported selector syntax at {group[pos:pos + 20]!r}")
            comb, tag, rest = m.group(1) or " ", m.group(2), m.group(3) or ""
            if not tag and not rest:
                raise SelectorError(f"unsupported selector syntax at {group[pos:pos + 20]!r}")
            ids, classes, attrs = [], [], []
            consumed = 0
            for pm in _PART_RE.finditer(rest):
                if pm.start() != consumed:
                    raise SelectorError(f"bad selector part {rest!r}")
                consumed = pm.end()
                if pm.group(1) == "#":
                    ids.append(pm.group(2))
                elif pm.group(1) == ".":
                    classes.append(pm.group(2))
                else:
                    val = next((g for g in (pm.group(5), pm.group(6), pm.group(7)) if g is not None), "")
                    attrs.append((pm.group(3).lower(), pm.group(4), val))
            if consumed != len(rest):
                raise SelectorError(f"bad selector part {rest!r}")
            comps.append(_Compound(comb if comps else " ", tag.lower() if tag else None, ids, classes, attrs))
            pos = m.end()
            if len(comps) > 20:
                raise SelectorError("selector too deep")
        groups.append(comps)
    return groups


def _match_chain(n: Node, comps: list[_Compound]) -> bool:
    if not comps[-1].matches(n):
        return False
    i = len(comps) - 2
    cur = n
    while i >= 0:
        comb = comps[i + 1].combinator
        if comb == ">":
            cur = cur.parent  # type: ignore[assignment]
            if cur is None or not comps[i].matches(cur):
                return False
        else:
            cur = cur.parent  # type: ignore[assignment]
            while cur is not None and not comps[i].matches(cur):
                cur = cur.parent  # type: ignore[assignment]
            if cur is None:
                return False
        i -= 1
    return True


def select(root: Node, selector: str | list[list[_Compound]]) -> list[Node]:
    groups = compile_selector(selector) if isinstance(selector, str) else selector
    out: list[Node] = []
    for n in root.iter():
        if n is root:
            continue
        if any(_match_chain(n, g) for g in groups):
            out.append(n)
    return out


def select_value(node: Node, spec: str) -> str:
    """``spec`` is ``"selector"`` (text) or ``"selector@attr"`` / ``"@attr"`` (attribute of the node)."""
    sel, _, attr = spec.partition("@")
    targets = [node] if not sel.strip() else select(node, sel.strip())
    for t in targets:
        v = t.attrs.get(attr.strip().lower(), "") if attr else t.text()
        v = clean(v)
        if v:
            return v
    return ""


# --------------------------------------------------------------------------------- JSON-LD --

def jsonld_blocks(root: Node, limit: int = 50) -> list[Any]:
    out: list[Any] = []
    for n in root.iter():
        if n.tag == "script" and "ld+json" in (n.attrs.get("type") or "").lower():
            raw = "".join(c for c in n.children if isinstance(c, str)).strip()
            if not raw or len(raw) > 1_000_000:
                continue
            try:
                out.append(json.loads(raw))
            except ValueError:
                continue
            if len(out) >= limit:
                break
    return out


def iter_jsonld_items(data: Any, depth: int = 0) -> Iterator[dict]:
    if depth > 6:
        return
    if isinstance(data, list):
        for x in data[:500]:
            yield from iter_jsonld_items(x, depth + 1)
    elif isinstance(data, dict):
        if "@graph" in data:
            yield from iter_jsonld_items(data["@graph"], depth + 1)
        if "@type" in data:
            yield data


def jsonld_types(item: dict) -> set[str]:
    t = item.get("@type")
    vals = t if isinstance(t, list) else [t]
    return {str(v).rsplit("/", 1)[-1] for v in vals if v}


# -------------------------------------------------------------------------------- robots --

def robots_allows(robots_txt: str, user_agent: str, url: str) -> bool:
    rp = urllib.robotparser.RobotFileParser()
    rp.parse(robots_txt.splitlines()[:5000])
    return rp.can_fetch(user_agent, url)


def robots_url(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((p.scheme, p.netloc, "/robots.txt", "", ""))


def host_of(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def safe_http_url(url: Any) -> str:
    s = clean(url, 2048)
    p = urllib.parse.urlsplit(s)
    if p.scheme in ("http", "https") and p.hostname:
        return s
    return ""


def first(seq: Iterable[Any], default: Any = None) -> Any:
    for x in seq:
        return x
    return default

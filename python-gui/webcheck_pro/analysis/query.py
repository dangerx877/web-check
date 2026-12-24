"""Advanced query language for the analysis layer (a superset of :mod:`webcheck_pro.platform.search`).

Grammar (precedence: ``NOT`` > implicit/explicit ``AND`` > ``OR``)::

    query    := or_expr
    or_expr  := and_expr (("OR" | "||") and_expr)*
    and_expr := unary (("AND" | "&&")? unary)*
    unary    := ("NOT" | "-" | "+") unary | primary
    primary  := "(" or_expr ")" | field ":" "(" or_expr ")" | leaf

Leaves: ``word``, ``prefix*``, ``word~`` / ``word~2`` (fuzzy), ``"exact phrase"``, ``"a b"~5``
(proximity: all words within 5 positions), ``field:value``, ``field:"phrase"``, ranges
``field:[a TO b]`` / ``field:{a TO b}`` (``*`` = open end, mixed brackets allowed), comparisons
``field:>0.5`` ``field:>=2024-01-01`` ``field:<now-30d`` ``field:!=x``, geo filters
``near:"lat,lon,10km"`` ``bbox:"min_lat,min_lon,max_lat,max_lon"`` ``country:DE`` ``state:"New York"``
``city:Berlin``, quality filters ``verified:true`` ``confidence:>0.7`` ``source:gleif``, and directives
``sort:-date`` / ``sort:confidence`` / ``sort:name:asc`` (top level only, removed from the AST).

The result is an AST made of the platform node classes (:class:`Term`, :class:`Phrase`, :class:`Fuzzy`,
:class:`And`, :class:`Or`, :class:`Not`, :class:`MatchAll`) plus the analysis-only nodes defined here
(:class:`Proximity`, :class:`Range`, :class:`Compare`, :class:`GeoNear`, :class:`GeoBox`,
:class:`GeoPlace`, :class:`VerifiedFilter`). :func:`to_platform_ast` turns any AST into one the
platform full-text index understands (a *superset* relaxation); the remaining predicates are checked
by :mod:`.evaluate`.
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterable

from webcheck_pro.platform.search import (MAX_QUERY_LENGTH, And, Fuzzy, MatchAll, Node, Not, Or, Phrase,
                                          QueryParseError, Term)

MAX_TERMS = 200
MAX_DEPTH = 32
MAX_PROXIMITY = 100
MAX_FUZZY_DISTANCE = 2
_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,63}")
_WORDCHARS = re.compile(r"\w", re.UNICODE)
TEXT_FIELDS = {"title", "body"}
FIELD_ALIASES = {"text": None, "all": None, "content": "body", "province": "state", "region": "state",
                 "conf": "confidence", "src": "source"}
GEO_PLACE_FIELDS = {"country", "state", "city"}
DIRECTIVES = {"sort"}
SORT_KEYS_BUILTIN = {"relevance", "score", "confidence", "date", "updated", "name", "title", "distance"}


class QueryError(QueryParseError):
    """Parse error with position, the offending text and a hint for the user."""

    def __init__(self, message: str, position: int | None = None, *, query: str = "", hint: str = ""):
        self.message = message
        self.hint = hint
        self.query = query
        super().__init__(message, position)

    def context(self) -> str:
        """The query with a caret under the error position (for CLI/GUI display)."""
        if self.position is None or not self.query:
            return self.query
        return f"{self.query}\n{' ' * self.position}^"

    def to_dict(self) -> dict[str, Any]:
        return {"message": self.message, "position": self.position, "hint": self.hint, "context": self.context()}


# ===================================================================== AST ==
@dataclass(frozen=True)
class Proximity(Node):
    """``"a b c"~N``: all words occur within a window of N intervening positions."""
    words: tuple[str, ...]
    distance: int = 5
    field: str | None = None


@dataclass(frozen=True)
class Range(Node):
    field: str
    low: str | None
    high: str | None
    include_low: bool = True
    include_high: bool = True


@dataclass(frozen=True)
class Compare(Node):
    field: str
    op: str            # > >= < <= = !=
    value: str


@dataclass(frozen=True)
class GeoNear(Node):
    lat: float
    lon: float
    radius_km: float


@dataclass(frozen=True)
class GeoBox(Node):
    min_lat: float
    min_lon: float
    max_lat: float
    max_lon: float


@dataclass(frozen=True)
class GeoPlace(Node):
    """``country:`` / ``state:`` / ``city:`` – ``code`` is the normalised ISO code (country alpha-2,
    ISO 3166-2 subdivision) or folded city name; ``raw`` is what the user typed."""
    kind: str
    code: str
    raw: str


@dataclass(frozen=True)
class VerifiedFilter(Node):
    value: bool = True


POST_NODES = (Proximity, Range, Compare, GeoNear, GeoBox, GeoPlace, VerifiedFilter)
TEXT_LEAVES = (Term, Phrase, Fuzzy, Proximity)


@dataclass(frozen=True)
class SortKey:
    key: str
    descending: bool = True

    def __str__(self) -> str:
        return ("-" if self.descending else "") + self.key


@dataclass
class ParsedQuery:
    query: str
    ast: Node
    sort: list[SortKey] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def normalized(self) -> str:
        return normalize_query(self.ast, self.sort)

    @property
    def has_post_filters(self) -> bool:
        return any(isinstance(n, POST_NODES) for n in walk(self.ast))


# ============================================================ tree helpers ==
def walk(node: Node) -> Iterable[Node]:
    yield node
    if isinstance(node, (And, Or)):
        for c in node.children:
            yield from walk(c)
    elif isinstance(node, Not):
        yield from walk(node.child)


def transform(node: Node, fn: Callable[[Node], Node]) -> Node:
    if isinstance(node, And):
        node = And(tuple(transform(c, fn) for c in node.children))
    elif isinstance(node, Or):
        node = Or(tuple(transform(c, fn) for c in node.children))
    elif isinstance(node, Not):
        node = Not(transform(node.child, fn))
    return fn(node)


def flatten(cls: type, parts: list[Node]) -> Node:
    out: list[Node] = []
    for p in parts:
        if isinstance(p, cls):
            out.extend(p.children)          # type: ignore[attr-defined]
        elif isinstance(p, MatchAll) and cls is And:
            continue
        else:
            out.append(p)
    if cls is Or and any(isinstance(p, MatchAll) for p in out):
        return MatchAll()
    if not out:
        return MatchAll()
    return out[0] if len(out) == 1 else cls(tuple(out))


def contains_post(node: Node) -> bool:
    return any(isinstance(n, POST_NODES) for n in walk(node))


def to_platform_ast(node: Node) -> Node:
    """Relax an analysis AST into one the platform index can compile. The relaxation only ever
    *widens* the match set: post-filter predicates become ``MatchAll`` (dropped from ``AND``,
    absorbing in ``OR``), a ``NOT`` over a post-filter becomes ``MatchAll``, and proximity becomes the
    conjunction of its words. Exact semantics are restored by :func:`.evaluate.matches`."""
    if isinstance(node, Proximity):
        return flatten(And, [Term(w, node.field) for w in node.words])
    if isinstance(node, POST_NODES):
        return MatchAll()
    if isinstance(node, Not):
        if contains_post(node.child):
            return MatchAll()
        inner = to_platform_ast(node.child)
        return MatchAll() if isinstance(inner, MatchAll) else Not(inner)
    if isinstance(node, And):
        return flatten(And, [to_platform_ast(c) for c in node.children])
    if isinstance(node, Or):
        return flatten(Or, [to_platform_ast(c) for c in node.children])
    return node


def conjunctive_text_leaves(node: Node) -> set[int]:
    """``id()`` of text leaves reachable from the root through ``AND`` only (no ``OR``/``NOT``): the
    full-text engine has already enforced those, so the Python evaluator can trust them."""
    out: set[int] = set()

    def visit(n: Node) -> None:
        if isinstance(n, And):
            for c in n.children:
                visit(c)
        elif isinstance(n, (Term, Phrase, Fuzzy)):
            out.add(id(n))
    visit(node)
    return out


# ============================================================== formatting ==
def _q(t: str) -> str:
    return '"' + t.replace('"', " ") + '"'


def format_query(node: Node) -> str:
    """Render an AST back to query syntax."""
    if isinstance(node, Term):
        v = (_q(node.text) if re.search(r'[\s():"\[\]{}]', node.text) else node.text) + ("*" if node.prefix else "")
        return f"{node.field}:{v}" if node.field else v
    if isinstance(node, Phrase):
        return f"{node.field}:{_q(node.text)}" if node.field else _q(node.text)
    if isinstance(node, Fuzzy):
        v = f"{node.text}~{node.distance}"
        return f"{node.field}:{v}" if node.field else v
    if isinstance(node, Proximity):
        v = f"{_q(' '.join(node.words))}~{node.distance}"
        return f"{node.field}:{v}" if node.field else v
    if isinstance(node, Range):
        lo = "[" if node.include_low else "{"
        hi = "]" if node.include_high else "}"
        return f"{node.field}:{lo}{node.low or '*'} TO {node.high or '*'}{hi}"
    if isinstance(node, Compare):
        op = "" if node.op == "=" else node.op
        val = _q(node.value) if re.search(r'[\s()"]', node.value) else node.value
        return f"{node.field}:{op}{val}"
    if isinstance(node, GeoNear):
        return f'near:"{node.lat:g},{node.lon:g},{node.radius_km:g}km"'
    if isinstance(node, GeoBox):
        return f'bbox:"{node.min_lat:g},{node.min_lon:g},{node.max_lat:g},{node.max_lon:g}"'
    if isinstance(node, GeoPlace):
        return f"{node.kind}:{_q(node.code) if ' ' in node.code else node.code}"
    if isinstance(node, VerifiedFilter):
        return f"verified:{'true' if node.value else 'false'}"
    if isinstance(node, And):
        return "(" + " AND ".join(format_query(c) for c in node.children) + ")"
    if isinstance(node, Or):
        return "(" + " OR ".join(format_query(c) for c in node.children) + ")"
    if isinstance(node, Not):
        return "NOT " + format_query(node.child)
    return "*"


def canonical(node: Node) -> Node:
    """Order-independent canonical form: flattened, de-duplicated, children sorted, double negation
    removed, lower-cased terms (the full-text engines are case-insensitive)."""
    def fn(n: Node) -> Node:
        if isinstance(n, (Term, Phrase, Fuzzy)):
            return replace(n, text=n.text.lower())
        if isinstance(n, Proximity):
            return replace(n, words=tuple(w.lower() for w in n.words))
        if isinstance(n, Not) and isinstance(n.child, Not):
            return n.child.child
        if isinstance(n, (And, Or)):
            flat = flatten(type(n), list(n.children))
            if not isinstance(flat, (And, Or)):
                return flat
            uniq = {format_query(c): c for c in flat.children}
            kids = [uniq[k] for k in sorted(uniq)]
            return kids[0] if len(kids) == 1 else type(n)(tuple(kids))
        return n
    return transform(node, fn)


def normalize_query(node: Node, sort: list[SortKey] | None = None) -> str:
    s = format_query(canonical(node))
    if s.startswith("(") and s.endswith(")") and _balanced_outer(s):
        s = s[1:-1]
    if sort:
        s = (s + " " if s != "*" else "") + " ".join(f"sort:{k}" for k in sort)
    return s


def _balanced_outer(s: str) -> bool:
    depth = 0
    in_q = False
    for i, ch in enumerate(s):
        if ch == '"':
            in_q = not in_q
        elif not in_q and ch == "(":
            depth += 1
        elif not in_q and ch == ")":
            depth -= 1
            if depth == 0 and i != len(s) - 1:
                return False
    return True


# =================================================================== lexer ==
@dataclass
class _Tok:
    kind: str           # WORD PHRASE LP RP AND OR NOT REQ FIELDGROUP RANGE CMP
    value: Any
    pos: int
    field: str | None = None
    extra: Any = None


_RANGE_RE = re.compile(r"""([\[{])\s*("[^"]*"|[^\s\]}]+)\s+TO\s+("[^"]*"|[^\s\]}]+)\s*([\]}])""")
_OPS = (">=", "<=", "!=", ">", "<", "=")


class _Lexer:
    def __init__(self, q: str):
        self.q = q
        self.n = len(q)
        self.toks: list[_Tok] = []

    def err(self, msg: str, pos: int, hint: str = "") -> QueryError:
        return QueryError(msg, pos, query=self.q, hint=hint)

    def read_phrase(self, i: int) -> tuple[str, int]:
        j = self.q.find('"', i + 1)
        if j < 0:
            raise self.err("unterminated phrase", i, 'close the phrase with a double quote (")')
        return self.q[i + 1:j], j + 1

    def read_word(self, i: int) -> tuple[str, int]:
        j = i
        while j < self.n and not self.q[j].isspace() and self.q[j] not in '()"':
            j += 1
        return self.q[i:j], j

    def read_tilde(self, i: int) -> tuple[int | None, int]:
        """Optional ``~N`` right after a phrase."""
        if i < self.n and self.q[i] == "~":
            m = re.match(r"~(\d{0,3})", self.q[i:])
            assert m
            return int(m.group(1) or 5), i + m.end()
        return None, i

    def run(self) -> list[_Tok]:
        q, n = self.q, self.n
        i = 0
        while i < n:
            c = q[i]
            if c.isspace():
                i += 1
                continue
            if c == "(":
                self.toks.append(_Tok("LP", c, i)); i += 1; continue
            if c == ")":
                self.toks.append(_Tok("RP", c, i)); i += 1; continue
            boundary = i == 0 or q[i - 1].isspace() or q[i - 1] == "("
            if c in "-!" and boundary and i + 1 < n and not q[i + 1].isspace() and q[i + 1] not in ")":
                self.toks.append(_Tok("NOT", c, i)); i += 1; continue
            if c == "+" and boundary and i + 1 < n and not q[i + 1].isspace() and q[i + 1] not in ")":
                self.toks.append(_Tok("REQ", c, i)); i += 1; continue
            if c == '"':
                text, j = self.read_phrase(i)
                prox, j = self.read_tilde(j)
                self.toks.append(_Tok("PHRASE", text, i, None, prox)); i = j; continue
            m = _FIELD_RE.match(q, i)
            if m and m.end() < n and q[m.end()] == ":" and not q[m.end() + 1:m.end() + 3] == "//":
                i = self.field_value(m.group(), i, m.end() + 1)
                continue
            word, j = self.read_word(i)
            if word in ("AND", "&&"):
                self.toks.append(_Tok("AND", word, i))
            elif word in ("OR", "||"):
                self.toks.append(_Tok("OR", word, i))
            elif word == "NOT":
                self.toks.append(_Tok("NOT", word, i))
            else:
                self.toks.append(_Tok("WORD", word, i))
            i = j
        return self.toks

    def field_value(self, fname: str, start: int, i: int) -> int:
        q, n = self.q, self.n
        fname = fname.lower()
        if i >= n or q[i].isspace():
            raise self.err(f"missing value after '{fname}:'", i, f'e.g. {fname}:value or {fname}:"two words"')
        c = q[i]
        if c == '"':
            text, j = self.read_phrase(i)
            prox, j = self.read_tilde(j)
            self.toks.append(_Tok("PHRASE", text, start, fname, prox))
            return j
        if c == "(":
            self.toks.append(_Tok("FIELDGROUP", fname, start))
            return i
        if c in "[{":
            m = _RANGE_RE.match(q, i)
            if not m:
                raise self.err(f"malformed range for '{fname}'", i, "use field:[low TO high] (use * for an open end)")
            lo, hi = (v.strip('"') for v in (m.group(2), m.group(3)))
            self.toks.append(_Tok("RANGE", (None if lo == "*" else lo, None if hi == "*" else hi), start, fname,
                                  (m.group(1) == "[", m.group(4) == "]")))
            return m.end()
        for op in _OPS:
            if q.startswith(op, i):
                j = i + len(op)
                if j >= n or q[j].isspace():
                    raise self.err(f"missing value after '{fname}:{op}'", j)
                if q[j] == '"':
                    val, j = self.read_phrase(j)
                else:
                    val, j = self.read_word(j)
                if not val:
                    raise self.err(f"missing value after '{fname}:{op}'", j)
                self.toks.append(_Tok("CMP", val, start, fname, op))
                return j
        word, j = self.read_word(i)
        self.toks.append(_Tok("WORD", word, start, fname))
        return j


# ================================================================== parser ==
class _Parser:
    def __init__(self, q: str, toks: list[_Tok], *, max_terms: int, max_depth: int):
        self.q = q
        self.toks = toks
        self.i = 0
        self.terms = 0
        self.depth = 0
        self.max_terms = max_terms
        self.max_depth = max_depth
        self.sort: list[SortKey] = []
        self.warnings: list[str] = []

    def err(self, msg: str, pos: int | None, hint: str = "") -> QueryError:
        return QueryError(msg, pos, query=self.q, hint=hint)

    def peek(self) -> _Tok | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> _Tok:
        t = self.toks[self.i]
        self.i += 1
        return t

    def count(self, t: _Tok) -> None:
        self.terms += 1
        if self.terms > self.max_terms:
            raise self.err(f"query too complex (more than {self.max_terms} terms)", t.pos,
                           "split the search or use saved searches")

    def enter(self, t: _Tok) -> None:
        self.depth += 1
        if self.depth > self.max_depth:
            raise self.err(f"query nested too deeply (more than {self.max_depth} levels)", t.pos)

    def parse(self) -> Node:
        if not self.toks:
            return MatchAll()
        node = self.or_expr()
        t = self.peek()
        if t is not None:
            if t.kind == "RP":
                raise self.err("unbalanced ')'", t.pos, "remove it or add a matching '('")
            raise self.err(f"unexpected {t.value!r}", t.pos)
        return node

    def or_expr(self) -> Node:
        parts = [self.and_expr()]
        while (t := self.peek()) is not None and t.kind == "OR":
            self.take()
            nxt = self.peek()
            if nxt is None or nxt.kind in ("RP", "OR", "AND"):
                raise self.err(f"'{t.value}' needs a term on its right", t.pos)
            parts.append(self.and_expr())
        return flatten(Or, parts)

    def and_expr(self) -> Node:
        t = self.peek()
        if t is not None and t.kind in ("AND", "OR"):
            raise self.err(f"'{t.value}' needs a term on its left", t.pos)
        parts = [self.unary()]
        while (t := self.peek()) is not None and t.kind not in ("OR", "RP"):
            if t.kind == "AND":
                self.take()
                nxt = self.peek()
                if nxt is None or nxt.kind in ("RP", "OR", "AND"):
                    raise self.err(f"'{t.value}' needs a term on its right", t.pos)
            parts.append(self.unary())
        return flatten(And, parts)

    def unary(self) -> Node:
        t = self.peek()
        if t is None:
            raise self.err("unexpected end of query", len(self.q))
        if t.kind == "NOT":
            self.take()
            if self.peek() is None:
                raise self.err(f"'{t.value}' needs a term on its right", t.pos)
            self.enter(t)
            child = self.unary()
            self.depth -= 1
            if isinstance(child, MatchAll):
                raise self.err("cannot negate an empty/match-all expression", t.pos)
            return Not(child)
        if t.kind == "REQ":
            self.take()
            if self.peek() is None:
                raise self.err("'+' needs a term on its right", t.pos)
            return self.unary()
        return self.primary()

    def primary(self) -> Node:
        t = self.take()
        if t.kind == "LP":
            self.enter(t)
            if (r := self.peek()) is not None and r.kind == "RP":
                raise self.err("empty parentheses", t.pos)
            node = self.or_expr()
            r = self.peek()
            if r is None or r.kind != "RP":
                raise self.err("missing closing parenthesis", t.pos, "add ')'")
            self.take()
            self.depth -= 1
            return node
        if t.kind == "FIELDGROUP":
            f = _norm_field(t.value)
            if f in GEO_PLACE_FIELDS | DIRECTIVES | {"near", "bbox", "verified", "confidence"}:
                raise self.err(f"'{t.value}:( … )' groups are not supported for this field", t.pos,
                               f"use ({t.value}:a OR {t.value}:b)")
            group = self.primary()
            return transform(group, lambda nd: _with_field(nd, f))
        if t.kind == "PHRASE":
            self.count(t)
            return self.phrase(t)
        if t.kind == "WORD":
            self.count(t)
            return self.word(t)
        if t.kind == "RANGE":
            self.count(t)
            f = _norm_field(t.field) or ""
            if f in TEXT_FIELDS or f in GEO_PLACE_FIELDS:
                raise self.err(f"ranges are not supported on '{f}'", t.pos)
            lo, hi = t.value
            if lo is None and hi is None:
                return MatchAll()
            for v in (lo, hi):
                if v is not None and coerce_value(v) is None:
                    raise self.err(f"invalid range bound {v!r}", t.pos)
            return Range(f, lo, hi, *t.extra)
        if t.kind == "CMP":
            self.count(t)
            return self.compare(t, _norm_field(t.field) or "", t.extra, t.value)
        if t.kind == "RP":
            raise self.err("unbalanced ')'", t.pos, "remove it or add a matching '('")
        raise self.err(f"unexpected {t.value!r}", t.pos)

    # ----------------------------------------------------------------- leaves
    def phrase(self, t: _Tok) -> Node:
        f = _norm_field(t.field)
        text = " ".join(t.value.split())
        if f is not None and f not in TEXT_FIELDS:
            special = self.special(t, f, text, quoted=True)
            if special is not None:
                return special
        if not _WORDCHARS.search(text):
            return MatchAll()
        if t.extra is not None:
            words = tuple(re.findall(r"\w+", text))
            if t.extra > MAX_PROXIMITY:
                raise self.err(f"proximity distance must be at most {MAX_PROXIMITY}", t.pos)
            if len(words) >= 2:
                return Proximity(words, int(t.extra), f)
        return Phrase(text, f)

    def word(self, t: _Tok) -> Node:
        f = _norm_field(t.field)
        w = t.value
        if f is not None and f not in TEXT_FIELDS:
            special = self.special(t, f, w, quoted=False)
            if special is not None:
                return special
        m = re.fullmatch(r"(.+?)~(\d*)", w)
        if m and _WORDCHARS.search(m.group(1)):
            dist = int(m.group(2) or 1)
            if dist > MAX_FUZZY_DISTANCE:
                self.warnings.append(f"fuzzy distance {dist} for {m.group(1)!r} capped at {MAX_FUZZY_DISTANCE}")
                dist = MAX_FUZZY_DISTANCE
            return Fuzzy(m.group(1), max(1, dist), f)
        if "~" in w and not re.search(r"\w", w.replace("~", "")):
            raise self.err(f"'~' needs a word before it", t.pos)
        prefix = w.endswith("*")
        core = w.rstrip("*")
        if "*" in core:
            raise self.err("wildcards are only supported at the end of a word (prefix*)", t.pos)
        if not _WORDCHARS.search(core):
            return MatchAll()
        if prefix and len(core) < 2:
            raise self.err("prefix searches need at least 2 characters before '*'", t.pos)
        return Term(core, f, prefix)

    def special(self, t: _Tok, f: str, value: str, *, quoted: bool) -> Node | None:
        """Geo / quality / directive fields. Returns ``None`` for an ordinary field."""
        if f == "sort":
            if self.depth > 0:
                raise self.err("sort: is only allowed at the top level of a query", t.pos)
            self.sort.append(parse_sort(value, t.pos, self.q))
            return MatchAll()
        if f == "near":
            from .geo import parse_near
            try:
                lat, lon, r = parse_near(value)
            except ValueError as e:
                raise self.err(str(e), t.pos) from None
            if r <= 0 or r > 20_100:
                raise self.err("near: radius must be between 0 and 20100 km", t.pos)
            return GeoNear(lat, lon, r)
        if f == "bbox":
            from .geo import parse_bbox
            try:
                b = parse_bbox(value)
            except ValueError as e:
                raise self.err(str(e), t.pos) from None
            return GeoBox(b.min_lat, b.min_lon, b.max_lat, b.max_lon)
        if f in GEO_PLACE_FIELDS:
            return self.place(t, f, value)
        if f == "verified":
            v = value.lower()
            if v not in ("true", "false", "yes", "no", "1", "0"):
                raise self.err("verified: expects true or false", t.pos)
            return VerifiedFilter(v in ("true", "yes", "1"))
        if f == "confidence":
            return self.compare(t, f, "=", value)
        return None

    def place(self, t: _Tok, f: str, value: str) -> Node:
        from .geo import city_key, normalize_country, normalize_subdivision
        if f == "country":
            cc = normalize_country(value)
            if not cc:
                raise self.err(f"unknown country {value!r}", t.pos, "use an ISO code (DE, DEU) or an English name")
            return GeoPlace("country", cc, value)
        if f == "state":
            code = normalize_subdivision(value)
            if code is None:
                # "CA" / "California" without a country: keep raw, resolved per record country
                return GeoPlace("state", city_key(value), value)
            return GeoPlace("state", code, value)
        return GeoPlace("city", city_key(value), value)

    def compare(self, t: _Tok, f: str, op: str, value: str) -> Node:
        if f in TEXT_FIELDS:
            raise self.err(f"comparisons are not supported on '{f}'", t.pos)
        if f == "confidence":
            try:
                v = float(value)
            except ValueError:
                raise self.err("confidence expects a number between 0 and 1", t.pos) from None
            if not 0 <= v <= 1:
                raise self.err("confidence expects a number between 0 and 1", t.pos)
        if op in (">", ">=", "<", "<=") and coerce_value(value) is None:
            raise self.err(f"'{f}:{op}' needs a number or a date (got {value!r})", t.pos,
                           "e.g. epss:>0.5, published:>=2024-01-01, updated:>now-30d")
        return Compare(f, op, value)


def _norm_field(f: str | None) -> str | None:
    if f is None:
        return None
    f = f.lower()
    return FIELD_ALIASES.get(f, f)


def _with_field(node: Node, f: str | None) -> Node:
    if isinstance(node, (Term, Phrase, Fuzzy, Proximity)) and node.field is None:
        return replace(node, field=f)
    return node


def parse_sort(value: str, pos: int = 0, query: str = "") -> SortKey:
    v = value.strip()
    desc = None
    if v.startswith("-"):
        desc, v = True, v[1:]
    elif v.startswith("+"):
        desc, v = False, v[1:]
    if ":" in v:
        v, d = v.rsplit(":", 1)
        if d.lower() not in ("asc", "desc"):
            raise QueryError("sort direction must be asc or desc", pos, query=query)
        desc = d.lower() == "desc"
    v = v.lower()
    if not _FIELD_RE.fullmatch(v or "-"):
        raise QueryError(f"invalid sort key {value!r}", pos, query=query,
                         hint="sort:relevance, sort:confidence, sort:-date, sort:name:asc or sort:<field>")
    if desc is None:
        desc = v not in ("name", "title", "distance")
    return SortKey(v, desc)


# ========================================================== value coercion ==
_REL_RE = re.compile(r"now(?:([+-])(\d+)([smhdwy]))?$", re.I)
_REL_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400, "y": 365 * 86400}


def parse_date(value: str, *, now: _dt.datetime | None = None) -> _dt.datetime | None:
    """ISO dates/datetimes (``2024``, ``2024-05``, ``2024-05-01``, ``2024-05-01T10:00Z``), ``today``,
    ``now``, ``now-30d`` (s/m/h/d/w/y). Returns timezone-aware UTC."""
    if value is None:
        return None
    if isinstance(value, _dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=_dt.timezone.utc)
    if isinstance(value, _dt.date):
        return _dt.datetime(value.year, value.month, value.day, tzinfo=_dt.timezone.utc)
    s = str(value).strip()
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if s.lower() == "today":
        return now.replace(hour=0, minute=0, second=0, microsecond=0)
    m = _REL_RE.fullmatch(s)
    if m:
        if not m.group(1):
            return now
        delta = _dt.timedelta(seconds=int(m.group(2)) * _REL_UNITS[m.group(3).lower()])
        return now + delta if m.group(1) == "+" else now - delta
    if re.fullmatch(r"\d{4}", s):
        return _dt.datetime(int(s), 1, 1, tzinfo=_dt.timezone.utc)
    if re.fullmatch(r"\d{4}-\d{2}", s):
        y, mo = s.split("-")
        try:
            return _dt.datetime(int(y), int(mo), 1, tzinfo=_dt.timezone.utc)
        except ValueError:
            return None
    if not re.match(r"\d{4}-\d{2}-\d{2}", s):
        return None
    try:
        d = _dt.datetime.fromisoformat(s.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=_dt.timezone.utc)


def coerce_value(value: Any) -> float | _dt.datetime | None:
    """Number or date for ordered comparisons (``None`` if neither)."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, (_dt.date, _dt.datetime)):
        return parse_date(value)  # type: ignore[arg-type]
    s = str(value).strip()
    if re.fullmatch(r"[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?", s) and not re.fullmatch(r"\d{4}", s):
        return float(s)
    d = parse_date(s)
    if d is not None:
        return d
    return None


# ===================================================================== API ==
def parse(query: str, *, max_terms: int = MAX_TERMS, max_depth: int = MAX_DEPTH,
          max_length: int = MAX_QUERY_LENGTH) -> ParsedQuery:
    """Parse ``query``; raises :class:`QueryError` (a :class:`QueryParseError`) with a position."""
    if query is None:
        query = ""
    if len(query) > max_length:
        raise QueryError(f"query longer than {max_length} characters", max_length, query=query[:max_length])
    if "\x00" in query:
        raise QueryError("query contains a NUL character", query.index("\x00"), query=query.replace("\x00", " "))
    toks = _Lexer(query).run()
    p = _Parser(query, toks, max_terms=max_terms, max_depth=max_depth)
    ast = p.parse()
    return ParsedQuery(query, ast, p.sort, p.warnings)


def validate(query: str) -> dict[str, Any]:
    """Non-raising variant for UIs: ``{"ok", "ast", "normalized", "sort", "warnings", "errors"}``."""
    try:
        pq = parse(query)
    except QueryError as e:
        return {"ok": False, "ast": None, "normalized": None, "sort": [], "warnings": [], "errors": [e.to_dict()]}
    return {"ok": True, "ast": ast_to_dict(pq.ast), "normalized": pq.normalized,
            "sort": [str(s) for s in pq.sort], "warnings": pq.warnings, "errors": []}


def ast_to_dict(node: Node) -> dict[str, Any]:
    """JSON-serialisable AST (for the REST API / GUI query inspector)."""
    if isinstance(node, (And, Or)):
        return {"type": type(node).__name__.lower(), "children": [ast_to_dict(c) for c in node.children]}
    if isinstance(node, Not):
        return {"type": "not", "child": ast_to_dict(node.child)}
    if isinstance(node, MatchAll):
        return {"type": "all"}
    d: dict[str, Any] = {"type": type(node).__name__.lower()}
    for k, v in node.__dict__.items():
        d[k] = list(v) if isinstance(v, tuple) else v
    return d

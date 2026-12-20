"""Full-text search over documents from every domain.

Backends: **SQLite FTS5** (external-content table, ``bm25``, ``snippet``/``highlight``) and
**PostgreSQL** (weighted ``tsvector`` + GIN, ``ts_rank_cd``, ``ts_headline``). Both are driven by one
boolean query language parsed into an AST (:func:`parse_query`)::

    malware AND (windows OR linux) -"false positive" title:report vendor:acme cve-2024*

* ``AND`` / ``OR`` / ``NOT`` (upper case; adjacent terms are ANDed), ``-term`` = NOT, ``+term`` = term
* ``"exact phrase"``, ``prefix*``, ``term~`` / ``term~2`` (:class:`Fuzzy`; plain term unless an
  expander rewrites it – the analysis package adds fuzzy/alt-spelling expansion via
  :meth:`SearchIndex.add_expander`)
* ``title:x`` / ``body:x`` restrict full-text matching to a column; any other ``field:value`` matches
  the document's ``fields`` dict (case-insensitive equality; ``field:val*`` prefix; list-valued fields
  match any element).

Usage::

    platform.search.index("crawl", "https://ex.com/", title="Home", body=text, fields={"host": "ex.com"})
    res = platform.search.search('host:ex.com "privacy policy"', namespaces=["crawl"], limit=20)
    for hit in res.items:
        print(hit.score, hit.title, hit.snippet_html)
"""

from __future__ import annotations

import datetime as _dt
import html
import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterable, Mapping, Sequence

from sqlalchemy import Index, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, BigIntPK, Database, JSONType, UTCDateTime, utcnow

MAX_QUERY_LENGTH = 2000
MAX_QUERY_NODES = 200
MARK_OPEN, MARK_CLOSE = "\ue000", "\ue001"
TEXT_FIELDS = {"title", "body"}
FIELD_ALIASES = {"text": None, "all": None, "content": "body"}
_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{0,63}")
_WORDCHARS = re.compile(r"\w", re.UNICODE)

PG_LANGUAGES = {
    "en": "english", "english": "english", "de": "german", "german": "german", "fr": "french",
    "french": "french", "es": "spanish", "spanish": "spanish", "it": "italian", "italian": "italian",
    "nl": "dutch", "dutch": "dutch", "pt": "portuguese", "portuguese": "portuguese", "ru": "russian",
    "russian": "russian", "sv": "swedish", "swedish": "swedish", "da": "danish", "danish": "danish",
    "fi": "finnish", "finnish": "finnish", "no": "norwegian", "norwegian": "norwegian",
    "hu": "hungarian", "hungarian": "hungarian", "ro": "romanian", "romanian": "romanian",
    "tr": "turkish", "turkish": "turkish", "simple": "simple",
}


class QueryParseError(ValueError):
    def __init__(self, message: str, position: int | None = None):
        self.position = position
        super().__init__(message if position is None else f"{message} (at position {position})")


# ===================================================================== AST ==
@dataclass(frozen=True)
class Node:
    pass


@dataclass(frozen=True)
class Term(Node):
    text: str
    field: str | None = None
    prefix: bool = False


@dataclass(frozen=True)
class Phrase(Node):
    text: str
    field: str | None = None


@dataclass(frozen=True)
class Fuzzy(Node):
    """``term~N``. Compiled as an exact :class:`Term` unless an expander replaces it."""
    text: str
    distance: int = 1
    field: str | None = None


@dataclass(frozen=True)
class And(Node):
    children: tuple[Node, ...]


@dataclass(frozen=True)
class Or(Node):
    children: tuple[Node, ...]


@dataclass(frozen=True)
class Not(Node):
    child: Node


@dataclass(frozen=True)
class MatchAll(Node):
    pass


Leaf = (Term, Phrase, Fuzzy)


def transform(node: Node, fn: Callable[[Node], Node]) -> Node:
    """Bottom-up rewrite: children first, then ``fn`` on the rebuilt node."""
    if isinstance(node, And):
        node = And(tuple(transform(c, fn) for c in node.children))
    elif isinstance(node, Or):
        node = Or(tuple(transform(c, fn) for c in node.children))
    elif isinstance(node, Not):
        node = Not(transform(node.child, fn))
    return fn(node)


def iter_leaves(node: Node, negated: bool = False) -> Iterable[tuple[Node, bool]]:
    if isinstance(node, (And, Or)):
        for c in node.children:
            yield from iter_leaves(c, negated)
    elif isinstance(node, Not):
        yield from iter_leaves(node.child, not negated)
    elif isinstance(node, Leaf):
        yield node, negated


def to_query_string(node: Node) -> str:
    """Render an AST back to query syntax (useful for showing expanded queries)."""
    def q(t: str) -> str:
        return '"' + t.replace('"', " ") + '"'
    if isinstance(node, Term):
        v = (q(node.text) if re.search(r'[\s():"]', node.text) else node.text) + ("*" if node.prefix else "")
        return f"{node.field}:{v}" if node.field else v
    if isinstance(node, Phrase):
        return f"{node.field}:{q(node.text)}" if node.field else q(node.text)
    if isinstance(node, Fuzzy):
        v = f"{node.text}~{node.distance}"
        return f"{node.field}:{v}" if node.field else v
    if isinstance(node, And):
        return "(" + " AND ".join(to_query_string(c) for c in node.children) + ")"
    if isinstance(node, Or):
        return "(" + " OR ".join(to_query_string(c) for c in node.children) + ")"
    if isinstance(node, Not):
        return "NOT " + to_query_string(node.child)
    return "*"


# ================================================================== parser ==
@dataclass
class _Tok:
    kind: str       # WORD PHRASE LP RP AND OR NOT
    value: str
    pos: int
    field: str | None = None


def _tokenize(q: str) -> list[_Tok]:
    toks: list[_Tok] = []
    i, n = 0, len(q)
    while i < n:
        c = q[i]
        if c.isspace():
            i += 1
            continue
        if c == "(":
            toks.append(_Tok("LP", c, i)); i += 1; continue
        if c == ")":
            toks.append(_Tok("RP", c, i)); i += 1; continue
        if c == '"':
            j = q.find('"', i + 1)
            if j < 0:
                raise QueryParseError("unterminated phrase", i)
            toks.append(_Tok("PHRASE", q[i + 1:j], i)); i = j + 1; continue
        if c == "-" and i + 1 < n and not q[i + 1].isspace() and (i == 0 or q[i - 1].isspace() or q[i - 1] == "("):
            toks.append(_Tok("NOT", "-", i)); i += 1; continue
        if c == "+" and i + 1 < n and not q[i + 1].isspace() and (i == 0 or q[i - 1].isspace() or q[i - 1] == "("):
            i += 1; continue
        j = i
        while j < n and not q[j].isspace() and q[j] not in '()"':
            j += 1
        word = q[i:j]
        # field:value / field:"phrase" / field:(group)
        m = _FIELD_RE.match(word)
        if m and m.end() < len(word) + 1 and word[m.end():m.end() + 1] == ":" and not word[m.end() + 1:].startswith("/"):
            fname = m.group().lower()
            rest = word[m.end() + 1:]
            if rest:
                toks.append(_Tok("WORD", rest, i, fname))
                i = j
                continue
            if j < n and q[j] == '"':
                k = q.find('"', j + 1)
                if k < 0:
                    raise QueryParseError("unterminated phrase", j)
                toks.append(_Tok("PHRASE", q[j + 1:k], i, fname)); i = k + 1; continue
            if j < n and q[j] == "(":
                toks.append(_Tok("FIELD", fname, i)); i = j; continue
        if word in ("AND", "&&"):
            toks.append(_Tok("AND", word, i))
        elif word in ("OR", "||"):
            toks.append(_Tok("OR", word, i))
        elif word == "NOT":
            toks.append(_Tok("NOT", word, i))
        else:
            toks.append(_Tok("WORD", word, i))
        i = j
    return toks


class _Parser:
    def __init__(self, toks: list[_Tok]):
        self.toks = toks
        self.i = 0
        self.nodes = 0

    def peek(self) -> _Tok | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self) -> _Tok:
        t = self.toks[self.i]
        self.i += 1
        return t

    def count(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_QUERY_NODES:
            raise QueryParseError(f"query too complex (more than {MAX_QUERY_NODES} terms)")

    def parse(self) -> Node:
        if not self.toks:
            return MatchAll()
        node = self.or_expr()
        if self.peek() is not None:
            t = self.peek()
            raise QueryParseError(f"unexpected {t.value!r}", t.pos)
        return node

    def or_expr(self) -> Node:
        parts = [self.and_expr()]
        while (t := self.peek()) is not None and t.kind == "OR":
            self.take()
            parts.append(self.and_expr())
        parts = [p for p in parts if p is not None]
        return _flatten(Or, parts)

    def and_expr(self) -> Node:
        parts = [self.unary()]
        while (t := self.peek()) is not None and t.kind not in ("OR", "RP"):
            if t.kind == "AND":
                self.take()
            parts.append(self.unary())
        return _flatten(And, parts)

    def unary(self) -> Node:
        t = self.peek()
        if t is None:
            raise QueryParseError("unexpected end of query")
        if t.kind == "NOT":
            self.take()
            return Not(self.unary())
        return self.primary()

    def primary(self) -> Node:
        t = self.take()
        if t.kind == "LP":
            node = self.or_expr()
            r = self.peek()
            if r is None or r.kind != "RP":
                raise QueryParseError("missing closing parenthesis", t.pos)
            self.take()
            return node
        if t.kind == "FIELD":
            group = self.primary()
            return transform(group, lambda nd: _with_field(nd, t.value))
        if t.kind == "PHRASE":
            self.count()
            words = t.value.strip()
            if not _WORDCHARS.search(words):
                return MatchAll()
            fld = _norm_field(t.field)
            return Phrase(" ".join(words.split()), fld)
        if t.kind == "WORD":
            self.count()
            return _word(t.value, _norm_field(t.field))
        raise QueryParseError(f"unexpected {t.value!r}", t.pos)


def _norm_field(f: str | None) -> str | None:
    if f is None:
        return None
    return FIELD_ALIASES.get(f, f)


def _with_field(node: Node, fname: str) -> Node:
    f = _norm_field(fname)
    if isinstance(node, Leaf) and node.field is None:
        return replace(node, field=f)
    return node


def _word(w: str, fld: str | None) -> Node:
    fuzzy = re.fullmatch(r"(.+?)~(\d?)", w)
    if fuzzy and _WORDCHARS.search(fuzzy.group(1)):
        return Fuzzy(fuzzy.group(1), int(fuzzy.group(2) or 1), fld)
    prefix = w.endswith("*")
    core = w.rstrip("*")
    if not _WORDCHARS.search(core):
        return MatchAll()
    return Term(core, fld, prefix)


def _flatten(cls: type, parts: list[Node]) -> Node:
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


def parse_query(query: str) -> Node:
    """Parse the boolean query language into an AST. Raises :class:`QueryParseError`."""
    if len(query) > MAX_QUERY_LENGTH:
        raise QueryParseError(f"query longer than {MAX_QUERY_LENGTH} characters")
    return _Parser(_tokenize(query)).parse()


# ================================================================== model ===
class SearchDocument(Base):
    __tablename__ = "search_documents"
    __table_args__ = (UniqueConstraint("namespace", "doc_id"),
                      Index("ix_search_documents_ns_updated", "namespace", "updated_at"))

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    namespace: Mapped[str] = mapped_column(String(64), nullable=False)
    doc_id: Mapped[str] = mapped_column(String(512), nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False, default="")
    body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fields_text: Mapped[str] = mapped_column(Text, nullable=False, default="")
    fields: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    lang: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    updated_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


def _require_fts5(ctx: Any) -> None:
    if ctx.dialect != "sqlite":
        return
    opts = {r[0] for r in ctx.connection.exec_driver_sql("PRAGMA compile_options")}
    if "ENABLE_FTS5" not in opts:
        try:
            ctx.connection.exec_driver_sql("CREATE VIRTUAL TABLE temp.wcp_fts5_probe USING fts5(x)")
            ctx.connection.exec_driver_sql("DROP TABLE temp.wcp_fts5_probe")
        except Exception as e:  # noqa: BLE001
            raise RuntimeError("this SQLite build lacks the FTS5 extension required for full-text search; "
                               "use a Python build with FTS5 (official python.org/conda builds have it) "
                               "or PostgreSQL") from e


_require_fts5.fingerprint = "require_fts5"  # type: ignore[attr-defined]


def migration_steps() -> list:
    from .migrations import create_tables, sql
    return [
        _require_fts5,
        create_tables(SearchDocument),
        sql(sqlite=[
            "CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(title, body, fields_text, "
            "content='search_documents', content_rowid='id', "
            "tokenize='unicode61 remove_diacritics 2', prefix='2 3')",
            "CREATE TRIGGER IF NOT EXISTS search_documents_ai AFTER INSERT ON search_documents BEGIN "
            "INSERT INTO search_fts(rowid, title, body, fields_text) "
            "VALUES (new.id, new.title, new.body, new.fields_text); END",
            "CREATE TRIGGER IF NOT EXISTS search_documents_ad AFTER DELETE ON search_documents BEGIN "
            "INSERT INTO search_fts(search_fts, rowid, title, body, fields_text) "
            "VALUES ('delete', old.id, old.title, old.body, old.fields_text); END",
            "CREATE TRIGGER IF NOT EXISTS search_documents_au AFTER UPDATE ON search_documents BEGIN "
            "INSERT INTO search_fts(search_fts, rowid, title, body, fields_text) "
            "VALUES ('delete', old.id, old.title, old.body, old.fields_text); "
            "INSERT INTO search_fts(rowid, title, body, fields_text) "
            "VALUES (new.id, new.title, new.body, new.fields_text); END",
        ], postgresql=[
            "ALTER TABLE search_documents ADD COLUMN IF NOT EXISTS tsv tsvector",
            "CREATE INDEX IF NOT EXISTS ix_search_documents_tsv ON search_documents USING GIN (tsv)",
        ]),
    ]


# ================================================================ results ===
@dataclass
class SearchHit:
    namespace: str
    doc_id: str
    title: str
    score: float
    snippet: str            # plain text excerpt (matches not marked)
    snippet_html: str       # HTML-escaped excerpt with <mark>…</mark> around matches
    title_html: str
    fields: dict[str, Any]
    updated_at: _dt.datetime | None
    lang: str = ""


@dataclass
class SearchResults:
    total: int
    items: list[SearchHit]
    query: Node
    limit: int
    offset: int


@dataclass
class Document:
    namespace: str
    doc_id: str
    title: str = ""
    body: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    lang: str = ""


def _render_marked(s: str | None) -> tuple[str, str]:
    s = s or ""
    plain = s.replace(MARK_OPEN, "").replace(MARK_CLOSE, "")
    esc = html.escape(s, quote=False).replace(MARK_OPEN, "<mark>").replace(MARK_CLOSE, "</mark>")
    return plain, esc


def _clean(s: str | None, limit: int) -> str:
    s = (s or "").replace(MARK_OPEN, "").replace(MARK_CLOSE, "").replace("\x00", "")
    return s[:limit]


def _fields_text(fields: Mapping[str, Any]) -> str:
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, (int, float)) and not isinstance(v, bool):
            out.append(str(v))
        elif isinstance(v, Mapping):
            for x in v.values():
                walk(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x)
    walk(fields)
    return " ".join(out)[:100_000]


# =============================================================== compiler ===
class _Params:
    def __init__(self, prefix: str = "p") -> None:
        self.prefix = prefix
        self.values: dict[str, Any] = {}

    def add(self, v: Any) -> str:
        name = f"{self.prefix}{len(self.values)}"
        self.values[name] = v
        return ":" + name


def _is_text(node: Node) -> bool:
    if isinstance(node, Leaf):
        return node.field is None or node.field in TEXT_FIELDS
    if isinstance(node, (And, Or)):
        return all(_is_text(c) for c in node.children)
    return False


def _like_escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class _Compiler:
    """Turns an AST into a SQL WHERE fragment for one dialect."""

    def __init__(self, dialect: str, cfg: str, prefix: str = "p"):
        self.dialect = dialect
        self.cfg = cfg
        self.p = _Params(prefix)

    # ---- full-text leaves -------------------------------------------------
    def fts5(self, node: Node) -> str:
        def quote(t: str) -> str:
            return '"' + t.replace('"', '""') + '"'
        if isinstance(node, (Term, Fuzzy)):
            s = quote(node.text) + ("*" if isinstance(node, Term) and node.prefix else "")
        elif isinstance(node, Phrase):
            s = quote(node.text)
        elif isinstance(node, And):
            return "(" + " AND ".join(self.fts5(c) for c in node.children) + ")"
        elif isinstance(node, Or):
            return "(" + " OR ".join(self.fts5(c) for c in node.children) + ")"
        else:
            raise TypeError(node)
        return f"{node.field} : {s}" if node.field else s

    def tsquery(self, node: Node) -> str:
        if isinstance(node, Term) and node.prefix:
            words = [w for w in re.findall(r"\w+", node.text.lower())]
            expr = " & ".join(words[:-1] + [words[-1] + ":*"])
            return f"to_tsquery('simple', {self.p.add(expr)})"
        if isinstance(node, (Term, Fuzzy)):
            v = self.p.add(node.text)
            return f"(plainto_tsquery('simple', {v}) || plainto_tsquery(CAST(:cfg AS regconfig), {v}))"
        if isinstance(node, Phrase):
            v = self.p.add(node.text)
            return f"(phraseto_tsquery('simple', {v}) || phraseto_tsquery(CAST(:cfg AS regconfig), {v}))"
        if isinstance(node, And):
            return "(" + " && ".join(self.tsquery(c) for c in node.children) + ")"
        if isinstance(node, Or):
            return "(" + " || ".join(self.tsquery(c) for c in node.children) + ")"
        raise TypeError(node)

    def text_match(self, node: Node) -> str:
        """Predicate for a pure full-text subtree."""
        if self.dialect == "sqlite":
            return f"d.id IN (SELECT rowid FROM search_fts WHERE search_fts MATCH {self.p.add(self.fts5(node))})"
        col_leaf = isinstance(node, Leaf) and node.field in TEXT_FIELDS
        if col_leaf:
            col = f"coalesce(d.{node.field}, '')"
            stripped = replace(node, field=None)
            return (f"((to_tsvector('simple', {col}) || to_tsvector(CAST(:cfg AS regconfig), {col})) "
                    f"@@ {self.tsquery(stripped)})")
        if any(isinstance(lf, Leaf) and lf.field in TEXT_FIELDS for lf, _ in iter_leaves(node)):
            # mixed column-restricted leaves: compile each child separately
            op = " AND " if isinstance(node, And) else " OR "
            return "(" + op.join(self.where(c) for c in node.children) + ")"   # type: ignore[attr-defined]
        return f"(d.tsv @@ {self.tsquery(node)})"

    # ---- field predicates -------------------------------------------------
    def field_match(self, node: Node) -> str:
        assert isinstance(node, Leaf) and node.field
        value = node.text.lower()
        prefix = isinstance(node, Term) and node.prefix
        if self.dialect == "sqlite":
            path = self.p.add('$."' + node.field.replace('"', "") + '"')
            if prefix:
                cond = f"lower(CAST(je.value AS TEXT)) LIKE {self.p.add(_like_escape(value) + '%')} ESCAPE '\\'"
            else:
                cond = f"lower(CAST(je.value AS TEXT)) = {self.p.add(value)}"
            return f"EXISTS (SELECT 1 FROM json_each(d.fields, {path}) je WHERE {cond})"
        k = self.p.add(node.field)
        fv = f"(d.fields -> CAST({k} AS text))"
        if prefix:
            cond = f"lower(e.v) LIKE {self.p.add(_like_escape(value) + '%')} ESCAPE '\\'"
        else:
            cond = f"lower(e.v) = {self.p.add(value)}"
        return (f"EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE jsonb_typeof({fv}) "
                f"WHEN 'array' THEN {fv} WHEN 'object' THEN '[]'::jsonb ELSE jsonb_build_array({fv}) END) "
                f"AS e(v) WHERE {cond})")

    # ---- tree --------------------------------------------------------------
    def where(self, node: Node) -> str:
        if isinstance(node, MatchAll):
            return "1=1"
        if _is_text(node):
            return self.text_match(node)
        if isinstance(node, Leaf):
            return self.field_match(node)
        if isinstance(node, Not):
            return f"NOT ({self.where(node.child)})"
        if isinstance(node, (And, Or)):
            text_children = [c for c in node.children if _is_text(c)]
            others = [c for c in node.children if not _is_text(c)]
            parts = []
            if text_children:
                grouped = text_children[0] if len(text_children) == 1 else type(node)(tuple(text_children))
                parts.append(self.text_match(grouped))
            parts.extend(self.where(c) for c in others)
            op = " AND " if isinstance(node, And) else " OR "
            return "(" + op.join(parts) + ")"
        raise TypeError(f"cannot compile {node!r}")


def _positive_text(node: Node) -> Node | None:
    leaves = [lf for lf, neg in iter_leaves(node) if not neg and (lf.field is None or lf.field in TEXT_FIELDS)]
    leaves = [replace(lf, field=None) for lf in leaves]
    if not leaves:
        return None
    return leaves[0] if len(leaves) == 1 else Or(tuple(dict.fromkeys(leaves)))


# ================================================================== index ===
class SearchIndex:
    """Facade over the dialect-specific full-text backend (``platform.search``)."""

    def __init__(self, db: Database, *, default_language: str = "english", max_body_chars: int = 500_000):
        self.db = db
        self.default_language = default_language
        self.max_body_chars = max_body_chars
        self._expanders: list[Callable[[Node], Node]] = []

    # ---------------------------------------------------------- hooks --
    def add_expander(self, fn: Callable[[Node], Node]) -> None:
        """Register a query rewriter ``fn(ast) -> ast`` applied before compilation (e.g. fuzzy /
        alternative-spelling expansion turning :class:`Fuzzy` leaves into ``Or`` of :class:`Term`)."""
        self._expanders.append(fn)

    def expand(self, node: Node) -> Node:
        for fn in self._expanders:
            node = fn(node)
        return node

    def _cfg(self, lang: str | None) -> str:
        return PG_LANGUAGES.get((lang or self.default_language or "simple").lower(), "simple")

    # ---------------------------------------------------------- write --
    def index(self, namespace: str, doc_id: str, title: str = "", body: str = "",
              fields: Mapping[str, Any] | None = None, lang: str | None = None, *, session: Any = None) -> None:
        """Insert or replace one document (idempotent on ``(namespace, doc_id)``)."""
        self.index_many([Document(namespace, doc_id, title, body, dict(fields or {}), lang or "")],
                        session=session)

    def index_many(self, docs: Iterable[Document], *, session: Any = None) -> int:
        rows = []
        for d in docs:
            if not d.namespace or not d.doc_id:
                raise ValueError("namespace and doc_id are required")
            flds = json.loads(json.dumps(d.fields or {}, default=str))
            rows.append({
                "namespace": d.namespace[:64], "doc_id": str(d.doc_id)[:512],
                "title": _clean(d.title, 2000), "body": _clean(d.body, self.max_body_chars),
                "fields_text": _clean(_fields_text(flds), 100_000), "fields": json.dumps(flds),
                "lang": (d.lang or "")[:32], "updated_at": utcnow(), "cfg": self._cfg(d.lang or None),
            })
        if not rows:
            return 0
        if self.db.is_sqlite:
            stmt = text(
                "INSERT INTO search_documents (namespace, doc_id, title, body, fields_text, fields, lang, updated_at) "
                "VALUES (:namespace, :doc_id, :title, :body, :fields_text, :fields, :lang, :updated_at) "
                "ON CONFLICT(namespace, doc_id) DO UPDATE SET title=excluded.title, body=excluded.body, "
                "fields_text=excluded.fields_text, fields=excluded.fields, lang=excluded.lang, "
                "updated_at=excluded.updated_at")
            for r in rows:
                r["updated_at"] = r["updated_at"].replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S.%f")
        else:
            stmt = text(
                "INSERT INTO search_documents (namespace, doc_id, title, body, fields_text, fields, lang, updated_at, tsv) "
                "VALUES (:namespace, :doc_id, :title, :body, :fields_text, CAST(:fields AS jsonb), :lang, :updated_at, "
                "setweight(to_tsvector('simple', :title), 'A') || setweight(to_tsvector(CAST(:cfg AS regconfig), :title), 'A') || "
                "setweight(to_tsvector('simple', :body), 'B') || setweight(to_tsvector(CAST(:cfg AS regconfig), :body), 'B') || "
                "setweight(to_tsvector('simple', :fields_text), 'C')) "
                "ON CONFLICT (namespace, doc_id) DO UPDATE SET title=excluded.title, body=excluded.body, "
                "fields_text=excluded.fields_text, fields=excluded.fields, lang=excluded.lang, "
                "updated_at=excluded.updated_at, tsv=excluded.tsv")
        if session is not None:
            session.execute(stmt, rows)
        else:
            with self.db.connect() as conn:
                conn.execute(stmt, rows)
        return len(rows)

    def delete(self, namespace: str, doc_id: str, *, session: Any = None) -> bool:
        stmt = text("DELETE FROM search_documents WHERE namespace = :ns AND doc_id = :id")
        params = {"ns": namespace, "id": str(doc_id)}
        if session is not None:
            return session.execute(stmt, params).rowcount > 0
        with self.db.connect() as conn:
            return conn.execute(stmt, params).rowcount > 0

    def delete_namespace(self, namespace: str) -> int:
        with self.db.connect() as conn:
            return conn.execute(text("DELETE FROM search_documents WHERE namespace = :ns"),
                                {"ns": namespace}).rowcount

    def count(self, namespace: str | None = None) -> int:
        with self.db.connect(readonly=True) as conn:
            if namespace:
                return conn.execute(text("SELECT count(*) FROM search_documents WHERE namespace = :ns"),
                                    {"ns": namespace}).scalar_one()
            return conn.execute(text("SELECT count(*) FROM search_documents")).scalar_one()

    def get(self, namespace: str, doc_id: str) -> Document | None:
        with self.db.connect(readonly=True) as conn:
            r = conn.execute(text("SELECT namespace, doc_id, title, body, fields, lang FROM search_documents "
                                  "WHERE namespace = :ns AND doc_id = :id"), {"ns": namespace, "id": str(doc_id)}).first()
        if r is None:
            return None
        flds = r.fields if isinstance(r.fields, dict) else json.loads(r.fields or "{}")
        return Document(r.namespace, r.doc_id, r.title, r.body, flds, r.lang)

    def rebuild(self) -> None:
        """Rebuild the full-text structures from ``search_documents`` (repair / after bulk import)."""
        with self.db.connect() as conn:
            if self.db.is_sqlite:
                conn.exec_driver_sql("INSERT INTO search_fts(search_fts) VALUES ('rebuild')")
            else:
                conn.execute(text(
                    "UPDATE search_documents SET tsv = setweight(to_tsvector('simple', title), 'A') || "
                    "setweight(to_tsvector('simple', body), 'B') || setweight(to_tsvector('simple', fields_text), 'C')"))

    # --------------------------------------------------------- search --
    def search(self, query: str | Node, namespaces: Sequence[str] | None = None,
               filters: Mapping[str, Any] | None = None, limit: int = 20, offset: int = 0,
               *, lang: str | None = None, snippet_words: int = 16) -> SearchResults:
        """Run a query. ``filters`` maps field name -> value or list of values (any-of), matched
        against ``fields`` like ``field:value`` terms. Results ordered by relevance (or recency
        for queries without positive text terms)."""
        ast = parse_query(query) if isinstance(query, str) else query
        ast = self.expand(ast)
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        filter_nodes: list[Node] = []
        for k, v in (filters or {}).items():
            if not _FIELD_RE.fullmatch(k):
                raise ValueError(f"invalid filter field {k!r}")
            vals = v if isinstance(v, (list, tuple, set)) else [v]
            leaves = tuple(Term(str(x), k.lower()) for x in vals)
            if leaves:
                filter_nodes.append(leaves[0] if len(leaves) == 1 else Or(leaves))
        full = _flatten(And, [ast, *filter_nodes])
        dialect = "sqlite" if self.db.is_sqlite else "postgresql"
        comp = _Compiler(dialect, self._cfg(lang))
        where = comp.where(full)
        params = dict(comp.p.values)
        params["cfg"] = self._cfg(lang)
        if namespaces:
            ns_names = [comp.p.add(ns) for ns in namespaces]
            params.update(comp.p.values)
            where = f"({where}) AND d.namespace IN ({', '.join(ns_names)})"
        params["lim"], params["off"] = limit, offset
        pos = _positive_text(ast)
        with self.db.connect(readonly=True) as conn:
            total = conn.execute(text(f"SELECT count(*) FROM search_documents d WHERE {where}"), params).scalar_one()
            rows = self._fetch(conn, dialect, where, params, pos, snippet_words) if total else []
        items = []
        for r in rows:
            snip_plain, snip_html = _render_marked(r.snip)
            _, title_html = _render_marked(r.title_hl if r.title_hl is not None else r.title)
            flds = r.fields if isinstance(r.fields, dict) else json.loads(r.fields or "{}")
            upd = r.updated_at
            if isinstance(upd, str):
                upd = _dt.datetime.fromisoformat(upd)
            if isinstance(upd, _dt.datetime):
                upd = upd.replace(tzinfo=_dt.timezone.utc) if upd.tzinfo is None else upd.astimezone(_dt.timezone.utc)
            items.append(SearchHit(r.namespace, r.doc_id, r.title, float(r.score or 0.0), snip_plain, snip_html,
                                   title_html, flds, upd, r.lang))
        return SearchResults(total, items, ast, limit, offset)

    def _fetch(self, conn: Any, dialect: str, where: str, params: dict, pos: Node | None, words: int) -> list:
        words = max(4, min(int(words), 64))
        cols = "d.namespace, d.doc_id, d.title, d.fields, d.lang, d.updated_at"
        if pos is None:
            snip = "substr(d.body, 1, 240)" if dialect == "sqlite" else "left(d.body, 240)"
            sql_ = (f"SELECT {cols}, 0.0 AS score, {snip} AS snip, NULL AS title_hl FROM search_documents d "
                    f"WHERE {where} ORDER BY d.updated_at DESC, d.id DESC LIMIT :lim OFFSET :off")
            return conn.execute(text(sql_), params).all()
        if dialect == "sqlite":
            params = dict(params, hq=_Compiler("sqlite", "").fts5(pos))
            sql_ = (
                f"SELECT {cols}, coalesce(-r.rank, 0.0) AS score, "
                f"coalesce(r.snip, substr(d.body, 1, 240)) AS snip, r.title_hl AS title_hl "
                f"FROM search_documents d LEFT JOIN ("
                f"  SELECT rowid AS rid, bm25(search_fts, 10.0, 1.0, 0.5) AS rank, "
                f"  snippet(search_fts, 1, '{MARK_OPEN}', '{MARK_CLOSE}', '…', {words}) AS snip, "
                f"  highlight(search_fts, 0, '{MARK_OPEN}', '{MARK_CLOSE}') AS title_hl "
                f"  FROM search_fts WHERE search_fts MATCH :hq) r ON r.rid = d.id "
                f"WHERE {where} ORDER BY score DESC, d.updated_at DESC, d.id DESC LIMIT :lim OFFSET :off")
            return conn.execute(text(sql_), params).all()
        hc = _Compiler("postgresql", params["cfg"], prefix="h")
        hq = hc.tsquery(pos)
        params = dict(params, **hc.p.values)
        opts = (f"StartSel={MARK_OPEN}, StopSel={MARK_CLOSE}, MaxWords={words + 8}, MinWords={max(3, words // 2)}, "
                f"MaxFragments=2, FragmentDelimiter=\" … \"")
        sql_ = (
            f"SELECT {cols}, score, "
            f"ts_headline(CAST(:cfg AS regconfig), left(body, 200000), q, :hopts) AS snip, "
            f"ts_headline(CAST(:cfg AS regconfig), title, q, :topts) AS title_hl FROM ("
            f"  SELECT d.*, ts_rank_cd(d.tsv, {hq}) AS score, {hq} AS q FROM search_documents d "
            f"  WHERE {where} ORDER BY score DESC, d.updated_at DESC, d.id DESC LIMIT :lim OFFSET :off) d "
            f"ORDER BY score DESC, d.updated_at DESC, d.id DESC")
        params["hopts"] = opts
        params["topts"] = f"StartSel={MARK_OPEN}, StopSel={MARK_CLOSE}, HighlightAll=true"
        return conn.execute(text(sql_), params).all()

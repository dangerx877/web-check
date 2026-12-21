"""In-Python evaluation of analysis query ASTs against documents/records.

Used for predicates the SQL full-text engines cannot express (ranges, comparisons, geo, proximity,
confidence/verification) and for the parts of a boolean expression the relaxed full-text query could
not enforce exactly (text leaves below ``OR`` / ``NOT`` next to such predicates).
"""

from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from webcheck_pro.platform.search import And, Fuzzy, MatchAll, Node, Not, Or, Phrase, Term

from . import geo
from .query import (Compare, GeoBox, GeoNear, GeoPlace, Proximity, Range, VerifiedFilter, coerce_value,
                    parse_date)
from .text import fold, spelling_variants, word_similarity

_WORD = re.compile(r"[^\W_]+", re.UNICODE)


@dataclass
class EvalDoc:
    """What the evaluator sees of a document/record."""
    title: str = ""
    body: str | None = None                 # None = not loaded (text leaves then fall back to title+fields)
    fields: Mapping[str, Any] = field(default_factory=dict)
    confidence: float | None = None
    verified: bool = False
    sources: tuple[str, ...] = ()
    updated_at: _dt.datetime | None = None
    _tok_cache: dict[str, list[str]] = field(default_factory=dict, repr=False)

    def text_tokens(self, column: str | None) -> list[str]:
        key = column or "*"
        if key not in self._tok_cache:
            if column == "title":
                s = self.title
            elif column == "body":
                s = self.body or ""
            else:
                s = " ".join([self.title, self.body or "", _fields_text(self.fields)])
            self._tok_cache[key] = _WORD.findall(fold(s))
        return self._tok_cache[key]

    def field_values(self, name: str) -> list[Any]:
        if name == "source":
            vals = list(self.sources)
            v = self.fields.get("source")
            vals += list(v) if isinstance(v, (list, tuple)) else ([v] if v not in (None, "") else [])
            return vals
        if name in ("updated", "updated_at") and name not in self.fields and self.updated_at:
            return [self.updated_at]
        cur: Any = self.fields
        for part in name.split("."):
            if isinstance(cur, Mapping) and part in cur:
                cur = cur[part]
            elif isinstance(cur, Mapping) and part.lower() in cur:
                cur = cur[part.lower()]
            else:
                return []
        if isinstance(cur, (list, tuple, set)):
            return [x for x in cur if x is not None]
        return [] if cur is None else [cur]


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
    return " ".join(out)[:200_000]


# ------------------------------------------------------------------ leaves --
def _word_in(tokens: list[str], word: str, prefix: bool = False) -> bool:
    w = fold(word)
    if prefix:
        return any(t.startswith(w) for t in tokens)
    return w in tokens


def _phrase_positions(tokens: list[str], words: list[str]) -> bool:
    n = len(words)
    if not n:
        return True
    for i in range(len(tokens) - n + 1):
        if tokens[i:i + n] == words:
            return True
    return False


def proximity_match(tokens: list[str], words: tuple[str, ...] | list[str], distance: int) -> bool:
    """True if all ``words`` occur in some window spanning at most ``len(words) + distance`` tokens."""
    targets = [fold(w) for w in words]
    want = set(targets)
    positions = [(i, t) for i, t in enumerate(tokens) if t in want]
    if not positions:
        return False
    span = len(targets) - 1 + distance
    need: dict[str, int] = {}
    for t in targets:
        need[t] = need.get(t, 0) + 1
    have: dict[str, int] = {}
    left = 0
    satisfied = 0
    for right in range(len(positions)):
        t = positions[right][1]
        have[t] = have.get(t, 0) + 1
        if have[t] == need[t]:
            satisfied += 1
        while satisfied == len(need):
            if positions[right][0] - positions[left][0] <= span:
                return True
            lt = positions[left][1]
            if have[lt] == need[lt]:
                satisfied -= 1
            have[lt] -= 1
            left += 1
    return False


def _value_equal(v: Any, text: str, prefix: bool = False) -> bool:
    if isinstance(v, bool):
        return text.lower() in (("true", "yes", "1") if v else ("false", "no", "0"))
    s = fold(str(v))
    t = fold(text)
    return s.startswith(t) if prefix else s == t


def _ordered(a: Any, b: Any) -> tuple[Any, Any] | None:
    """Bring a document value and a query value to a comparable pair."""
    qb = coerce_value(b)
    if qb is None:
        return None
    if isinstance(qb, float):
        if isinstance(a, bool):
            return None
        if isinstance(a, (int, float)):
            return float(a), qb
        try:
            return float(str(a).strip()), qb
        except ValueError:
            return None
    da = parse_date(a) if not isinstance(a, (int, float)) or isinstance(a, bool) else None
    if da is None:
        return None
    return da, qb


def _cmp(op: str, a: Any, b: Any) -> bool:
    return {">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b, "=": a == b, "!=": a != b}[op]


def compare_values(values: list[Any], op: str, target: str) -> bool:
    if op in ("=", "!="):
        eq = False
        for v in values:
            pair = _ordered(v, target)
            if (pair is not None and pair[0] == pair[1]) or _value_equal(v, target):
                eq = True
                break
        return eq if op == "=" else not eq
    for v in values:
        pair = _ordered(v, target)
        if pair is not None and _cmp(op, *pair):
            return True
    return False


def range_values(values: list[Any], node: Range) -> bool:
    for v in values:
        ok = True
        for bound, incl, low in ((node.low, node.include_low, True), (node.high, node.include_high, False)):
            if bound is None:
                continue
            pair = _ordered(v, bound)
            if pair is None:
                ok = False
                break
            a, b = pair
            if low and not (a >= b if incl else a > b):
                ok = False
            if not low and not (a <= b if incl else a < b):
                ok = False
        if ok:
            return True
    return False


class Evaluator:
    """``matches(node, doc)``; ``fuzzy_variants(text)`` lets the service plug in vocabulary/alias
    expansion so Python evaluation agrees with the expanded full-text query."""

    def __init__(self, *, trusted: set[int] | None = None,
                 fuzzy_variants: Callable[[str, int], set[str]] | None = None, fuzzy_threshold: float = 0.88):
        self.trusted = trusted or set()
        self.fuzzy_variants = fuzzy_variants
        self.fuzzy_threshold = fuzzy_threshold

    def matches(self, node: Node, doc: EvalDoc) -> bool:
        if id(node) in self.trusted:
            return True
        if isinstance(node, MatchAll):
            return True
        if isinstance(node, And):
            return all(self.matches(c, doc) for c in node.children)
        if isinstance(node, Or):
            return any(self.matches(c, doc) for c in node.children)
        if isinstance(node, Not):
            return not self.matches(node.child, doc)
        if isinstance(node, Term):
            if node.field and node.field not in ("title", "body"):
                return any(_value_equal(v, node.text, node.prefix) for v in doc.field_values(node.field))
            toks = doc.text_tokens(node.field)
            words = _WORD.findall(fold(node.text))
            if len(words) > 1:
                return _phrase_positions(toks, words)
            return bool(words) and _word_in(toks, words[0], node.prefix)
        if isinstance(node, Phrase):
            if node.field and node.field not in ("title", "body"):
                return any(_value_equal(v, node.text) for v in doc.field_values(node.field))
            return _phrase_positions(doc.text_tokens(node.field), _WORD.findall(fold(node.text)))
        if isinstance(node, Fuzzy):
            return self._fuzzy(node, doc)
        if isinstance(node, Proximity):
            if node.field and node.field not in ("title", "body"):
                return any(proximity_match(_WORD.findall(fold(str(v))), node.words, node.distance)
                           for v in doc.field_values(node.field))
            return proximity_match(doc.text_tokens(node.field), node.words, node.distance)
        if isinstance(node, Range):
            return range_values(self._values(node.field, doc), node)
        if isinstance(node, Compare):
            return compare_values(self._values(node.field, doc), node.op, node.value)
        if isinstance(node, VerifiedFilter):
            return bool(doc.verified) == node.value
        if isinstance(node, GeoNear):
            p = geo.record_point(doc.fields)
            return p is not None and geo.haversine_km(node.lat, node.lon, *p) <= node.radius_km
        if isinstance(node, GeoBox):
            p = geo.record_point(doc.fields)
            return p is not None and geo.BBox(node.min_lat, node.min_lon, node.max_lat, node.max_lon).contains(*p)
        if isinstance(node, GeoPlace):
            return self._place(node, doc)
        raise TypeError(f"cannot evaluate {node!r}")

    def _values(self, name: str, doc: EvalDoc) -> list[Any]:
        if name == "confidence":
            return [] if doc.confidence is None else [doc.confidence]
        return doc.field_values(name)

    def _fuzzy(self, node: Fuzzy, doc: EvalDoc) -> bool:
        variants = {fold(node.text)} | spelling_variants(node.text)
        if self.fuzzy_variants:
            variants |= {fold(v) for v in self.fuzzy_variants(node.text, node.distance)}
        if node.field and node.field not in ("title", "body"):
            vals = [fold(str(v)) for v in doc.field_values(node.field)]
            return any(v in variants or word_similarity(v, node.text) >= self.fuzzy_threshold for v in vals)
        toks = doc.text_tokens(node.field)
        if any(t in variants for t in toks):
            return True
        from rapidfuzz.distance import Levenshtein
        target = fold(node.text)
        return any(abs(len(t) - len(target)) <= node.distance
                   and Levenshtein.distance(t, target, score_cutoff=node.distance) <= node.distance for t in toks)

    def _place(self, node: GeoPlace, doc: EvalDoc) -> bool:
        if node.kind == "country":
            return geo.record_country(doc.fields) == node.code
        if node.kind == "state":
            rec = geo.record_subdivision(doc.fields)
            if rec is None:
                return False
            if "-" in node.code and node.code[:2].isalpha() and node.code[:2].isupper():
                return rec == node.code
            return geo.normalize_subdivision(node.raw, rec.split("-", 1)[0]) == rec
        city = geo.record_city(doc.fields)
        return city is not None and city == node.code


def matches(node: Node, doc: EvalDoc, **kw: Any) -> bool:
    return Evaluator(**kw).matches(node, doc)

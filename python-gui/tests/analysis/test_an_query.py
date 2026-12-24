import pytest

from webcheck_pro.analysis.query import (Compare, GeoBox, GeoNear, GeoPlace, Proximity, QueryError, Range,
                                         VerifiedFilter, canonical, format_query, parse, to_platform_ast, validate)
from webcheck_pro.platform.search import And, Fuzzy, MatchAll, Not, Or, Phrase, Term, parse_query


def ast(q):
    return parse(q).ast


def test_precedence_and_implicit_and():
    assert ast("a b OR c") == Or((And((Term("a"), Term("b"))), Term("c")))
    assert ast("a OR b c") == Or((Term("a"), And((Term("b"), Term("c")))))
    assert ast("NOT a b") == And((Not(Term("a")), Term("b")))
    assert ast("a AND (b OR c)") == And((Term("a"), Or((Term("b"), Term("c")))))
    assert ast("a && b || !c") == Or((And((Term("a"), Term("b"))), Not(Term("c"))))
    assert ast("+x -y") == And((Term("x"), Not(Term("y"))))


@pytest.mark.parametrize("q", ['acme AND (energy OR solar) -"press release" host:acme.example',
                               "micro* NOT foo", 'title:report vendor:acme', "name:(acme OR widget)",
                               "smith~ catherine~2", "cve-2024*"])
def test_compatible_with_platform_parser(q):
    assert ast(q) == parse_query(q)


def test_leaf_syntaxes():
    assert ast('"big data"') == Phrase("big data")
    assert ast('"big data"~3') == Proximity(("big", "data"), 3)
    assert ast("micro*") == Term("micro", None, True)
    assert ast("smith~") == Fuzzy("smith", 1)
    assert ast("smith~2") == Fuzzy("smith", 2)
    assert ast("name:acme") == Term("acme", "name")
    assert ast('name:"acme corp"') == Phrase("acme corp", "name")
    assert ast("published:[2024-01-01 TO 2024-12-31]") == Range("published", "2024-01-01", "2024-12-31", True, True)
    assert ast("cvss:{7 TO *]") == Range("cvss", "7", None, False, True)
    assert ast("epss:>0.5") == Compare("epss", ">", "0.5")
    assert ast("updated:>=now-30d") == Compare("updated", ">=", "now-30d")
    assert ast("confidence:>0.7") == Compare("confidence", ">", "0.7")
    assert ast("verified:true") == VerifiedFilter(True)
    assert ast("source:gleif") == Term("gleif", "source")


def test_geo_filters():
    assert ast('near:"51.5,-0.12,10km"') == GeoNear(51.5, -0.12, 10.0)
    assert ast("near:51.5,-0.12,2mi").radius_km == pytest.approx(3.218688)
    assert ast('bbox:"50,-1,52,1"') == GeoBox(50, -1, 52, 1)
    assert ast("country:Germany") == GeoPlace("country", "DE", "Germany")
    assert ast("country:DEU") == GeoPlace("country", "DE", "DEU")
    assert ast("state:US-CA") == GeoPlace("state", "US-CA", "US-CA")
    assert ast('city:"New York"').code == "new york"


def test_sort_directive():
    pq = parse("acme sort:-date sort:name")
    assert pq.ast == Term("acme")
    assert [str(s) for s in pq.sort] == ["-date", "name"]
    assert str(parse("sort:confidence:asc").sort[0]) == "confidence"


@pytest.mark.parametrize("q,msg,pos", [
    ("(a b", "missing closing parenthesis", 0), ("a)", "unbalanced ')'", 1), ('"abc', "unterminated phrase", 0),
    ("a OR", "needs a term on its right", 2), ("AND b", "needs a term on its left", 0),
    ("x:", "missing value", 2), ("epss:>abc", "needs a number or a date", 0),
    ("country:Narnia", "unknown country", 0), ("(sort:x)", "top level", 1), ("a ()", "empty parentheses", 2),
    ("x:[1 TO", "malformed range", 2), ("*a*", "wildcards", 0), ("confidence:>2", "between 0 and 1", 0),
    ('near:"1,2"', "near:", 0), ("NOT", "needs a term", 0), ('"a b"~500', "proximity distance", 0),
])
def test_errors_with_positions(q, msg, pos):
    with pytest.raises(QueryError) as ei:
        parse(q)
    assert msg in str(ei.value)
    assert ei.value.position == pos
    assert "^" in ei.value.context()


def test_limits():
    with pytest.raises(QueryError, match="too complex"):
        parse(" ".join(f"t{i}" for i in range(201)))
    with pytest.raises(QueryError, match="nested too deeply"):
        parse("(" * 40 + "a" + ")" * 40)
    with pytest.raises(QueryError, match="longer than"):
        parse("a" * 3000)
    assert parse("a~9").warnings  # fuzzy distance capped
    assert parse("a~9").ast == Fuzzy("a", 2)


def test_normalisation_is_order_independent():
    assert parse("B a").normalized == parse("a AND b").normalized == "a AND b"
    assert parse("(x OR y) z sort:-date").normalized == parse("z AND (y OR x) sort:-date").normalized
    assert canonical(ast("NOT NOT a")) == Term("a")


def test_relaxation_is_superset():
    assert to_platform_ast(ast("acme epss:>0.5")) == Term("acme")
    assert isinstance(to_platform_ast(ast("acme OR epss:>0.5")), MatchAll)
    assert isinstance(to_platform_ast(ast("NOT country:DE")), MatchAll)
    assert to_platform_ast(ast('"a b"~3')) == And((Term("a"), Term("b")))


def test_validate_and_format_roundtrip():
    v = validate("acme country:DE epss:>=0.5")
    assert v["ok"] and v["errors"] == []
    bad = validate("acme (")
    assert not bad["ok"] and bad["errors"][0]["position"] == 6
    q = 'name:"acme corp" AND published:[2024 TO *] AND near:"51.5,-0.1,5km"'
    assert parse(format_query(ast(q))).ast == ast(q)

import pytest

from webcheck_pro.platform.search import (And, Fuzzy, MatchAll, Not, Or, Phrase, QueryParseError, Term, parse_query,
                                          to_query_string, transform)


# ------------------------------------------------------------- parser (pure) --
def test_parser_precedence_and_implicit_and():
    ast = parse_query('a b OR c AND NOT d')
    assert ast == Or((And((Term("a"), Term("b"))), And((Term("c"), Not(Term("d"))))))


def test_parser_phrases_prefix_fields_groups():
    ast = parse_query('"exact  phrase" pre* vendor:Acme title:"Annual report" -(x OR y) tag:(a OR b)')
    assert ast == And((Phrase("exact phrase"), Term("pre", prefix=True), Term("Acme", "vendor"),
                       Phrase("Annual report", "title"), Not(Or((Term("x"), Term("y")))),
                       Or((Term("a", "tag"), Term("b", "tag")))))


def test_parser_fuzzy_and_aliases():
    assert parse_query("smith~2") == Fuzzy("smith", 2)
    assert parse_query("smith~") == Fuzzy("smith", 1)
    assert parse_query("text:foo") == Term("foo")
    assert parse_query("content:foo") == Term("foo", "body")


def test_parser_edge_cases():
    assert parse_query("") == MatchAll()
    assert parse_query("   ") == MatchAll()
    assert parse_query("!!!") == MatchAll()
    assert parse_query("https://example.com/x") == Term("https://example.com/x")
    assert parse_query("a-b") == Term("a-b")
    for bad in ['"open', "(a OR b", "a OR", "a )"]:
        with pytest.raises(QueryParseError):
            parse_query(bad)
    with pytest.raises(QueryParseError):
        parse_query("x " * 1500)
    with pytest.raises(QueryParseError, match="complex"):
        parse_query("x " * 201)


def test_transform_and_render():
    ast = parse_query("colour~ AND red")
    expanded = transform(ast, lambda n: Or((Term("colour"), Term("color"))) if isinstance(n, Fuzzy) else n)
    assert expanded == And((Or((Term("colour"), Term("color"))), Term("red")))
    assert to_query_string(expanded) == "((colour OR color) AND red)"


# --------------------------------------------------------- both backends --
DOCS = [
    ("web", "1", "Acme annual report", "Acme Corporation published its annual report on renewable energy.",
     {"host": "acme.example", "tags": ["energy", "Report"], "country": "US"}),
    ("web", "2", "Globex security advisory", "Globex disclosed a critical vulnerability in its VPN appliance.",
     {"host": "globex.example", "tags": ["security"], "country": "DE"}),
    ("web", "3", "Initech careers", "Initech is hiring engineers for its energy division in Berlin.",
     {"host": "initech.example", "tags": ["jobs"], "country": "DE"}),
    ("vuln", "CVE-2024-0001", "VPN appliance remote code execution", "A critical flaw lets attackers execute code.",
     {"vendor": "Globex", "cvss": 9.8}),
]


@pytest.fixture
def idx(platform):
    for ns, did, title, body, fields in DOCS:
        platform.search.index(ns, did, title=title, body=body, fields=fields, lang="en")
    for i in range(20):   # filler so that IDF is meaningful
        platform.search.index("filler", str(i), title=f"filler {i}", body="lorem ipsum dolor sit amet")
    return platform.search


def ids(res):
    return sorted(h.doc_id for h in res.items)


def test_basic_and_boolean(idx):
    assert ids(idx.search("energy")) == ["1", "3"]
    assert ids(idx.search("energy AND Berlin")) == ["3"]
    assert ids(idx.search("Acme OR Globex", namespaces=["web"])) == ["1", "2"]
    assert ids(idx.search("energy NOT Berlin")) == ["1"]
    assert ids(idx.search("energy -Berlin")) == ["1"]
    assert ids(idx.search("(Acme OR Initech) AND hiring")) == ["3"]


def test_phrase_prefix_and_columns(idx):
    assert ids(idx.search('"annual report"')) == ["1"]
    assert ids(idx.search('"report annual"')) == []
    assert ids(idx.search("vulnerab*")) == ["2"]
    assert ids(idx.search("title:careers")) == ["3"]
    assert ids(idx.search("title:energy")) == []
    assert ids(idx.search("body:Corporation OR title:advisory")) == ["1", "2"]


def test_fields_filters_and_namespaces(idx):
    assert ids(idx.search("host:globex.example")) == ["2"]
    assert ids(idx.search("tags:report")) == ["1"]             # list field, case-insensitive
    assert ids(idx.search("country:de energy")) == ["3"]
    assert ids(idx.search("host:glo*")) == ["2"]
    assert ids(idx.search("critical", filters={"vendor": "globex"})) == ["CVE-2024-0001"]
    assert ids(idx.search("critical", filters={"country": ["US", "DE"]})) == ["2"]
    assert ids(idx.search("critical", namespaces=["vuln"])) == ["CVE-2024-0001"]
    assert idx.search("", namespaces=["web"]).total == 3
    assert ids(idx.search("NOT country:de", namespaces=["web"])) == ["1"]


def test_ranking_and_highlights(idx):
    res = idx.search("energy")
    assert res.total == 2 and all(h.score > 0 for h in res.items)
    assert res.items[0].score >= res.items[1].score
    snippet = next(h for h in res.items if h.doc_id == "3").snippet_html
    assert "<mark>energy</mark>" in snippet.lower()
    t = idx.search("title:careers").items[0]
    assert "<mark>" in t.title_html
    assert "<mark>" not in t.snippet


def test_html_is_escaped(platform):
    platform.search.index("x", "evil", title="<script>alert(1)</script>", body="<img src=x onerror=alert(1)> payload")
    hit = platform.search.search("payload").items[0]
    assert "<img" not in hit.snippet_html and "&gt;" in hit.snippet_html
    assert "<script>" not in hit.title_html


def test_update_delete_pagination(idx):
    idx.index("web", "1", title="Acme renamed", body="nothing about power anymore", fields={})
    assert ids(idx.search("renewable")) == []
    assert ids(idx.search("renamed")) == ["1"]
    assert idx.delete("web", "1") is True
    assert idx.search("renamed").total == 0
    assert idx.get("web", "2").fields["host"] == "globex.example"
    page1 = idx.search("lorem", limit=7)
    page3 = idx.search("lorem", limit=7, offset=14)
    assert page1.total == 20 and len(page1.items) == 7 and len(page3.items) == 6
    assert idx.delete_namespace("filler") == 20
    assert idx.count("filler") == 0


def test_query_expander_hook(idx):
    idx.add_expander(lambda ast: transform(ast, lambda n: Or((Term("Globex"), Term("Initech")))
                                           if isinstance(n, Fuzzy) and n.text == "globx" else n))
    assert ids(idx.search("globx~ AND hiring")) == ["3"]


def test_rebuild_keeps_results(idx):
    idx.rebuild()
    assert ids(idx.search("Berlin")) == ["3"]

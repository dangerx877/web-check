"""Entity resolution: jurisdiction-scoped registry numbers and the transitive auto-link guard.

All records are synthetic test data created here.
"""

from __future__ import annotations

import pytest

from webcheck_pro.analysis.resolution import (ERRecord, find_candidates, guard_transitive_links, score_pair)


def er(i, name, ids=None, country="", jurisdiction="", cluster=None, source="s"):
    return ERRecord(i, source, name, dict(ids or {}), country=country, jurisdiction=jurisdiction, cluster_id=cluster)


# ------------------------------------------------------- scoped identifiers --
def test_company_number_in_different_jurisdictions_is_not_decisive():
    a = er(1, "Acme Trading Ltd", {"company_number": "12345678"}, country="GB")
    b = er(2, "Acme Trading Inc", {"company_number": "12345678"}, country="US", jurisdiction="us_de")
    ps = score_pair(a, b)
    assert not ps.decisive and ps.decision != "auto_link"
    assert "company_number" not in ps.features["identifier_matches"]
    assert "company_number" not in ps.features["identifier_conflicts"]


def test_company_number_without_any_jurisdiction_is_not_decisive():
    a = er(1, "Acme Trading Ltd", {"company_number": "12345678"})
    b = er(2, "Totally Different Holdings", {"company_number": "12345678"})
    ps = score_pair(a, b)
    assert not ps.decisive and ps.decision == "reject"
    assert "company_number" in ps.features["identifier_not_comparable"]
    # and they are not even blocked together on the identifier
    assert find_candidates([a, b]) == []


def test_company_number_same_jurisdiction_is_decisive_and_prescoped_values_compare():
    a = er(1, "Acme Trading Ltd", {"company_number": "12345678"}, country="GB")
    b = er(2, "ACME TRADING LIMITED", {"company_number": "GB:12345678"})       # research-adapter form
    ps = score_pair(a, b)
    assert ps.decisive and ps.decision == "auto_link"
    c = er(3, "Acme Trading Ltd", {"company_number": "87654321"}, country="GB")
    assert "company_number" in score_pair(a, c).features["identifier_conflicts"]


def test_jurisdiction_beats_country_for_us_state_registries():
    a = er(1, "Acme Inc", {"company_number": "555"}, country="US", jurisdiction="us_de")
    b = er(2, "Acme Inc", {"company_number": "555"}, country="US", jurisdiction="us_ca")
    assert not score_pair(a, b).decisive


def test_global_identifiers_stay_decisive_without_country():
    a = er(1, "Acme", {"lei": "TESTLEI0000000000001"})
    b = er(2, "Acme Holdings", {"lei": "TESTLEI0000000000001"})
    assert score_pair(a, b).decision == "auto_link"


# ------------------------------------------------------ transitive guard --
def test_guard_blocks_chain_that_joins_conflicting_leis():
    a = er(1, "Acme Widgets", {"lei": "TESTLEI000000000000A"})
    b = er(2, "Acme Widgets", {"lei": "TESTLEI000000000000A", "cik": "42"})
    c = er(3, "Acme Widgets", {"lei": "TESTLEI000000000000C", "cik": "42"})
    pairs = find_candidates([a, b, c])
    by = {(p.a, p.b): p for p in pairs}
    assert by[(1, 2)].decision == "auto_link"
    assert (2, 3) not in by or by[(2, 3)].decision != "auto_link"     # lei clash on the pair itself
    # A–C: different LEIs → conflict; nothing auto-links C into A's group
    blocked = guard_transitive_links(pairs, [a, b, c])
    linked = {(p.a, p.b) for p in pairs if p.decision == "auto_link"}
    assert linked == {(1, 2)}
    assert all(p.decision == "review" for p in blocked)


def test_guard_respects_existing_clusters():
    # 1 and 2 already form a cluster (human-confirmed); 2 has no LEI but 1 has LEI A.
    a = er(1, "Acme Widgets", {"lei": "TESTLEI000000000000A"}, cluster=7)
    b = er(2, "Acme Widgets", {"cik": "42"}, cluster=7)
    c = er(3, "Acme Widgets", {"cik": "42", "lei": "TESTLEI000000000000C"})
    p = score_pair(b, c)
    assert p.decision == "auto_link"                     # pairwise it looks decisive
    blocked = guard_transitive_links([p], [a, b, c])
    assert blocked == [p] and p.decision == "review" and not p.decisive
    assert p.features["auto_link_blocked"]["schemes"] == ["lei"]


def test_guard_allows_consistent_chains():
    a = er(1, "Acme", {"lei": "TESTLEI000000000000A"})
    b = er(2, "Acme", {"lei": "TESTLEI000000000000A", "cik": "42"})
    c = er(3, "Acme", {"cik": "42"})
    pairs = find_candidates([a, b, c])
    assert guard_transitive_links(pairs, [a, b, c]) == []
    assert {(p.a, p.b) for p in pairs if p.decision == "auto_link"} >= {(1, 2), (2, 3)}


# ------------------------------------------------------- service level --
@pytest.fixture
def svc(tmp_path):
    from webcheck_pro.analysis import get_service, register
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path / "h", migrate=False)
    register(p)
    p.migrate()
    p.ready()
    yield get_service(p)
    p.close()


def test_resolve_now_does_not_auto_merge_same_number_in_two_countries(svc):
    from webcheck_pro.analysis import Record
    svc.ingest([
        Record("organisation", "a", "Northwind Analytics Ltd", {"name": "Northwind Analytics Ltd", "country": "GB",
                                                                "company_number": "01234567"}, source="manual"),
        Record("organisation", "b", "Northwind Analytics GmbH", {"name": "Northwind Analytics GmbH", "country": "DE",
                                                                 "company_number": "01234567"}, source="import"),
        Record("organisation", "c", "Northwind Analytics Limited", {"name": "Northwind Analytics Limited",
                                                                    "country": "GB", "jurisdiction": "gb",
                                                                    "company_number": "01234567"}, source="import"),
    ], actor="t")
    st = svc.resolve_now(actor="t")
    assert st["auto_linked"] == 1                     # only the two GB records
    recs = {r["key"]: r for r in (svc.find_record("organisation", k) for k in "abc")}
    assert recs["a"]["cluster_id"] and recs["a"]["cluster_id"] == recs["c"]["cluster_id"]
    assert not recs["b"]["cluster_id"]

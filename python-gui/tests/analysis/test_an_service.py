"""AnalysisService integration tests on SQLite and PostgreSQL. All records are synthetic test data."""

import datetime as dt

import pytest

from webcheck_pro.analysis import FieldValue, Record
from webcheck_pro.analysis.query import QueryError
from webcheck_pro.analysis.service import AnalysisError, PolicyError

T0 = dt.datetime(2026, 1, 10, tzinfo=dt.timezone.utc)
T1 = dt.datetime(2026, 6, 1, tzinfo=dt.timezone.utc)
LEI = "TESTLEI0000000000001"


def org(key, name, source, observed=T0, personal=False, **fields):
    return Record("organisation", key, name, {"name": name, **fields}, source=source, observed_at=observed,
                  personal_data=personal)


def seed(svc):
    return svc.ingest([
        org("gleif:1", "Acme Widgets Ltd", "gleif", lei=LEI, country="GB", city="London", lat=51.507, lon=-0.128,
            website="https://www.acme-widgets.test", employees=120),
        org("oc:1", "ACME Widgets Limited", "opencorporates", lei=LEI, country="United Kingdom", city="Manchester"),
        org("wd:1", "Acme Widget Ltd", "wikidata", country="GB", website="acme-widgets.test", employees=130),
        org("man:1", "Zeta Analytics GmbH", "manual", country="Germany", state="Bavaria", city="Munich",
            lat=48.137, lon=11.575, epss=0.72, published="2025-03-01"),
        org("man:2", "Northwind Traders Inc", "manual", country="US", state="CA", city="San Francisco",
            lat=37.77, lon=-122.42, epss=0.1, published="2023-07-15"),
    ], actor="tester")


def titles(res):
    return sorted(r["title"] for r in res["results"])


def test_ingest_search_basic(an):
    p, svc = an
    st = seed(svc)
    assert st["created"] == 5
    res = svc.search("acme")
    assert res["total"] == 3
    r0 = res["results"][0]
    assert r0["record_id"] and r0["entity"].startswith("r:") and "<mark>" in (r0["title_html"] + r0["snippet_html"])
    assert r0["provenance"] and all("source" in pv for pv in r0["provenance"])
    assert set(r0["facts"]) == {"verified", "unconfirmed"}
    assert 0 <= r0["confidence"] <= 1 and "relevance" in r0["explanation"]
    assert titles(svc.search("zeta OR northwind")) == ["Northwind Traders Inc", "Zeta Analytics GmbH"]
    assert svc.search("acme -limited")["total"] == 2
    with pytest.raises(QueryError):
        svc.search("acme (")


def test_post_filters(an):
    _, svc = an
    seed(svc)
    assert titles(svc.search("epss:>0.5")) == ["Zeta Analytics GmbH"]
    assert titles(svc.search("published:[2024-01-01 TO *]")) == ["Zeta Analytics GmbH"]
    assert titles(svc.search("northwind OR epss:>0.5")) == ["Northwind Traders Inc", "Zeta Analytics GmbH"]
    assert titles(svc.search("NOT epss:>0.5 epss:<1")) == ["Northwind Traders Inc"]
    assert titles(svc.search("country:Germany")) == ["Zeta Analytics GmbH"]
    assert svc.search("country:GB")["total"] == 3
    assert titles(svc.search("state:California")) == ["Northwind Traders Inc"]
    assert titles(svc.search("state:Bayern")) == ["Zeta Analytics GmbH"]
    assert titles(svc.search('city:"san francisco"')) == ["Northwind Traders Inc"]
    near = svc.search('near:"51.5,-0.12,25km"')
    assert titles(near) == ["Acme Widgets Ltd"]
    assert titles(svc.search('bbox:"47,10,49,12"')) == ["Zeta Analytics GmbH"]
    res = svc.search('near:"48,11,1000km" sort:distance')
    assert [r["title"] for r in res["results"]] == ["Zeta Analytics GmbH", "Acme Widgets Ltd"]
    assert res["results"][0]["distance_km"] < res["results"][1]["distance_km"]
    assert svc.search("acme", filters={"country": "GB"})["total"] == 3
    assert svc.search("", filters={"min_confidence": 0.99})["total"] == 0
    assert svc.search("source:wikidata")["total"] == 1


def test_proximity_and_sort(an):
    p, svc = an
    svc.ingest([Record("finding", "f1", "Report one", {"name": "Report one"}, source="crawl",
                       text="the quick brown fox jumps over the lazy dog"),
                Record("finding", "f2", "Report two", {"name": "Report two"}, source="crawl",
                       text="quick thinking saved the day; much later a fox appeared in the brown field")])
    assert titles(svc.search('"quick fox"~2', ["finding"])) == ["Report one"]
    assert svc.search('"quick fox"~20', ["finding"])["total"] == 2
    res = svc.search("report sort:title", ["finding"])
    assert [r["title"] for r in res["results"]] == ["Report one", "Report two"]
    res = svc.search("report sort:-title", ["finding"])
    assert [r["title"] for r in res["results"]] == ["Report two", "Report one"]


def test_fuzzy_alias_expansion(an):
    p, svc = an
    svc.ingest([org("x:1", "Smith Engineering", "manual"), org("x:2", "Müller Logistik", "manual"),
                org("x:3", "International Business Machines Corporation", "manual")])
    assert titles(svc.search("smyth~")) == ["Smith Engineering"]
    assert titles(svc.search("mueller~")) == ["Müller Logistik"]
    assert svc.search("ibm")["total"] == 0
    svc.add_alias(["IBM", "International Business Machines"], kind="org_alias", actor="tester")
    assert titles(svc.search("ibm")) == ["International Business Machines Corporation"]
    assert svc.list_aliases()[0]["terms"]
    assert "international business machines" in svc.search("ibm")["expanded"]
    # the expander is global: plain platform searches benefit too
    assert p.search.search("smyth~").total == 1


def test_history_as_of_and_changes(an):
    _, svc = an
    svc.ingest([org("h:1", "Acme Old Name Ltd", "companies_house", city="Leeds", observed=T0)])
    rid = svc.find_record("organisation", "h:1")["id"]
    svc.ingest([org("h:1", "Acme New Name Ltd", "companies_house", city="Leeds", observed=T1)])
    hist = svc.history(rid, "name")
    assert [h["value"] for h in hist] == ["Acme Old Name Ltd", "Acme New Name Ltd"]
    assert hist[0]["valid_to"] is not None and hist[1]["current"]
    as_of = svc.history(f"r:{rid}", "name", as_of=dt.datetime(2026, 3, 1, tzinfo=dt.timezone.utc))
    assert [h["value"] for h in as_of] == ["Acme Old Name Ltd"]
    assert [h["value"] for h in svc.history(rid, "name", as_of="2026-07-01")] == ["Acme New Name Ltd"]
    assert len(svc.history(rid, "city")) == 1          # unchanged value: still one row
    feed = svc.changes(dt.datetime(2000, 1, 1, tzinfo=dt.timezone.utc), field="name")
    kinds = sorted(c["change"] for c in feed)
    assert kinds == ["added", "superseded"]
    assert svc.get_record(rid)["title"] == "Acme New Name Ltd"


def test_entity_resolution_queue_and_merge(an):
    p, svc = an
    seed(svc)
    svc.ingest([org("pp:1", "Acme Widgets Ltd", "github", personal=True),
                org("pp:2", "Acme Widgets Ltd", "orcid", personal=True)])
    out = svc.resolve_now("organisation", actor="tester")
    assert out["auto_linked"] == 1 and out["excluded_personal"] == 2
    gl = svc.find_record("organisation", "gleif:1")
    oc = svc.find_record("organisation", "oc:1")
    wd = svc.find_record("organisation", "wd:1")
    assert gl["cluster_id"] and gl["cluster_id"] == oc["cluster_id"]       # decisive LEI match
    assert wd["cluster_id"] is None                                        # similar name -> queued only
    pending = svc.list_candidates("pending")
    assert pending and all(c["status"] == "pending" for c in pending)
    pp_ids = {svc.find_record("organisation", k)["id"] for k in ("pp:1", "pp:2")}
    for c in svc.list_candidates(None):
        assert not ({c["record_a"]["id"], c["record_b"]["id"]} & pp_ids)
    expl = pending[0]["explanation"]
    assert "contributions" in expl["features"] and expl["decision"] == "review"
    with pytest.raises(PolicyError):
        svc.merge(sorted(pp_ids), actor="tester")
    # confirm -> merged; rerun does not re-queue decided pairs
    cand = next(c for c in pending if wd["id"] in (c["record_a"]["id"], c["record_b"]["id"]))
    m = svc.confirm_candidate(cand["id"], actor="reviewer", note="same company")
    assert svc.get_candidate(cand["id"])["status"] == "confirmed"
    assert svc.find_record("organisation", "wd:1")["cluster_id"] == gl["cluster_id"] == m["cluster_id"]
    ent = svc.entity(m["entity"])
    assert len(ent["records"]) == 3
    names = {x for v in (ent["facts"]["verified"].get("name", []) + ent["facts"]["unconfirmed"].get("name", []))
             for x in v["variants"]}
    assert names == {"Acme Widgets Ltd", "ACME Widgets Limited", "Acme Widget Ltd"}   # all source values kept
    # unmerge restores the previous membership exactly
    svc.unmerge(m["event_id"], actor="reviewer", reason="test")
    assert svc.find_record("organisation", "wd:1")["cluster_id"] is None
    assert svc.find_record("organisation", "gleif:1")["cluster_id"] == gl["cluster_id"]
    assert svc.get_candidate(cand["id"])["status"] == "pending"
    with pytest.raises(AnalysisError):
        svc.unmerge(m["event_id"], actor="reviewer")
    svc.reject_candidate(cand["id"], actor="reviewer", note="no")
    again = svc.resolve_now("organisation", actor="tester")
    assert svc.get_candidate(cand["id"])["status"] == "rejected" and again["queued"] == 0
    actions = {e.action for e in p.audit.query(action="analysis.*", limit=200)}
    assert {"analysis.merge", "analysis.unmerge", "analysis.candidate.reject", "analysis.resolve"} <= actions
    assert p.audit.verify_chain().ok


def test_split_and_unmerge_identifier_link(an):
    _, svc = an
    seed(svc)
    svc.resolve_now()
    gl = svc.find_record("organisation", "gleif:1")
    svc.split(gl["id"], actor="tester", reason="wrong")
    assert svc.find_record("organisation", "gleif:1")["cluster_id"] is None
    assert svc.find_record("organisation", "oc:1")["cluster_id"] is None


def test_conflicts_and_confidence(an):
    p, svc = an
    seed(svc)
    svc.resolve_now()
    gl = svc.find_record("organisation", "gleif:1")
    conf_before = gl["confidence"]
    conflicts = svc.list_conflicts("open", entity=f"c:{gl['cluster_id']}")
    by_field = {c["field"]: c for c in conflicts}
    assert "city" in by_field and by_field["city"]["severity"] == "medium"
    vals = {v["value"] for v in by_field["city"]["values"]}
    assert vals == {"London", "Manchester"}
    assert all(s["source"] for v in by_field["city"]["values"] for s in v["sources"])
    assert "lei" not in by_field and "country" not in by_field      # equal after normalisation
    facts = svc.entity(f"c:{gl['cluster_id']}")["facts"]
    london = next(v for v in facts["unconfirmed"]["city"] if v["value"] == "London")
    assert london["explanation"]["competing_sources"] == 1
    c = svc.resolve_conflict(by_field["city"]["id"], "pick", value="London", actor="reviewer", note="registry")
    assert c["status"] == "resolved" and c["resolution"]["value"] == "London"
    facts = svc.entity(f"c:{gl['cluster_id']}")["facts"]
    assert [v["value"] for v in facts["verified"]["city"]] == ["London"]
    manchester = next(v for v in facts["unconfirmed"]["city"] if v["value"] == "Manchester")
    assert manchester["confidence"] < london["confidence"]
    assert svc.find_record("organisation", "gleif:1")["confidence"] >= conf_before
    with pytest.raises(AnalysisError):
        svc.resolve_conflict(by_field["city"]["id"], "pick", value="Paris", actor="x")
    svc.resolve_conflict(by_field["city"]["id"], "annotate", note="checked", actor="reviewer")
    assert svc.list_conflicts(None, entity=f"c:{gl['cluster_id']}")
    # identifier conflicts are high severity
    svc.ingest([org("i:1", "Beta Corp", "gleif", lei="TESTLEI0000000000002"),
                org("i:2", "Beta Corporation", "sec_edgar", lei="TESTLEI0000000000003")])
    ids = [svc.find_record("organisation", k)["id"] for k in ("i:1", "i:2")]
    svc.merge(ids, actor="reviewer", reason="manual")
    high = svc.list_conflicts("open", severity="high")
    assert any(x["field"] == "lei" for x in high)
    assert any(e.action == "analysis.conflict.pick" for e in p.audit.query(action="analysis.conflict.*"))


def test_reliability(an):
    _, svc = an
    seed(svc)
    assert svc.get_reliability("gleif")["grade"] == "A"
    assert svc.get_reliability("unknown-src")["effective"] == 0.5
    r = svc.set_reliability("wikidata", grade="D", credibility=4, actor="admin")
    assert r["configured"] and r["base"] == pytest.approx(0.4)
    with pytest.raises(ValueError):
        svc.set_reliability("x", grade="Z", actor="admin")
    svc.ingest([org("gleif:1", "Acme Widgets Ltd", "gleif", observed=T1)])
    svc.resolve_now()
    svc.merge([svc.find_record("organisation", k)["id"] for k in ("gleif:1", "wd:1")], actor="admin")
    out = svc.update_reliability(actor="admin", now=T1)
    assert out["sources"] >= 2
    rel = {x["source"]: x for x in svc.list_reliability()}
    assert rel["gleif"]["agree"] > 0
    assert any(rel[s]["disagree"] > 0 for s in ("opencorporates", "wikidata"))


def test_saved_search_detects_new_results(an):
    p, svc = an
    seed(svc)
    ss = svc.create_saved_search("acme watch", "acme country:GB", owner="alice", schedule="17 6 * * *")
    assert p.scheduler.get(f"analysis.saved_search.{ss['id']}") is not None
    first = svc.run_saved_search(ss["id"])
    assert first["baseline"] and first["total"] == 3 and not first["notified"]
    assert svc.run_saved_search(ss["id"])["new_count"] == 0
    svc.ingest([org("new:1", "Acme Widgets Scotland Ltd", "companies_house", country="GB")])
    again = svc.run_saved_search(ss["id"])
    assert again["new_count"] == 1 and again["notified"]
    assert again["new"][0]["title"] == "Acme Widgets Scotland Ltd"
    assert any(n["category"] == "analysis.saved_search" for n in (x.__dict__ if hasattr(x, "__dict__") else x
                                                                 for x in p.notifications.list()))
    upd = svc.update_saved_search(ss["id"], actor="alice", schedule="")
    assert upd["schedule"] == "" and p.scheduler.get(f"analysis.saved_search.{ss['id']}") is None
    assert [s["name"] for s in svc.list_saved_searches("alice")] == ["acme watch"]
    with pytest.raises(QueryError):
        svc.create_saved_search("bad", "acme (", owner="alice")
    assert svc.delete_saved_search(ss["id"], actor="alice")


def test_search_history_and_jobs(an):
    p, svc = an
    seed(svc)
    svc.search("acme", actor="alice")
    svc.search("zeta", actor="bob")
    assert [h["query"] for h in svc.search_history("alice")] == ["acme"]
    jid = svc.resolve("organisation", actor="alice")
    from webcheck_pro.platform.worker import Worker
    Worker(p, concurrency=1).run_until_idle(timeout=60)
    job = p.jobs.get(jid)
    assert job.status == "succeeded", job.error
    assert job.result["auto_linked"] == 1
    assert svc.clear_search_history("alice", actor="alice") == 1

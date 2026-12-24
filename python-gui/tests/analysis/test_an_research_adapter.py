"""Research records plug into analysis (synthetic test data only)."""

import datetime as dt

import pytest

from webcheck_pro.analysis.research_adapter import ResearchDBProvider, org_to_record, role_to_record
from webcheck_pro.platform.privacy import Provenance

research = pytest.importorskip("webcheck_pro.research.records")


def _org(source, sid, name, **kw):
    prov = Provenance(source, url=f"https://registry.test/{sid}",
                      retrieved_at=dt.datetime(2026, 5, 1, tzinfo=dt.timezone.utc), reliability=0.9)
    return research.OrgRecord(source=source, source_id=sid, name=name, provenance=prov, **kw)


def test_org_and_role_conversion():
    o = _org("gleif", "L1", "Testco Holdings Ltd", identifiers={"lei": "TESTLEI0000000000009", "company_number": "123"},
             jurisdiction="GB", country="GB", verification="verified", websites=["https://testco.test"],
             addresses=[research.Address(type="registered", lines=["1 Test St"], city="Leeds", postal_code="LS1 1AA",
                                         country="GB")])
    r = org_to_record(o)
    fv = r.field_values()
    assert r.key == "gleif:L1" and not r.personal_data
    assert fv["lei"][0].value == "TESTLEI0000000000009" and fv["company_number"][0].value == "GB:123"
    assert fv["name"][0].verification == "verified" and fv["name"][0].url.endswith("/L1")
    assert fv["postcode"][0].value == "LS1 1AA"
    role = research.RoleRecord(person_name="A Person", role_title="Director", role_kind="director",
                               organisation=o.ref(), provenance=o.provenance, person_ref="off-1")
    rr = role_to_record(role)
    assert rr.personal_data and rr.record_type == "role" and rr.key.startswith("gleif:off-1")


def test_research_records_resolve(an):
    p, svc = an
    a = _org("gleif", "L1", "Testco Holdings Ltd", identifiers={"lei": "TESTLEI0000000000009"}, country="GB")
    b = _org("sec_edgar", "C1", "TESTCO HOLDINGS LIMITED", identifiers={"lei": "TESTLEI0000000000009"}, country="GB")
    c = _org("wikidata", "Q1", "Testco Holding Ltd", country="GB")
    role = research.RoleRecord(person_name="A Person", role_title="Director", role_kind="director",
                               organisation=a.ref(), provenance=a.provenance)
    svc.ingest([org_to_record(a), org_to_record(b), org_to_record(c), role_to_record(role)])
    out = svc.resolve_now()
    assert out["auto_linked"] == 1 and out["queued"] >= 1
    assert svc.search("testco verified:false", ["organisation"])["total"] == 3


def test_db_provider_reads_research_tables(tmp_path):
    from webcheck_pro.analysis import get_service, register
    from webcheck_pro.platform.security import Principal
    from webcheck_pro.platform.services import Platform
    rmod = pytest.importorskip("webcheck_pro.research")
    p = Platform.for_testing(tmp_path / "r", migrate=False)
    try:
        rmod.register(p)
        register(p)
        p.migrate()
        p.ready()
        svc = get_service(p)
        assert "research" in svc.providers()
        bundle = research.OrgBundle(organisation=_org("gleif", "L1", "Testco Holdings Ltd",
                                                      identifiers={"lei": "TESTLEI0000000000009"}, country="GB",
                                                      verification="verified"))
        p.research.save_bundle(bundle, principal=Principal.system())
        recs = list(ResearchDBProvider().iter_records(p))
        assert len(recs) == 1 and recs[0].key.startswith("research:")
        assert recs[0].field_values()["lei"][0].source == "gleif"
        res = svc.sync(["research"])
        assert res["research"]["records"] == 1
        hit = svc.search("testco", ["organisation"])["results"][0]
        assert hit["verified"] and hit["record_type"] == "organisation"
    finally:
        p.close()


def test_confirmed_merge_goes_through_research(tmp_path):
    from webcheck_pro.analysis import get_service, register
    from webcheck_pro.analysis.service import AnalysisError, PolicyError
    from webcheck_pro.platform.security import Principal
    from webcheck_pro.platform.services import Platform
    from webcheck_pro.research.models import ResearchOrganisation
    rmod = pytest.importorskip("webcheck_pro.research")
    p = Platform.for_testing(tmp_path / "m", migrate=False)
    try:
        rmod.register(p)
        register(p)
        p.migrate()
        p.ready()
        svc = get_service(p)
        for src, sid, name in (("gleif", "L1", "Mergeco Industries Ltd"), ("wikidata", "Q9", "Mergeco Industries Limited")):
            p.research.save_bundle(research.OrgBundle(organisation=_org(src, sid, name, country="GB")),
                                   principal=Principal.system())
        svc.sync(["research"])
        with pytest.raises(PolicyError):
            svc.resolve_now("role")
        out = svc.resolve_now("organisation")
        assert out["queued"] == 1 and out["auto_linked"] == 0
        cand = svc.list_candidates()[0]
        m = svc.confirm_candidate(cand["id"], actor="reviewer")
        keep = m["research_merged_into"]
        with p.db.session_scope(readonly=True) as s:
            gone = [o for o in s.query(ResearchOrganisation).all() if o.merged_into_id == keep]
        assert len(gone) == 1
        with pytest.raises(AnalysisError, match="permanent"):
            svc.unmerge(m["event_id"], actor="reviewer")
        res = svc.sync(["research"])
        assert res["research"]["retired"] == 1
        assert svc.find_record("organisation", f"research:{gone[0].id}") is None
        kept = svc.find_record("organisation", f"research:{keep}")
        names = {v["value"] for b in ("verified", "unconfirmed") for v in kept["facts"][b].get("name", [])}
        assert names                                       # both sources' names now on the kept org
        assert {"gleif", "wikidata"} <= set(kept["sources"])
    finally:
        p.close()

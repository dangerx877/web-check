"""ResearchService: parallel search, save/merge with provenance, policy enforcement, privacy, workspaces,
jobs, viz data, CLI. DB tests run on SQLite and PostgreSQL."""

from __future__ import annotations

import inspect

import httpx
import pytest

from webcheck_pro.platform.security import PermissionDenied, Principal
from webcheck_pro.research import ResearchService, WorkspaceAccessDenied
from webcheck_pro.research.models import ResearchRole, ResearchSourceRecord

from research_helpers import fixture_json  # noqa: E402
from test_research_connectors import ch_routes, sec_routes, SEC_UA  # noqa: E402

GLEIF = "https://api.gleif.org/api/v1/lei-records"
LEI = "HWUPKR0MPOU8FGXBT394"


def gleif_routes(router):
    router.add(GLEIF, json_file="gleif_search.json")
    router.add(f"{GLEIF}/{LEI}", json_file="gleif_record.json")
    router.add(f"{GLEIF}/{LEI}/direct-parent", json_file="gleif_parent.json")
    router.add(f"{GLEIF}/{LEI}/direct-children", json_file="gleif_children.json")


def analyst(name="ann"):
    return Principal(name, None, ("analyst",), frozenset({"research:run", "research:read", "data:read"}))


# --------------------------------------------------------------------------------------- search --
def test_parallel_search_reports_states(rp, router):
    gleif_routes(router)
    events = []
    out = rp.research.search_organisations("apple", sources=["gleif", "companies_house", "sec_edgar", "nope"],
                                           progress=lambda f, m: events.append((f, m)))
    r = out.results
    assert r["gleif"].state == "ok" and r["gleif"].records[0].identifiers["lei"] == LEI
    assert r["companies_house"].state == "not_configured" and r["companies_house"].records == []
    assert r["sec_edgar"].state == "not_configured"
    assert r["nope"].state == "unsupported"
    assert len(events) == 4 and events[-1][0] == 1.0
    assert rp.audit.query(action="research.search")
    d = out.to_dict()
    from webcheck_pro.research import SearchOutcome
    assert SearchOutcome.from_dict(d).records[0].name == "APPLE INC."


def test_source_error_isolated(rp, router):
    router.add(GLEIF, (500, {"content-type": "application/json"}, b'{"errors":[{"title":"boom"}]}'))
    out = rp.research.search_organisations("apple", sources=["gleif"])
    assert out.results["gleif"].state == "error" and "HTTP 500" in out.results["gleif"].message


def test_permissions_required(rp):
    viewer = Principal("v", None, ("viewer",), frozenset({"research:read"}))
    with pytest.raises(PermissionDenied):
        rp.research.search_organisations("x", principal=viewer)


# ------------------------------------------------------------------------------------ save/merge --
def test_save_merge_provenance_and_conflicts(rp, router):
    gleif_routes(router)
    sec_routes(router)
    rp.config.set("connectors.sec_edgar.user_agent", SEC_UA)
    svc: ResearchService = rp.research
    oid = svc.save_bundle(svc.fetch_organisation("gleif", LEI))
    org = svc.get_organisation(oid)
    assert org["name"] == "APPLE INC." and org["verification"] == "verified"
    name_fact = org["facts"]["name"][0]
    assert name_fact["source"] == "gleif" and name_fact["source_record_id"] and name_fact["reliability"] == 0.9
    rels = {(r["kind"], r["direction"], r["other_name"]) for r in org["relationships"]}
    assert ("direct_parent", "incoming", "FRUIT HOLDINGS LTD") in rels
    # SEC record for the same company: different identifiers → separate org; merge (human-verified)
    sid = svc.save_bundle(svc.fetch_organisation("sec_edgar", "320193"))
    assert sid != oid
    keep = svc.merge_organisations(oid, sid, reason="same LEI holder")
    merged = svc.get_organisation(keep)
    assert {f["source"] for f in merged["facts"]["name"]} == {"gleif", "sec_edgar"}
    conflict_fields = {c["field"] for c in merged["conflicts"]}
    assert "name" not in conflict_fields                 # "APPLE INC." / "Apple Inc." normalise equal
    assert "legal_form" in conflict_fields               # "H1UM" (GLEIF ELF) vs "operating" (SEC) kept side by side
    assert "cik" in merged["identifiers"] and "lei" in merged["identifiers"]
    assert svc.get_organisation(sid)["id"] == keep                           # follows merged_into
    # re-saving SEC data now resolves to the merged org by identifier
    assert svc.save_bundle(svc.fetch_organisation("sec_edgar", "320193")) == keep
    hits = svc.search_records("apple")
    assert [h["id"] for h in hits["items"]] == [keep] or keep in [h["id"] for h in hits["items"]]
    assert sid not in [h["id"] for h in hits["items"]]
    # raw source records stored separately with hashes
    with rp.db.session_scope(readonly=True) as s:
        srs = s.query(ResearchSourceRecord).filter_by(connector="sec_edgar", entity_type="organisation").all()
        assert len(srs) == 1 and len(srs[0].sha256) == 64
    # correction retracts and adds a manual verified value
    fid = merged["facts"]["status"][0]["id"]
    svc.correct_fact(fid, "inactive", note="registry update")
    st = svc.get_organisation(keep)["facts"]["status"]
    assert {(f["value"], f["verification"]) for f in st} >= {("inactive", "verified")}
    assert any(f["verification"] == "retracted" for f in st)


def test_viz_data_shapes(rp, router):
    from webcheck_pro import viz
    gleif_routes(router)
    svc = rp.research
    oid = svc.save_bundle(svc.fetch_organisation("gleif", LEI))
    g = svc.relationship_graph(oid)
    assert len(g["nodes"]) == 3 and len(g["edges"]) == 2
    assert "<html" in viz.build_graph_html(g["nodes"], g["edges"], groups=g["groups"]).lower()
    tree = svc.ownership_tree(oid)
    assert tree["name"] == "FRUIT HOLDINGS LTD" and tree["children"][0]["name"] == "APPLE INC."
    assert tree["children"][0]["children"][0]["name"] == "APPLE OPERATIONS IRELAND LTD"
    assert "<html" in svc.ownership_tree_html(oid).lower()
    tl = svc.timeline(oid)
    assert {"founded", "registration"} <= {e["category"] for e in tl}
    assert "<html" in svc.timeline_html(oid).lower()
    assert svc.locations([oid]) == []       # GLEIF publishes no coordinates; nothing invented


def test_locations_and_geocoding(rp, router):
    router.add("https://bakery.example/robots.txt", (404, {}, b""))
    router.add("https://bakery.example/", text_file="website.html")
    router.add("https://nominatim.openstreetmap.org/search",
               (200, {"content-type": "application/json"}, b'[{"lat":"51.6","lon":"-0.2","display_name":"London"}]'))
    svc = rp.research
    oid = svc.save_bundle(svc.fetch_organisation("company_website", "https://bakery.example/"))
    pts = svc.locations([oid])
    assert pts and pts[0]["lat"] == 51.5 and pts[0]["label"] == "Example Bakery Ltd"
    assert rp.connectors.get("nominatim").status().state.value == "not_configured"   # needs http.contact
    rp.config.http.contact = "ops@example.org"
    assert svc.geocode_organisation(oid) == 0          # address already has coordinates
    assert "<html" in svc.map_html([oid]).lower()


# ------------------------------------------------------------------------------- people policy --
def test_no_person_search_api():
    """There is no method to search individuals by name/location across sources."""
    names = [n for n, _ in inspect.getmembers(ResearchService, inspect.isfunction)]
    for n in names:
        assert not any(w in n for w in ("person_search", "search_person", "search_people", "find_person",
                                        "people_search", "search_individual", "lookup_person"))
    sig = inspect.signature(ResearchService.search_records)
    assert "role" not in str(sig.parameters["types"].default)
    # the only individual lookups take exact identifiers (or NPI full name + state for licence verification)
    assert set(inspect.signature(ResearchService.fetch_github_user).parameters) == {"self", "login", "principal"}
    assert set(inspect.signature(ResearchService.fetch_orcid).parameters) == {"self", "orcid", "principal"}
    for cls_name in ("LinkedIn", "Facebook"):
        from webcheck_pro.research import connectors
        assert not any(cls_name.lower() in c.name for c in connectors.ALL_CONNECTORS)


def test_personal_records_excluded_without_approval(rp, router):
    ch_routes(router)
    svc = rp.research
    rp.connectors.get("companies_house").set_credential("api_key", "k")
    b = svc.fetch_organisation("companies_house", "00445790")
    assert b.roles == []
    oid = svc.save_bundle(b)
    assert svc.roles_for_organisation(oid) == []
    # a bundle smuggling role records (e.g. built by another component) is filtered on save
    rp.connectors.approve("companies_house_people")
    full = svc.fetch_organisation("companies_house", "00445790")
    assert full.roles
    rp.connectors.revoke("companies_house_people")
    svc.save_bundle(full)
    assert svc.roles_for_organisation(oid) == []
    assert all(not e["personal_data"] for e in svc.get_organisation(oid)["facts"].get("event", []))


def test_roles_never_merged_across_sources(rp, router):
    ch_routes(router)
    router.add("https://api.opencorporates.com/v0.4/companies/gb/00445790", json_file="oc_company.json")
    for c in ("companies_house_people", "opencorporates_people"):
        rp.connectors.approve(c)
    rp.connectors.get("companies_house").set_credential("api_key", "k")
    rp.connectors.get("opencorporates").set_credential("api_token", "t")
    svc = rp.research
    a = svc.save_bundle(svc.fetch_organisation("companies_house", "00445790"))
    b = svc.save_bundle(svc.fetch_organisation("opencorporates", "gb/00445790"))
    assert a == b                                   # the organisation is resolved (uk_company_number)
    roles = svc.roles_for_organisation(a)
    murphy = [r for r in roles if "MURPHY" in r["person_name"].upper()]
    assert len(murphy) == 2 and {r["source"] for r in murphy} == {"companies_house", "opencorporates"}


# ------------------------------------------------------------------------------------- privacy --
def test_erasure_access_correction_retention(rp, router):
    ch_routes(router)
    router.add("https://api.openalex.org/works", json_file="oa_works.json")
    rp.connectors.approve("companies_house_people")
    rp.connectors.approve("openalex_people")
    rp.connectors.get("companies_house").set_credential("api_key", "k")
    svc = rp.research
    oid = svc.save_bundle(svc.fetch_organisation("companies_house", "00445790"))
    svc.save_publications(rp.connectors.get("openalex").search_publications("open access"))
    assert rp.search.search('"MURPHY Ken"', namespaces=["research_role"]).total == 1
    # access request
    rid = rp.privacy.submit_request("access", "MURPHY, Ken")
    res = rp.privacy.execute_request(rid).result["research_roles"]
    assert any(x["type"] == "role" for x in res) and any(x["type"] == "event" for x in res)
    # correction
    rid = rp.privacy.submit_request("correction", "LEWIS, Dave", details="role_title=Non-executive director")
    assert rp.privacy.execute_request(rid).result["research_roles"]["affected"] == 1
    assert any(r["role_title"] == "Non-executive director" and r["verification"] == "verified"
               for r in svc.roles_for_organisation(oid))
    # erasure: roles, index entries, personal source records, personal events, author names
    rid = rp.privacy.submit_request("erasure", "MURPHY, Ken")
    assert rp.privacy.execute_request(rid).status == "completed"
    assert not [r for r in svc.roles_for_organisation(oid) if "MURPHY" in r["person_name"]]
    assert rp.search.search('"MURPHY Ken"', namespaces=["research_role"]).total == 0
    with rp.db.session_scope(readonly=True) as s:
        assert not [x for x in s.query(ResearchSourceRecord).all() if "MURPHY" in str(x.payload)]
    assert not [e for e in svc.get_organisation(oid)["facts"]["event"] if "MURPHY" in str(e["value"])]
    rid = rp.privacy.submit_request("erasure", "Heather Piwowar")
    rp.privacy.execute_request(rid)
    pubs = svc.publications_for_organisation(oid) or []
    from webcheck_pro.research.models import ResearchPublication
    with rp.db.session_scope(readonly=True) as s:
        assert all(p.authors == [] for p in s.query(ResearchPublication).all())
    # retention
    import datetime as dt
    rp.config.privacy.retention_days["research_roles"] = 1
    n = rp.privacy.purge_expired(["research_roles"], now=dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=3))
    assert n["research_roles"] >= 1
    with rp.db.session_scope(readonly=True) as s:
        assert s.query(ResearchRole).count() == 0
    assert isinstance(pubs, list)


# ---------------------------------------------------------------------------------- workspaces --
def test_workspaces_acl_and_saved_searches(rp, router):
    gleif_routes(router)
    svc = rp.research
    ann, bob = analyst("ann"), analyst("bob")
    ws = svc.create_workspace("Supplier review", purpose="due diligence", principal=ann)
    oid = svc.save_bundle(svc.fetch_organisation("gleif", LEI, principal=ann), workspace_id=ws, principal=ann)
    svc.add_to_workspace(ws, "note", note="check parent", principal=ann)
    assert [w["id"] for w in svc.list_workspaces(principal=bob)] == []
    with pytest.raises(WorkspaceAccessDenied):
        svc.get_workspace(ws, principal=bob)
    svc.share_workspace(ws, "user:bob", "read", principal=ann)
    w = svc.get_workspace(ws, principal=bob)
    assert {i["type"] for i in w["items"]} == {"organisation", "note"} and w["access"] == "read"
    with pytest.raises(WorkspaceAccessDenied):
        svc.add_to_workspace(ws, "note", note="x", principal=bob)
    with pytest.raises(WorkspaceAccessDenied):
        svc.share_workspace(ws, "user:bob", "write", principal=bob)
    assert [o["id"] for o in svc.list_organisations(workspace_id=ws, principal=bob)] == [oid]
    sid = svc.save_search("apple LEI", "apple", {"sources": ["gleif"], "evil": 1}, workspace_id=ws, principal=ann)
    out = svc.run_saved_search(sid, principal=bob)
    assert out.results["gleif"].state == "ok"
    assert svc.list_saved_searches(workspace_id=ws, principal=bob)[0]["last_result_count"] == 1
    assert "evil" not in svc.list_saved_searches(workspace_id=ws, principal=ann)[0]["params"]
    svc.delete_workspace(ws, principal=ann)
    actions = {e.action for e in rp.audit.query(action="research.workspace.*")}
    assert {"research.workspace.create", "research.workspace.add", "research.workspace.share",
            "research.workspace.delete"} <= actions
    assert rp.audit.verify_chain().ok


# --------------------------------------------------------------------------------- directories --
def test_approved_directory(rp, router):
    router.add("https://assoc.example/robots.txt", (200, {"content-type": "text/plain"}, b"User-agent: *\nDisallow: /admin\n"))
    router.add("https://assoc.example/members/list", text_file="directory.html")
    svc = rp.research
    rules = {"mode": "css", "entry": "li.member", "entity": "person",
             "fields": {"name": ".name", "role": ".title", "organisation": ".org", "url": "a.profile@href"}}
    with pytest.raises(PermissionDenied):
        svc.register_directory("assoc", "Assoc", "https://assoc.example", ["/members/*"], rules, principal=analyst())
    with pytest.raises(ValueError):
        svc.register_directory("assoc", "Assoc", "http://assoc.example", ["/members/*"], rules)
    svc.register_directory("assoc", "Engineers Assoc", "https://assoc.example", ["/members/*"], rules)
    with pytest.raises(Exception, match="terms"):
        svc.fetch_directory_page("assoc", "https://assoc.example/members/list")
    svc.register_directory("assoc", "Engineers Assoc", "https://assoc.example", ["/members/*", "/admin/*"], rules,
                           acknowledge_terms=True)
    with pytest.raises(Exception, match="approved_directory_people"):
        svc.fetch_directory_page("assoc", "https://assoc.example/members/list")
    rp.connectors.approve("approved_directory_people")
    with pytest.raises(Exception, match="outside"):
        svc.fetch_directory_page("assoc", "https://evil.example/members/list")
    with pytest.raises(Exception, match="robots"):
        svc.fetch_directory_page("assoc", "https://assoc.example/admin/x")
    res = svc.fetch_directory_page("assoc", "https://assoc.example/members/list")
    assert [r["person_name"] for r in res["roles"]] == ["Dr Alice Example", "Bob Sample"]
    assert res["roles"][0]["person_ref"] == "https://assoc.example/members/alice"
    assert "home.example" not in str(res)                  # e-mails are never extracted
    assert svc.list_directories()[0]["terms_acknowledged_by"] == "local"


# ------------------------------------------------------------------------------------ jobs + cli --
def test_jobs(rp, router):
    from webcheck_pro.platform.worker import Worker
    gleif_routes(router)
    jid = rp.research.enqueue_search("apple", sources=["gleif"])
    fid = rp.research.enqueue_fetch("gleif", LEI)
    Worker(rp).run_until_idle(30)
    job = rp.jobs.get(jid)
    assert job.status == "succeeded" and job.result["results"]["gleif"]["state"] == "ok"
    assert rp.jobs.events_since(jid, 0)
    f = rp.jobs.get(fid)
    assert f.status == "succeeded" and rp.research.get_organisation(f.result["org_id"])["name"] == "APPLE INC."
    rid = rp.jobs.enqueue("research.refresh", {"max_orgs": 5})
    Worker(rp).run_until_idle(30)
    assert rp.jobs.get(rid).result["refreshed"] >= 1
    assert any(s.name == "research.refresh" for s in rp.scheduler.list())


def test_cli_commands(srp, router, capsys):
    gleif_routes(router)
    cli = srp.cli
    for name in ("research-search", "research-show", "workspace", "research-directory", "research-verify-provider"):
        assert name in cli
    import argparse

    def run(cmd, *argv):
        c = cli.get(cmd)
        ap = argparse.ArgumentParser()
        c.configure(ap)
        return c.handler(srp, ap.parse_args(list(argv)))
    assert run("research-search", "apple", "--sources", "gleif,companies_house") == 0
    out = capsys.readouterr().out
    assert "APPLE INC." in out and "not_configured" in out
    assert run("research-show", "gleif", LEI, "--save") == 0
    assert run("workspace", "create", "WS1") == 0
    ws_id = int(capsys.readouterr().out.strip().splitlines()[-1])
    assert run("workspace", "add", str(ws_id), "note", "--note", "hello") == 0
    assert run("workspace", "list") == 0
    assert "WS1" in capsys.readouterr().out
    assert run("research-show", "companies_house", "00445790") == 1     # not configured → clear error


@pytest.mark.live
def test_live_gleif(tmp_path):
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path, migrate=False)
    p.load_plugins(["webcheck_pro.research"])
    p.migrate()
    p.ready()
    try:
        recs, _ = p.connectors.get("gleif").search_organisations("Apple Inc", limit=3)
        assert recs
    finally:
        p.close()

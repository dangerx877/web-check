"""Connector parsing + HTTP behaviour against real-format fixtures (httpx.MockTransport)."""

from __future__ import annotations

import httpx
import pytest

from webcheck_pro.platform.connectors import ConnectorNotReady
from webcheck_pro.research.connectors import (ResearchAuthError, ResearchError, ResearchInputError,
                                              ResearchRateLimited)
from webcheck_pro.research.connectors.gleif import valid_lei
from webcheck_pro.research.connectors.nppes import valid_npi
from webcheck_pro.research.connectors.scholarly import valid_orcid

from research_helpers import fixture_json  # noqa: E402

SEC_UA = "Example Research Ltd research@example.org"


def sec_routes(router):
    router.add("https://www.sec.gov/files/company_tickers.json", json_file="sec_company_tickers.json")
    router.add("https://efts.sec.gov/LATEST/search-index", json_file="sec_fts.json")
    router.add("https://data.sec.gov/submissions/CIK0000320193.json", json_file="sec_submissions.json")
    router.add("https://www.sec.gov/Archives/edgar/data/320193/000114036124040001/form4.xml", text_file="sec_form4.xml")


# ------------------------------------------------------------------------------------------ SEC --
def test_sec_requires_user_agent(srp, router):
    sec_routes(router)
    conn = srp.connectors.get("sec_edgar")
    assert conn.status().state.value == "not_configured"
    with pytest.raises(ConnectorNotReady):
        conn.search_organisations("apple")
    assert not router.requests        # nothing sent without a declared UA


def test_sec_search_and_fetch(srp, router):
    sec_routes(router)
    srp.config.set("connectors.sec_edgar.user_agent", SEC_UA)
    conn = srp.connectors.get("sec_edgar")
    recs, _ = conn.search_organisations("apple")
    names = {r.name for r in recs}
    assert {"Apple Inc.", "Apple Hospitality REIT, Inc.", "Apple Orchard Holdings LLC"} <= names
    assert all(r.verification == "verified" for r in recs)
    assert router.requests[0].headers["user-agent"] == SEC_UA
    b = conn.fetch_organisation("320193")
    o = b.organisation
    assert o.identifiers["cik"] == "0000320193" and o.identifiers["ticker"] == "AAPL"
    assert o.jurisdiction == "US-CA" and o.industry_codes[0].code == "3571"
    assert "APPLE COMPUTER INC" in o.aliases and o.phones == ["(408) 996-1010"]
    assert any(e.category == "filing" for e in b.events) and any(e.category == "name_change" for e in b.events)
    assert b.roles == [] and any("sec_edgar_people" in w for w in b.warnings)   # people not approved
    srp.connectors.approve("sec_edgar_people")
    b = conn.fetch_organisation("320193")
    titles = {(r.person_name, r.role_title, r.role_kind) for r in b.roles}
    assert ("COOK TIMOTHY D", "Chief Executive Officer", "officer") in titles
    assert ("COOK TIMOTHY D", "Director", "director") in titles
    for r in b.roles:
        assert r.personal_data and r.source_record.personal_data
        assert "CUPERTINO" not in str(r.source_record.payload)       # owner address never kept


def test_sec_rejects_doctype_xml(srp, router):
    from webcheck_pro.research.connectors.sec_edgar import parse_ownership_xml
    conn = srp.connectors.get("sec_edgar")
    evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><ownershipDocument>&a;</ownershipDocument>'
    assert parse_ownership_xml(conn, evil, "https://x/1/2/f.xml", None) == []


# ---------------------------------------------------------------------------------------- GLEIF --
def test_gleif_search_fetch_relationships(srp, router):
    base = "https://api.gleif.org/api/v1/lei-records"
    lei = "HWUPKR0MPOU8FGXBT394"
    router.add(base, json_file="gleif_search.json")
    router.add(f"{base}/{lei}", json_file="gleif_record.json")
    router.add(f"{base}/{lei}/direct-parent", json_file="gleif_parent.json")
    router.add(f"{base}/{lei}/direct-children", json_file="gleif_children.json")
    conn = srp.connectors.get("gleif")
    recs, total = conn.search_organisations("apple", country="us")
    assert total == 1 and recs[0].identifiers["lei"] == lei
    q = router.hits("api.gleif.org", "/api/v1/lei-records")[0].url.params
    assert q["filter[fulltext]"] == "apple" and q["filter[entity.legalAddress.country]"] == "US"
    b = conn.fetch_organisation(lei)
    kinds = {(r.kind, r.parent.name, r.child.name) for r in b.relationships}
    assert ("direct_parent", "FRUIT HOLDINGS LTD", "APPLE INC.") in kinds          # ultimate parent: 404 → skipped
    assert ("direct_parent", "APPLE INC.", "APPLE OPERATIONS IRELAND LTD") in kinds
    assert {a.type for a in b.organisation.addresses} == {"registered", "headquarters"}
    assert b.organisation.founded == "1977-01-03"


def test_gleif_fuzzy_fallback(srp, router):
    base = "https://api.gleif.org/api/v1"
    calls = []

    def records(req):
        calls.append(req)
        if "filter[lei]" in req.url.params:
            return httpx.Response(200, json=fixture_json("gleif_search.json"))
        return httpx.Response(200, json={"meta": {"pagination": {"total": 0}}, "data": []})
    router.add(f"{base}/lei-records", records)
    router.add(f"{base}/fuzzycompletions", json_file="gleif_fuzzy.json")
    recs, _ = srp.connectors.get("gleif").search_organisations("appel inc")
    assert recs and recs[0].name == "APPLE INC." and len(calls) == 2


def test_lei_npi_orcid_checksums():
    assert valid_lei("HWUPKR0MPOU8FGXBT394") and not valid_lei("HWUPKR0MPOU8FGXBT395")
    assert valid_npi("1245319599") and not valid_npi("1245319598")
    assert valid_orcid("0000-0002-1825-0097") == "0000-0002-1825-0097"
    with pytest.raises(ResearchInputError):
        valid_orcid("0000-0002-1825-0098")


# ------------------------------------------------------------------------------ Companies House --
def ch_routes(router):
    base = "https://api.company-information.service.gov.uk"
    router.add(f"{base}/search/companies", json_file="ch_search.json")
    router.add(f"{base}/company/00445790", json_file="ch_profile.json")
    router.add(f"{base}/company/00445790/officers", json_file="ch_officers.json")
    router.add(f"{base}/company/00445790/persons-with-significant-control", json_file="ch_psc.json")
    router.add(f"{base}/company/00445790/filing-history", json_file="ch_filings.json")


def test_companies_house_not_configured_then_ready(srp, router):
    ch_routes(router)
    conn = srp.connectors.get("companies_house")
    st = conn.status()
    assert st.state.value == "not_configured" and st.missing == ["api_key"]
    with pytest.raises(ConnectorNotReady):
        conn.search_organisations("tesco")
    conn.set_credential("api_key", "test-key")
    recs, total = conn.search_organisations("tesco")
    assert total == 1 and recs[0].identifiers["uk_company_number"] == "00445790"
    auth = router.requests[-1].headers["authorization"]
    import base64
    assert base64.b64decode(auth.split()[1]).decode() == "test-key:"


def test_companies_house_fetch_policy(srp, router):
    ch_routes(router)
    conn = srp.connectors.get("companies_house")
    conn.set_credential("api_key", "k")
    b = conn.fetch_organisation("445790")
    assert b.organisation.industry_codes[0].code == "47110"
    owner = [r for r in b.relationships if r.kind == "owner"][0]
    assert owner.parent.name == "Tesco Holdings Limited" and owner.percentage_min == 75 and owner.percentage_max == 100
    assert owner.parent.identifiers["uk_company_number"] == "00519500"
    assert b.roles == []                                   # officers + individual PSC need approval
    assert not router.hits("api.company-information.service.gov.uk", "/company/00445790/officers")
    srp.connectors.approve("companies_house_people")
    b = conn.fetch_organisation("00445790")
    names = {r.person_name: r for r in b.roles}
    assert set(names) == {"MURPHY, Ken", "LEWIS, Dave", "Mr John Example Smith"}
    ken = names["MURPHY, Ken"]
    assert ken.person_ref == "OFFICER123" and ken.details == {"occupation": "Chief Executive"}
    payload = str(ken.source_record.payload)
    for banned in ("date_of_birth", "nationality", "country_of_residence", "Welwyn"):
        assert banned not in payload
    psc = names["Mr John Example Smith"]
    assert psc.details["ownership_min"] == 25 and "Hometown" not in str(psc.source_record.payload)
    assert any(e.category == "officer_resigned" and e.personal_data for e in b.events)


def test_companies_house_auth_error_message(srp, router):
    router.add("https://api.company-information.service.gov.uk/search/companies",
               (401, {"content-type": "application/json"}, b'{"error":"Invalid Authorization"}'))
    conn = srp.connectors.get("companies_house")
    conn.set_credential("api_key", "bad")
    with pytest.raises(ResearchAuthError, match="authentication failed"):
        conn.search_organisations("tesco")


def test_rate_limit_retry_after(srp, router):
    n = {"c": 0}

    def handler(req):
        n["c"] += 1
        if n["c"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json=fixture_json("ch_search.json"))
    router.add("https://api.company-information.service.gov.uk/search/companies", handler)
    conn = srp.connectors.get("companies_house")
    conn.set_credential("api_key", "k")
    recs, _ = conn.search_organisations("tesco")      # platform http retried once honouring Retry-After
    assert recs and n["c"] == 2


def test_rate_limit_exhausted(srp, router):
    router.add("https://api.company-information.service.gov.uk/search/companies",
               (429, {"Retry-After": "0", "content-type": "application/json"}, b"{}"))
    conn = srp.connectors.get("companies_house")
    conn.set_credential("api_key", "k")
    with pytest.raises(ResearchRateLimited):
        conn.search_organisations("tesco")


def test_companies_house_pagination(srp, router):
    def handler(req):
        start = int(req.url.params["start_index"])
        items = [{"company_number": f"{start + i:08d}", "title": f"CO {start + i}"} for i in range(int(req.url.params["items_per_page"]))]
        return httpx.Response(200, json={"items": items[:max(0, 150 - start)], "total_results": 150})
    router.add("https://api.company-information.service.gov.uk/search/companies", handler)
    conn = srp.connectors.get("companies_house")
    conn.set_credential("api_key", "k")
    recs, total = conn.search_organisations("co", limit=150)
    assert len(recs) == 150 and total == 150 and len(router.requests) == 2


# ------------------------------------------------------------------------------- OpenCorporates --
def test_opencorporates(srp, router):
    router.add("https://api.opencorporates.com/v0.4/companies/search", json_file="oc_search.json")
    router.add("https://api.opencorporates.com/v0.4/companies/gb/00445790", json_file="oc_company.json")
    conn = srp.connectors.get("opencorporates")
    assert conn.status().state.value == "not_configured"
    conn.set_credential("api_token", "tok")
    recs, total = conn.search_organisations("tesco", jurisdiction="gb")
    assert total == 1 and recs[0].source_id == "gb/00445790"
    assert recs[0].industry_codes[0].scheme == "nace"
    assert router.requests[0].url.params["api_token"] == "tok"
    b = conn.fetch_organisation("gb/00445790")
    assert b.roles == []
    srp.connectors.approve("opencorporates_people")
    b = conn.fetch_organisation("gb/00445790")
    assert b.roles[0].person_name == "KEN MURPHY" and b.roles[0].role_kind == "director"
    with pytest.raises(ResearchInputError):
        conn.fetch_organisation("../etc")


# ------------------------------------------------------------------------------------- Wikidata --
def test_wikidata_search_and_fetch(srp, router):
    def api(req):
        action = req.url.params["action"]
        return httpx.Response(200, json=fixture_json("wd_search.json" if action == "wbsearchentities" else "wd_entities.json"))

    def sparql(req):
        q = req.url.params["query"]
        return httpx.Response(200, json=fixture_json("wd_detail.json" if "P127" in q else "wd_orgfilter.json"))
    router.add("https://www.wikidata.org/w/api.php", api)
    router.add("https://query.wikidata.org/sparql", sparql)
    conn = srp.connectors.get("wikidata")
    recs, _ = conn.search_organisations("tesco")
    assert [r.source_id for r in recs] == ["Q487494"]          # the song is filtered out (not an organisation)
    b = conn.fetch_organisation("Q487494")
    o = b.organisation
    assert o.identifiers["lei"] == "2138002P5RNKC5W2JZ46" and o.identifiers["github_login"] == "tesco"
    hq = [a for a in o.addresses if a.type == "headquarters"][0]
    assert (hq.lat, hq.lon) == (51.8, -0.2)
    own = [r for r in b.relationships if r.kind == "owner"][0]
    assert own.percentage == pytest.approx(5.0) and own.start == "2019-01-01"
    assert any(r.kind == "subsidiary" and r.child.name == "Tesco Bank" for r in b.relationships)
    assert o.founded == "1919-01-01" and o.verification == "unconfirmed"
    with pytest.raises(ResearchInputError):
        conn.fetch_organisation("Q1 } DELETE {")


# --------------------------------------------------------------------------------------- GitHub --
def test_github_org_repos_members(srp, router):
    router.add("https://api.github.com/search/users", json_file="gh_search.json")
    router.add("https://api.github.com/orgs/tesco", json_file="gh_org.json")
    p2 = "https://api.github.com/orgs/tesco/repos?page=2"

    def repos(req):
        if req.url.params.get("page") == "2":
            return httpx.Response(200, json=fixture_json("gh_repos_p2.json"))
        return httpx.Response(200, json=fixture_json("gh_repos_p1.json"), headers={"link": f'<{p2}>; rel="next"'})
    router.add("https://api.github.com/orgs/tesco/repos", repos)
    router.add("https://api.github.com/orgs/tesco/public_members", json_file="gh_members.json")
    router.add("https://api.github.com/users/octodev", json_file="gh_user.json")
    conn = srp.connectors.get("github")
    recs, _ = conn.search_organisations("tesco")
    assert [r.source_id for r in recs] == ["tesco"]          # users are not returned
    assert "type:org" in router.requests[0].url.params["q"]
    b = conn.fetch_organisation("tesco")
    assert b.organisation.extra["stars_total"] == 40 and b.organisation.extra["languages"] == {"Python": 1, "Go": 1}
    assert b.roles == [] and not router.hits("api.github.com", "/orgs/tesco/public_members")
    with pytest.raises(ResearchError, match="github_people"):
        conn.fetch_user("octodev")
    srp.connectors.approve("github_people")
    b = conn.fetch_organisation("tesco")
    assert [r.person_ref for r in b.roles] == ["octodev"]
    u = conn.fetch_user("octodev")
    assert u.person_name == "Octo Dev" and u.organisation.identifiers == {"github_login": "tesco"}
    raw = str(u.source_record.payload) + str(u.details)
    assert "octo@private.example" not in raw and "Somewhere" not in raw and "twitter" not in raw
    with pytest.raises(ResearchInputError):
        conn.fetch_user("bad login!")


def test_github_rate_limit_message(srp, router):
    router.add("https://api.github.com/orgs/tesco",
               (403, {"content-type": "application/json", "x-ratelimit-remaining": "0", "x-ratelimit-reset": "1700000000"},
                b'{"message":"API rate limit exceeded"}'))
    with pytest.raises(ResearchRateLimited, match="api_token"):
        srp.connectors.get("github").fetch_organisation("tesco")


# ----------------------------------------------------------------------------- scholarly sources --
def test_openalex_institutions_and_works(srp, router):
    router.add("https://api.openalex.org/institutions", json_file="oa_institutions.json")
    router.add("https://api.openalex.org/institutions/I136199984",
               (200, {"content-type": "application/json"},
                __import__("json").dumps(fixture_json("oa_institutions.json")["results"][0]).encode()))
    router.add("https://api.openalex.org/works", json_file="oa_works.json")
    srp.config.set("connectors.openalex.mailto", "ops@example.org")
    conn = srp.connectors.get("openalex")
    recs, total = conn.search_organisations("harvard", country="US")
    o = recs[0]
    assert o.identifiers["ror"] == "https://ror.org/03vek6s52" and o.identifiers["wikidata_qid"] == "Q13371"
    assert o.addresses[0].lat == pytest.approx(42.377)
    assert router.requests[0].url.params["mailto"] == "ops@example.org"
    b = conn.fetch_organisation("I136199984")
    assert b.relationships[0].child.name == "Harvard Medical School"
    pub = b.publications[0]
    assert pub.doi == "10.7717/peerj.4375" and pub.authors == [] and pub.author_count == 1
    srp.connectors.approve("openalex_people")
    pub = conn.search_publications("", institution="I136199984")[0]
    assert pub.authors[0].name == "Heather Piwowar" and pub.authors[0].orcid == "0000-0003-1613-5981"


def test_crossref_and_orcid(srp, router):
    router.add("https://api.crossref.org/works", json_file="cr_works.json")
    router.add("https://pub.orcid.org/v3.0/0000-0002-1825-0097/record", json_file="orcid_record.json")
    cr = srp.connectors.get("crossref")
    pubs = cr.search_publications("", affiliation="Vanderbilt University")
    assert pubs[0].year == 2004 and pubs[0].organisations[0].name == "Vanderbilt University" and pubs[0].authors == []
    orc = srp.connectors.get("orcid")
    assert orc.status().state.value == "not_approved"      # personal data source
    srp.connectors.approve("orcid")
    b = orc.fetch_record("0000-0002-1825-0097")
    role = b.roles[0]
    assert role.person_name == "Josiah Carberry" and role.organisation.identifiers["ror"] == "https://ror.org/05gq02987"
    assert "private.example" not in str(role.source_record.payload)
    assert b.publications[0].doi == "10.5555/12345679"
    with pytest.raises(ResearchInputError):
        orc.fetch_record("Josiah Carberry")                # no name search


# ---------------------------------------------------------------------------------------- NPPES --
def test_nppes_org_and_provider_policy(srp, router):
    def api(req):
        p = req.url.params
        if p.get("enumeration_type") == "NPI-1" or p.get("number") == "1003000126":
            return httpx.Response(200, json=fixture_json("nppes_ind.json"))
        return httpx.Response(200, json=fixture_json("nppes_org.json"))
    router.add("https://npiregistry.cms.hhs.gov/api/", api)
    conn = srp.connectors.get("nppes")
    recs, _ = conn.search_organisations("springfield general", state="IL")
    o = recs[0]
    assert o.identifiers["npi"] == "1245319599" and o.phones == ["217-555-0100"]
    assert [a.type for a in o.addresses] == ["practice_location"]           # mailing address dropped
    assert "PO BOX" not in str(o.source_record.payload) and "authorized_official" not in str(o.source_record.payload)
    with pytest.raises(ResearchError, match="nppes_people"):
        conn.verify_provider(npi="1003000126")
    srp.connectors.approve("nppes_people")
    for bad in ({"first_name": "John", "last_name": "Doe"}, {"last_name": "Doe", "state": "IL"},
                {"first_name": "Jo*", "last_name": "Doe", "state": "IL"}, {"npi": "1003000127"}):
        with pytest.raises(ResearchInputError):
            conn.verify_provider(**bad)
    [r] = conn.verify_provider(first_name="John", last_name="Doe", state="IL")
    assert r.personal_data and r.role_kind == "licensed_provider" and r.details["credential"] == "MD"
    raw = str(r.to_dict())
    assert "HOME LANE" not in raw and "0999" not in raw and "gender" not in raw
    assert r.details["practice_phones"] == ["217-555-0200"]


def test_nppes_error_payload(srp, router):
    router.add("https://npiregistry.cms.hhs.gov/api/", json_file="nppes_error.json")
    with pytest.raises(ResearchInputError, match="No valid search criteria"):
        srp.connectors.get("nppes").search_organisations("xx")


# --------------------------------------------------------------------------- website + directory --
def test_company_website_jsonld_and_robots(srp, router):
    router.add("https://bakery.example/robots.txt", (200, {"content-type": "text/plain"}, b"User-agent: *\nDisallow: /private\n"))
    router.add("https://bakery.example/", text_file="website.html")
    srp.config.http.allow_private_hosts = []
    conn = srp.connectors.get("company_website")
    b = conn.fetch_organisation("https://bakery.example/")
    o = b.organisation
    assert o.name == "Example Bakery Ltd" and o.phones == ["+44 20 7946 0000"] and o.identifiers["domain"] == "bakery.example"
    assert o.addresses[0].lat == 51.5 and o.founded == "2001-04-01"
    assert b.relationships[0].parent.name == "Example Foods Group"
    with pytest.raises(ResearchError, match="robots.txt disallows"):
        conn.fetch_organisation("https://bakery.example/private/x")
    with pytest.raises(ResearchInputError):
        conn.fetch_organisation("ftp://bakery.example/")


def test_css_selector_engine():
    from webcheck_pro.research._util import SelectorError, compile_selector, parse_html, select, select_value
    root = parse_html('<div id="a" class="x y"><p class="n">One</p><span><p>Two</p></span></div><p data-k="v">Three</p>')
    assert [n.text() for n in select(root, "div p")] == ["One", "Two"]
    assert [n.text() for n in select(root, "div > p")] == ["One"]
    assert [n.text() for n in select(root, "p[data-k=v], #a .n")] == ["One", "Three"]
    assert select_value(root, "p[data-k]@data-k") == "v"
    for bad in ("div ~ p", "", "a:hover", "x" * 600):
        with pytest.raises(SelectorError):
            compile_selector(bad)

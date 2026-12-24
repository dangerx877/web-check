"""Deep-dive improvements to research connectors (ROR, OpenSanctions, GLEIF, SEC, OpenAlex, matching).

Fixture provenance (tests/research/fixtures_improve/):
* ror_record.json / ror_search.json – records from ror-community/ror-api unit-test data (MIT; ROR data CC0),
  wrapped in the documented v2 list envelope (number_of_results / time_taken / items / meta).
* gleif_sole_proprietor.json / gleif_lapsed.json / gleif_reporting_exception.json – from ggravlingen/pygleif
  test fixtures (MIT; GLEIF data CC0).
* os_search.json / os_entity_nested.json – entities from opensanctions/yente test fixtures (MIT; data
  CC BY-NC 4.0), arranged in the documented search / nested-entity response shapes.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from webcheck_pro.research.connectors import ResearchError, ResearchInputError
from webcheck_pro.research.connectors.ror import ror_suffix
from webcheck_pro.research.connectors.sec_edgar import summarize_company_facts
from webcheck_pro.research.records import normalize_identifier

FIX = pathlib.Path(__file__).resolve().parent / "fixtures_improve"


def body(name: str) -> tuple:
    return (200, {"content-type": "application/json"}, (FIX / name).read_bytes())


# ------------------------------------------------------------------------------------------ ROR --
def test_ror_id_checksum():
    assert ror_suffix("https://ror.org/02atag894") == "02atag894"
    assert ror_suffix("02BFWT286") == "02bfwt286"
    for bad in ("02atag895", "12atag894", "02atag89", "https://example.org/02atag894"):
        with pytest.raises(ResearchInputError):
            ror_suffix(bad)


def test_ror_fetch_and_search(srp, router):
    router.add("https://api.ror.org/v2/organizations/02atag894", body("ror_record.json"))
    router.add("https://api.ror.org/v2/organizations", body("ror_search.json"))
    conn = srp.connectors.get("ror")
    conn.set_credential("client_id", "ABCDEFGH12345678")
    b = conn.fetch_organisation("https://ror.org/02atag894")
    o = b.organisation
    assert o.name == "Office of Nuclear Physics" and o.identifiers["ror"] == "https://ror.org/02atag894"
    assert o.identifiers["wikidata_qid"] == "Q30296535" and o.identifiers["grid"] == "GRID.453025.5"
    assert o.founded == "1996" and o.country == "US" and o.addresses[0].lat == pytest.approx(38.88758)
    assert o.websites == ["https://science.osti.gov/np"] and o.provenance.note.startswith("Research Organization")
    rel = b.relationships[0]
    assert rel.kind == "parent_organization" and rel.parent.identifiers["ror"] == "https://ror.org/00mmn6b08"
    assert router.requests[0].headers["client-id"] == "ABCDEFGH12345678"
    recs, total = conn.search_organisations("university", country="AU", limit=5)
    assert total == 104332 and len(recs) == 5 and recs[0].name == "Monash University"
    q = router.hits("api.ror.org", "/v2/organizations")[0].url.params
    assert q["filter"] == "locations.geonames_details.country_code:AU" and q["page"] == "1"


def test_ror_error_payload_with_200(srp, router):
    router.add("https://api.ror.org/v2/organizations",
               (200, {"content-type": "application/json"}, json.dumps({"errors": ["filter key 'x' is illegal"]}).encode()))
    conn = srp.connectors.get("ror")
    conn.set_credential("client_id", "ABCDEFGH12345678")
    with pytest.raises(ResearchInputError, match="illegal"):
        conn.search_organisations("x")


def test_ror_rate_limit_depends_on_client_id(srp):
    conn = srp.connectors.get("ror")
    assert conn.rate_limit <= 50 / 300
    conn.set_credential("client_id", "ABCDEFGH12345678")
    assert conn.rate_limit <= 2000 / 300


# --------------------------------------------------------------------------------- OpenSanctions --
def test_opensanctions_needs_key_and_returns_only_organisations(srp, router):
    router.add("https://api.opensanctions.org/search/default", body("os_search.json"))
    router.add("https://api.opensanctions.org/entities/NK-abdzbEBkqyT29GyREbiURZ", body("os_entity_nested.json"))
    conn = srp.connectors.get("opensanctions")
    assert conn.status().state.value == "not_configured" and not router.requests
    conn.set_credential("api_key", "secret-key-123")
    recs, total = conn.search_organisations("CST", country="ru")
    assert total == 2 and len(recs) == 1                     # the Person result is dropped
    assert recs[0].extra["schema"] == "Company" and "sanction" in recs[0].extra["risk_topics"]
    req = router.hits("api.opensanctions.org")[0]
    assert req.headers["authorization"] == "ApiKey secret-key-123"
    assert req.url.params["schema"] == "Organization" and req.url.params["countries"] == "ru"
    b = conn.fetch_organisation("NK-abdzbEBkqyT29GyREbiURZ")
    assert b.roles == [] and b.organisation.extra["sanctions"]
    assert all(r.parent.source == "opensanctions" for r in b.relationships)
    names = json.dumps([r.parent.name for r in b.relationships] + [o.name for o in b.related_orgs], ensure_ascii=False)
    assert "Kalashnikov" in names and "ZAKHAROV" not in names and "Zakharova" not in names
    assert "ZAKHAROV" not in json.dumps(b.to_dict(), ensure_ascii=False)       # no person anywhere
    assert b.organisation.provenance.license == "CC BY-NC 4.0"


# ---------------------------------------------------------------------------------------- GLEIF --
def test_gleif_reporting_exception_and_status(srp, router):
    base = "https://api.gleif.org/api/v1/lei-records/549300LBI3LRIZ2V8V66"
    router.add(base, body("gleif_lapsed.json"))
    router.add(f"{base}/direct-parent-reporting-exception", body("gleif_reporting_exception.json"))
    router.add(f"{base}/ultimate-parent-reporting-exception", body("gleif_reporting_exception.json"))
    router.add(f"{base}/direct-children", (200, {"content-type": "application/json"}, b'{"data": []}'))
    b = srp.connectors.get("gleif").fetch_organisation("549300LBI3LRIZ2V8V66")
    o = b.organisation
    assert "lapsed" in o.extra["warning"]
    assert o.extra["parent_reporting_exceptions"]["direct-parent"]["reason"] == "NON_CONSOLIDATING"
    assert not router.hits("api.gleif.org", "/api/v1/lei-records/549300LBI3LRIZ2V8V66/direct-parent")
    assert "_links" not in o.extra


def test_gleif_sole_proprietor_flagged(srp, router):
    router.add("https://api.gleif.org/api/v1/lei-records/9845001B2AD43E664E58", body("gleif_sole_proprietor.json"))
    org = srp.connectors.get("gleif").fetch_organisation("9845001B2AD43E664E58", relationships=False).organisation
    assert org.org_type == "sole_proprietor" and org.extra["natural_person_business"] is True


# ------------------------------------------------------------------------------------------ SEC --
def _fact(start, end, val, form, fp, filed):
    return {"start": start, "end": end, "val": val, "form": form, "fp": fp, "filed": filed, "fy": int(end[:4])}


def test_sec_financials_use_annual_periods_only():
    facts = {"facts": {"us-gaap": {"Revenues": {"label": "Revenues", "units": {"USD": [
        _fact("2022-01-01", "2022-12-31", 100, "10-K", "FY", "2023-02-01"),
        _fact("2023-01-01", "2023-12-31", 120, "10-K", "FY", "2024-02-01"),
        _fact("2024-01-01", "2024-03-31", 35, "10-Q", "Q1", "2024-05-01"),      # quarter: ignored
        _fact("2023-10-01", "2023-12-31", 31, "10-K", "FY", "2024-02-01"),      # Q4 in a 10-K: ignored
    ]}}}}}
    r = summarize_company_facts(facts)["Revenues"]
    assert r["value"] == 120 and r["end"] == "2023-12-31"
    assert summarize_company_facts({"facts": []}) == {}


# ------------------------------------------------------------------------------- matching/policy --
def test_normalize_identifier():
    assert normalize_identifier("ror", "03VEK6S52") == "https://ror.org/03vek6s52"
    assert normalize_identifier("ror", "not-a-ror") == ""
    assert normalize_identifier("cik", "320193") == "0000320193"
    assert normalize_identifier("wikidata_qid", "http://www.wikidata.org/entity/q95") == "Q95"
    assert normalize_identifier("opencorporates_url", "us_ca/C0806592") == \
        normalize_identifier("opencorporates_url", "https://opencorporates.com/companies/us_ca/C0806592")


def test_same_ror_from_two_sources_merges_but_ticker_does_not(rp):
    from webcheck_pro.platform.privacy import Provenance
    from webcheck_pro.research.records import OrgBundle, OrgRecord
    svc = rp.research
    a = OrgRecord("ror", "03vek6s52", "Harvard University", Provenance("ror"), identifiers={"ror": "03vek6s52"})
    b = OrgRecord("openalex", "I136199984", "Harvard University", Provenance("openalex"),
                  identifiers={"ror": "https://ror.org/03vek6s52", "openalex_id": "I136199984"})
    assert svc.save_bundle(OrgBundle(a)) == svc.save_bundle(OrgBundle(b))
    c = OrgRecord("sec_edgar", "0000000001", "Old Co", Provenance("sec_edgar"), identifiers={"ticker": "ZZZ"})
    d = OrgRecord("sec_edgar", "0000000002", "New Co", Provenance("sec_edgar"), identifiers={"ticker": "ZZZ"})
    assert svc.save_bundle(OrgBundle(c)) != svc.save_bundle(OrgBundle(d))
    org = svc.get_organisation(svc.save_bundle(OrgBundle(a)))
    assert {x["source"] for x in org["attributions"]} == {"ror", "openalex"}


def test_secret_query_parameters_redacted(srp):
    conn = srp.connectors.get("opencorporates")
    conn.set_credential("api_token", "tok-SECRET-999")
    msg = conn.redact("deadline exceeded for GET https://api.opencorporates.com/v0.4/x?q=a&api_token=tok-SECRET-999")
    assert "SECRET" not in msg and "api_token=***" in msg


def test_openalex_filter_value_sanitised(srp, router):
    router.add("https://api.openalex.org/works", (200, {"content-type": "application/json"}, b'{"results": []}'))
    srp.connectors.get("openalex").search_publications("", affiliation="Dept X, Univ Y|type:book")
    f = router.requests[-1].url.params["filter"]
    assert f.startswith("raw_affiliation_strings.search:") and "," not in f and "|" not in f


def test_unexpected_json_shape_is_clear_error(srp, router):
    router.add("https://api.gleif.org/api/v1/lei-records", (200, {"content-type": "application/json"}, b"[1, 2]"))
    with pytest.raises(ResearchError, match="unexpected response format"):
        srp.connectors.get("gleif").search_organisations("acme")

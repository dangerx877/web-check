"""Feed and SBOM parsers against recorded real-format fixtures (tests/fixtures/vulnintel – test data only)."""

from __future__ import annotations

import json

import pytest
from vi_helpers import fixture_bytes

from webcheck_pro.vulnintel.parsers import FeedFormatError, iso
from webcheck_pro.vulnintel.parsers import feeds as P
from webcheck_pro.vulnintel.sbom import SbomError, detect_format, export_cyclonedx, parse_sbom


def j(name):
    return json.loads(fixture_bytes(name))


def test_nvd_page():
    advs, meta = P.parse_nvd_page(j("nvd_page1.json"))
    assert meta["totalResults"] == 2 and len(advs) == 1
    a = advs[0]
    assert a.id == "CVE-2021-44228" and a.status == "Analyzed"
    assert a.published == "2021-12-10T10:15:09Z"
    assert a.description.startswith("Apache Log4j2")
    assert set(a.cwes) == {"CWE-20", "CWE-400", "CWE-502", "CWE-917"}
    v31 = next(m for m in a.cvss if m["version"] == "3.1")
    assert v31["score"] == 10.0 and v31["computed_score"] == 10.0 and not v31.get("score_mismatch")
    v2 = next(m for m in a.cvss if m["version"] == "2.0")
    assert v2["computed_score"] == 9.3
    assert len(a.configurations) == 4
    assert a.configurations[0]["versionStartIncluding"] == "2.0.1"
    assert a.kev["dateAdded"] == "2021-12-10"
    assert any("Patch" in r["tags"] for r in a.references)
    with pytest.raises(FeedFormatError):
        P.parse_nvd_page({"foo": 1})


def test_cve5_record():
    a = P.parse_cve5(j("cve5_CVE-2021-44228.json"))
    assert a.id == "CVE-2021-44228" and a.status == "PUBLISHED"
    assert "JNDI" in a.title or "JNDI" in a.description
    assert {"CWE-502", "CWE-400", "CWE-20"} <= set(a.cwes)
    assert any(m["version"] == "3.1" and m["score"] == 10 for m in a.cvss)   # CISA-ADP metric
    assert a.kev and a.kev["dateAdded"] == "2021-12-10"
    assert a.cna_affected and a.cna_affected[0]["product"] == "Apache Log4j2"
    with pytest.raises(FeedFormatError):
        P.parse_cve5({"dataType": "x"})


def test_osv_and_ghsa_files():
    o = P.parse_osv(j("osv_GHSA-jfh8-c2jp-5v3q.json"))
    assert o.id == "GHSA-jfh8-c2jp-5v3q" and o.aliases == ["CVE-2021-44228"] and o.canonical_id == "CVE-2021-44228"
    assert any(a["ecosystem"] == "Maven" and a["name"] == "org.apache.logging.log4j:log4j-core" for a in o.affected)
    assert o.cvss and o.cvss[0]["score"] == 10.0          # computed from the vector (OSV has no score)
    assert "CWE-502" in o.cwes
    g = P.parse_osv(j("ghsa_GHSA-jfh8-c2jp-5v3q.json"), source="ghsa")
    assert g.source == "ghsa" and g.affected


def test_ghsa_rest():
    a = P.parse_ghsa_rest(j("ghsa_rest_page.json")[0])
    assert a.id == "GHSA-jfh8-c2jp-5v3q" and "CVE-2021-44228" in a.aliases
    assert a.affected[0]["ecosystem"] == "Maven" and a.affected[0]["fixed"] == "2.15.0"
    assert a.affected[0]["purl"] == "pkg:maven/org.apache.logging.log4j/log4j-core"
    assert a.cvss[0]["score"] == 10.0 and a.cwes == ["CWE-502"]


def test_kev():
    advs, meta = P.parse_kev(j("kev_catalog.json"))
    assert meta["catalogVersion"] and len(advs) == 2
    l4j = next(a for a in advs if a.id == "CVE-2021-44228")
    assert l4j.kev["dueDate"] == "2021-12-24" and l4j.kev["knownRansomwareCampaignUse"] == "Known"
    assert l4j.kev["requiredAction"].startswith("For all affected")
    with pytest.raises(FeedFormatError):
        P.parse_kev({"vulnerabilities": "x"})


def test_epss():
    meta, rows = P.iter_epss_csv(fixture_bytes("epss_scores.csv").decode())
    rows = list(rows)
    assert meta["model_version"] == "v2025.03.14" and len(rows) == 3
    assert rows[0] == {"cve": "CVE-2021-44228", "epss": 0.94358, "percentile": 0.99957, "date": "2026-12-19",
                       "model_version": "v2025.03.14"}
    crlf = fixture_bytes("epss_scores.csv").decode().replace("\n", "\r\n")
    assert len(list(P.iter_epss_csv(crlf)[1])) == 3
    api, m = P.parse_epss_api(j("epss_api.json"))
    assert m["total"] == 2 and api[0]["epss"] == pytest.approx(0.94358)


def test_cwe_xml():
    recs = {r["cwe_id"]: r for r in P.iter_cwe_xml(fixture_bytes("cwec_sample.xml"))}
    assert set(recs) == {"CWE-502", "CWE-913", "CWE-22", "CWE-1019"}
    w = recs["CWE-502"]
    assert w["name"] == "Deserialization of Untrusted Data" and w["likelihood"] == "Medium"
    assert w["parents"] == ["CWE-913"] and w["mitigations"][0]["phases"] == ["Architecture and Design", "Implementation"]
    assert recs["CWE-22"]["extended_description"].startswith("Many file operations")
    assert recs["CWE-1019"]["kind"] == "category"
    evil = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><Weakness_Catalog/>'
    with pytest.raises(Exception):
        list(P.iter_cwe_xml(evil))


def test_iso():
    assert iso("2021-12-10T10:15:09.143") == "2021-12-10T10:15:09Z"
    assert iso("2025-10-22T19:37:02.616807123Z") == "2025-10-22T19:37:02Z"
    assert iso("2021-12-10") == "2021-12-10T00:00:00Z" and iso("nope") is None


# ------------------------------------------------------------------- SBOM --
@pytest.mark.parametrize("name,fmt,n", [("cyclonedx_1_5.json", "cyclonedx-json", 4), ("cyclonedx_1_4.xml", "cyclonedx-xml", 2),
                                        ("spdx_2_3.json", "spdx-json", 2), ("spdx_2_2.spdx", "spdx-tag", 2)])
def test_sbom_import_formats(name, fmt, n):
    res = parse_sbom(fixture_bytes(name))
    assert res["format"] == fmt and len(res["components"]) == n
    l4j = next(c for c in res["components"] if c["product"] == "log4j-core")
    assert l4j["version"] == "2.14.1" and l4j["ecosystem"] == "Maven"
    assert l4j["package_name"] == "org.apache.logging.log4j:log4j-core"


def test_sbom_cpe_component_and_errors():
    res = parse_sbom(fixture_bytes("spdx_2_2.spdx"))
    ossl = next(c for c in res["components"] if c["product"] == "openssl")
    assert ossl["cpe"].startswith("cpe:2.3:a:openssl:openssl:1.1.1k")
    with pytest.raises(SbomError):
        detect_format(b'{"foo": 1}')
    with pytest.raises(SbomError):
        parse_sbom(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><bom xmlns="http://cyclonedx.org/schema/bom/1.4"/>')


def test_cyclonedx_export_shape():
    comps = [{"id": 1, "product": "log4j-core", "vendor": "org.apache.logging.log4j", "version": "2.14.1",
              "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "cpe": "", "ecosystem": "Maven",
              "licenses": ["Apache-2.0"], "hashes": {}, "bom_ref": ""}]
    matches = [{"vuln_id": "CVE-2021-44228", "component_id": 1, "status": "accepted_risk", "notes": "compensating WAF"}]
    vulns = {"CVE-2021-44228": {"cvss": [{"version": "3.1", "score": 10.0, "severity": "critical",
                                          "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
                                "cwe_ids": ["CWE-502"], "description": "x", "published": "2021-12-10T10:15:09Z"}}
    bom = export_cyclonedx({"id": 7, "name": "billing"}, comps, matches, vulns)
    assert bom["specVersion"] == "1.5" and bom["components"][0]["group"] == "org.apache.logging.log4j"
    v = bom["vulnerabilities"][0]
    assert v["analysis"] == {"state": "exploitable", "response": ["will_not_fix"], "detail": "compensating WAF"}
    assert v["affects"] == [{"ref": "component-1"}] and v["ratings"][0]["method"] == "CVSSv31" and v["cwes"] == [502]
    assert parse_sbom(json.dumps(bom).encode())["components"][0]["product"] == "log4j-core"   # round trip

"""Matching-accuracy, CVSS v4.0, SBOM, VEX and prioritisation improvements (docs/improvements/12-vulnintel.md).

Reference values come from the reference implementations the code was checked against: Apache Maven
ComparableVersion (3.9.x), apk-tools' version test data, dpkg, packaging, node-semver, the FIRST / Red Hat
CVSS v4.0 calculator (cvss40.js) and the purl-spec test suite.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from vi_helpers import FIX
from test_vi_service import AUTH, serve_osv

from webcheck_pro.vulnintel import cvss as C
from webcheck_pro.vulnintel import engine as E
from webcheck_pro.vulnintel import versions as V
from webcheck_pro.vulnintel.purl import PackageURL, PurlError
from webcheck_pro.vulnintel.sbom import parse_sbom
from webcheck_pro.vulnintel.store import merge
from webcheck_pro.vulnintel.vex import VexError, parse_vex, product_matches


# ------------------------------------------------------------------ versions --
@pytest.mark.parametrize("a,b,exp", [
    # Maven ComparableVersionTest / differential results against ComparableVersion 3.9.x
    ("2.10", "2.10.0-0.1", -1), ("2.3.Final", "2.3-0.1", -1), ("1.CR2", "1-b01", 1),
    ("1.v20200101", "1-SNAPSHOT", 1), ("0.3.2-M1", "0.3.2.v20200101", -1), ("1-0.1", "1", 1),
    ("1", "1.0.0", 0), ("1-alpha2snapshot", "1-alpha2", -1), ("1-sp", "1", 1), ("2.0.a", "2.0", 1),
    ("5.3.0.RELEASE", "5.3.0", 0),
])
def test_maven_comparable_version(a, b, exp):
    assert V.compare(a, b, "maven") == exp and V.compare(b, a, "maven") == -exp


@pytest.mark.parametrize("a,b,exp", [
    # apk-tools test/unit/version.data
    ("2.34", "0.1.0_alpha", 1), ("0.1.0_alpha", "0.1.3_alpha", -1), ("1.2.3", "1.2.3_rc1", 1),
    ("1.2.3a", "1.2.3", 1), ("1.2.3_p1", "1.2.3", 1), ("1.2.3-r1", "1.2.3-r10", -1), ("1.1.1t-r0", "1.1.1s-r3", 1),
    ("1.0_pre1", "1.0_rc1", -1), ("1.2", "1.2.0", -1), ("1.01", "1.1", -1),
])
def test_alpine_apk_versions(a, b, exp):
    assert V.compare(a, b, "alpine") == exp
    assert V.scheme_for_ecosystem("Alpine:v3.18") == "alpine" and V.scheme_for_ecosystem("Wolfi") == "alpine"


def test_generic_letter_suffix_and_v_prefix():
    # OpenSSL style letter releases are *after* the base release (was: treated as alpha -> false negatives
    # for every NVD range "versionStartIncluding 1.1.1")
    assert V.compare("1.1.1a", "1.1.1", "generic") == 1
    assert V.compare("1.1.1m", "1.1.1l", "generic") == 1 and V.compare("1.1.1z", "1.1.2", "generic") == -1
    assert V.in_nvd_range("1.1.1c", {"versionStartIncluding": "1.1.1", "versionEndExcluding": "1.1.1l"})
    assert not V.in_nvd_range("1.1.1l", {"versionStartIncluding": "1.1.1", "versionEndExcluding": "1.1.1l"})
    assert V.compare("1.0a1", "1.0", "generic") == -1 and V.compare("2.0-beta9", "2.0", "generic") == -1
    # composer.lock writes "v5.4.1" (symfony): must compare like 5.4.1
    assert V.compare("v5.4.1", "5.4.0", "generic") == 1 and V.compare("v5.4.1", "5.4.1", "generic") == 0


def test_osv_enumerated_versions_normalised():
    aff = {"package": {"ecosystem": "PyPI", "name": "x"}, "versions": ["1.0", "1.1"], "ranges": []}
    assert V.osv_affected("1.0.0", aff)[0] and not V.osv_affected("1.0.1", aff)[0]
    go = {"package": {"ecosystem": "Go", "name": "m"}, "versions": ["1.2.3"], "ranges": []}
    assert V.osv_affected("v1.2.3", go)[0]


def test_osv_last_affected_and_go_pseudo_versions():
    evs = [{"introduced": "0"}, {"last_affected": "0.0.0-20220101000000-aaaaaaaaaaaa"}]
    assert V.osv_events_affected("0.0.0-20211231000000-bbbbbbbbbbbb", evs, "semver")
    assert not V.osv_events_affected("0.0.0-20220102000000-cccccccccccc", evs, "semver")


def test_distro_release_filtering():
    assert V.distro_release("debian-12.4") == "12" and V.distro_release("bookworm") == "12"
    assert V.distro_release("ubuntu-22.04") == "22.04" and V.distro_release("alpine-3.18.4") == "3.18"
    assert V.release_matches("12", "Debian:12") and not V.release_matches("12", "Debian:11")
    assert V.release_matches("22.04", "Ubuntu:Pro:22.04:LTS") and not V.release_matches("22.04", "Ubuntu:20.04:LTS")
    assert V.release_matches("3.18", "Alpine:v3.18") and not V.release_matches("3.18", "Alpine:v3.17")
    assert V.release_matches("", "Debian:11") and V.release_matches("12", "Debian")


def test_source_package_lookup():
    c = SimpleNamespace(purl="pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl")
    release, look = E._package_lookups(c, "Debian", "libssl3", "3.0.11-1~deb12u2")
    assert release == "12" and [n for n, _, _ in look] == ["libssl3", "openssl"]
    rpm = PackageURL.parse("pkg:rpm/redhat/openssl-libs@3.0.7-24.el9?epoch=1&upstream=openssl-3.0.7-24.el9.src.rpm")
    assert E.source_package(rpm) == ("openssl", "1:3.0.7-24.el9")
    deb = PackageURL.parse("pkg:deb/debian/libc6@2.36-9?upstream=glibc%402.36-9%2Bdeb12u4")
    assert E.source_package(deb) == ("glibc", "2.36-9+deb12u4")


def test_target_sw_filter():
    assert not E.target_sw_compatible("wordpress", "PyPI")
    assert E.target_sw_compatible("node.js", "npm") and E.target_sw_compatible("*", "PyPI")
    assert E.target_sw_compatible("wordpress", "") and E.target_sw_compatible("iphone_os", "npm")


# ---------------------------------------------------------------------- CVSS --
@pytest.mark.parametrize("vector,score", [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5),
    ("CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N", 2.1),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U", 9.1),
    ("CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 4.8),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L/MSI:S", 9.8),
])
def test_cvss_v4_score(vector, score):
    assert C.parse_vector(vector).base_score == score


def test_cvss_v4_vector_only_gets_score():
    # OSV/GHSA publish CVSS_V4 as a bare vector: it used to end up without any score
    e = C.metric_entry("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert e["score"] == 9.3 and e["severity"] == "critical" and e["computed_score"] == 9.3
    assert C.metric_entry("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                          score=8.0)["score_mismatch"]


def test_cvss_v30_roundup_float_noise():
    r = C.parse_vector("CVSS:3.0/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:N/A:N/RC:U")
    assert r.base_score == 5.0 and r.temporal_score == 4.6     # ceil(46.00000000001)/10 gave 4.7


# --------------------------------------------------------------------- merge --
def _osv_payload(i, withdrawn=None):
    return {"source": "osv", "id": i, "aliases": ["CVE-2099-0001"], "withdrawn": withdrawn, "cvss": [],
            "affected": [{"source": "osv", "ecosystem": "PyPI", "name": f"pkg-{i}", "ranges": [], "versions": ["1"]}]}


def test_withdrawn_advisory_does_not_match_or_hide():
    m = merge("CVE-2099-0001", {"osv": [_osv_payload("GHSA-aaaa-bbbb-cccc", "2024-01-01T00:00:00Z"),
                                        _osv_payload("PYSEC-2099-1")]})
    assert m["withdrawn"] is False                               # PYSEC record still valid
    assert [a["name"] for a in m["affected"]] == ["pkg-PYSEC-2099-1"]   # withdrawn ranges dropped
    m2 = merge("CVE-2099-0001", {"osv": [_osv_payload("GHSA-aaaa-bbbb-cccc", "2024-01-01T00:00:00Z")]})
    assert m2["withdrawn"] is True and m2["affected"] == []


# ---------------------------------------------------------------------- purl --
def test_purl_spec_fixes():
    with pytest.raises(PurlError):
        PackageURL.parse("pkg:maven/@1.3.4")
    assert str(PackageURL.parse("pkg:npm/%40angular/core@1.0")) == "pkg:npm/%40angular/core@1.0"
    assert str(PackageURL.parse("pkg:docker/x/y@sha256%3Aabc?repository_url=gcr.io")) == \
        "pkg:docker/x/y@sha256:abc?repository_url=gcr.io"


# ---------------------------------------------------------------------- SBOM --
def test_cyclonedx_xml_ignores_tools_and_subject():
    xml = b"""<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
    <metadata><tools><components><component type="application"><name>syft</name><version>1.0.0</version>
    <purl>pkg:golang/github.com/anchore/syft@1.0.0</purl></component></components></tools>
    <component type="application"><name>my-app</name><version>2.0</version></component></metadata>
    <components><component type="library"><name>lodash</name><version>4.17.20</version>
    <purl>pkg:npm/lodash@4.17.20</purl><components><component type="library"><name>inner</name>
    <version>1.0</version></component></components></component></components></bom>"""
    res = parse_sbom(xml)
    assert [c["product"] for c in res["components"]] == ["lodash", "inner"] and res["name"] == "my-app"


def test_spdx3_jsonld():
    doc = {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
        {"type": "SpdxDocument", "spdxId": "urn:doc", "name": "example-sbom"},
        {"type": "Organization", "spdxId": "urn:org1", "name": "Example Org"},
        {"type": "software_Package", "spdxId": "urn:pkg1", "name": "log4j-core",
         "software_packageVersion": "2.14.1", "suppliedBy": "urn:org1",
         "software_packageUrl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
         "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "cpe23",
                                 "identifier": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}],
         "verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": "ab" * 32}]},
        {"type": "simplelicensing_LicenseExpression", "spdxId": "urn:lic1",
         "simplelicensing_licenseExpression": "Apache-2.0"},
        {"type": "Relationship", "spdxId": "urn:r1", "from": "urn:pkg1", "relationshipType": "hasConcludedLicense",
         "to": ["urn:lic1"]}]}
    res = parse_sbom(json.dumps(doc).encode())
    assert res["format"] == "spdx3-json" and res["name"] == "example-sbom"
    c = res["components"][0]
    assert c["ecosystem"] == "Maven" and c["version"] == "2.14.1" and c["vendor"] == "Example Org"
    assert c["cpe"].startswith("cpe:2.3:a:apache:log4j") and c["licenses"] == ["Apache-2.0"]


# ----------------------------------------------------------------------- VEX --
OPENVEX = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.com/vex/1", "author": "Example",
           "timestamp": "2024-01-01T00:00:00Z", "version": 1, "statements": [
               {"vulnerability": {"name": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"]},
                "products": [{"@id": "pkg:maven/org.apache.logging.log4j/log4j-core"}],
                "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": "JndiLookup class removed from the classpath"}]}


def test_parse_openvex_and_cyclonedx_vex():
    st = parse_vex(OPENVEX)["statements"][0]
    assert st["status"] == "not_affected" and st["aliases"] == ["CVE-2021-44228"]
    assert product_matches(st["products"][0], "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "", "")
    assert not product_matches(st["products"][0], "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1", "", "")
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "components": [{"bom-ref": "c1", "name": "lodash", "purl": "pkg:npm/lodash@4.17.20"}],
           "vulnerabilities": [{"id": "CVE-2021-23337", "analysis": {"state": "not_affected",
                                "justification": "code_not_reachable"}, "affects": [{"ref": "c1"}]},
                               {"id": "CVE-2020-8203", "analysis": {"state": "resolved"},
                                "affects": [{"ref": "urn:cdx:1234/1#c1"}]}]}
    sts = parse_vex(cdx)["statements"]
    assert [s["status"] for s in sts] == ["not_affected", "fixed"]
    assert sts[0]["justification"] == "vulnerable_code_not_in_execute_path"
    assert sts[1]["products"][0]["purl"] == "pkg:npm/lodash@4.17.20"
    with pytest.raises(VexError):
        parse_vex(b"[1, 2]")


def test_vex_import_suppresses_and_reopens(svc, router):
    serve_osv(router)
    a = svc.add_asset("vex-app", authorization_note=AUTH, exposure="internet")
    svc.import_sbom(a["id"], FIX / "cyclonedx_1_5.json")
    svc.sync("osv", {"ecosystems": ["Maven"]})
    assert svc.list_matches(asset_id=a["id"])["items"][0]["status"] == "open"
    res = svc.import_vex(a["id"], json.dumps(OPENVEX).encode())
    assert res["applied"] == 1 and res["unmatched"] == 0
    m = svc.list_matches(asset_id=a["id"])["items"][0]
    assert m["status"] == "false_positive" and "VEX (openvex) not_affected" in m["notes"]
    vul = svc.export_sbom(a["id"])["vulnerabilities"][0]
    assert vul["analysis"]["state"] == "not_affected" and vul["analysis"]["justification"] == "code_not_reachable"
    # SBOM re-import keeps the statement
    svc.import_sbom(a["id"], FIX / "cyclonedx_1_5.json")
    assert svc.list_matches(asset_id=a["id"])["items"][0]["status"] == "false_positive"
    # newer statement: affected -> re-opened
    newer = json.loads(json.dumps(OPENVEX))
    newer["statements"][0].update(status="affected", timestamp="2024-02-01T00:00:00Z")
    newer["statements"][0].pop("justification")
    svc.import_vex(a["id"], newer)
    assert svc.list_matches(asset_id=a["id"])["items"][0]["status"] == "open"
    # analyst decisions are never overridden by VEX
    svc.update_match(m["id"], status="accepted_risk")
    svc.import_vex(a["id"], json.dumps(OPENVEX | {"timestamp": "2024-03-01T00:00:00Z"}).encode())
    assert svc.list_matches(asset_id=a["id"])["items"][0]["status"] == "accepted_risk"


# ------------------------------------------------------------- prioritisation --
def _v(**kw):
    base = dict(cvss_score=5.0, cvss_version="3.1", severity="medium", epss=None, epss_percentile=None,
                epss_date="", kev=False, kev_date_added="", kev_due_date="", kev_ransomware="")
    return SimpleNamespace(**(base | kw))


def test_kev_first_then_epss_floors():
    exposed = SimpleNamespace(exposure="internet", criticality="medium")
    internal = SimpleNamespace(exposure="internal", criticality="low")
    s, label, expl = E.risk_score(_v(kev=True, kev_date_added="2024-01-01"), exposed)
    assert label == "P1" and s == 70.0 and any(e["factor"] == "floor" for e in expl)
    assert E.risk_score(_v(kev=True), internal)[1] == "P2"
    assert E.risk_score(_v(epss=0.5, epss_percentile=0.99), internal)[1] == "P2"
    # a KEV entry outranks a non-exploited CVSS 9.8 on the same asset
    assert E.risk_score(_v(kev=True), exposed)[0] > E.risk_score(_v(cvss_score=9.8), exposed)[0]
    assert E.risk_score(_v(kev=True), exposed, confidence=0.6)[1] != "P1"   # weak fuzzy match: no floor


def test_export_cwe_ids_any_form():
    from webcheck_pro.vulnintel.sbom import export_cyclonedx
    bom = export_cyclonedx({"id": 1, "name": "a"}, [{"id": 1, "product": "x", "version": "1"}],
                           [{"vuln_id": "CVE-2099-0002", "component_id": 1, "status": "open"}],
                           {"CVE-2099-0002": {"cwe_ids": ["CWE-79", "79", "cwe-89", "NVD-CWE-noinfo", "", None, 22]}})
    assert bom["vulnerabilities"][0]["cwes"] == [79, 89, 22]

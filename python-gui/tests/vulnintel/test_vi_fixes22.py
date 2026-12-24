"""Fixes 22: SBOM type confusion, per-record skipping in feed imports, retire.js names -> npm purls."""

from __future__ import annotations

import io
import json
import zipfile

import pytest
from vi_helpers import fixture_bytes

from webcheck_pro.modules.security import _retire
from webcheck_pro.vulnintel.normalize import PRODUCT_ALIASES, RETIRE_NPM, lookup_alias
from webcheck_pro.vulnintel.parsers import FeedFormatError
from webcheck_pro.vulnintel.parsers import feeds as P
from webcheck_pro.vulnintel.purl import purl_for
from webcheck_pro.vulnintel.sbom import SbomError, parse_sbom
from webcheck_pro.vulnintel.sources import OsvConnector

AUTH = "Owned by our team; assessment authorised by CISO ticket SEC-1"


# ------------------------------------------------------------------------------------------- SBOM --
def test_sbom_wrong_field_types_degrade_to_missing_fields():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": "app"},
           "components": [{"name": "a", "version": "1.0", "licenses": ["MIT", {"license": {"id": "MIT"}}],
                           "supplier": "Acme", "hashes": ["x", {"alg": "SHA-256", "content": "ab"}]},
                          {"name": 5, "version": 2}, {"name": ["x"]}, "junk"]}
    res = parse_sbom(json.dumps(doc).encode())
    assert [(c["product"], c["version"]) for c in res["components"]] == [("a", "1.0"), ("5", "2")]
    assert res["components"][0]["licenses"] == ["MIT"]
    assert res["components"][0]["hashes"] == {"SHA-256": "ab"}
    assert res["name"] == ""
    spdx = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "b", "versionInfo": "3", "externalRefs": ["x"],
                                                     "checksums": [1], "supplier": ["y"]}]}
    assert [c["product"] for c in parse_sbom(json.dumps(spdx).encode())["components"]] == ["b"]


@pytest.mark.parametrize("data", [
    b'{"bomFormat":"CycloneDX","x":' + b"[" * 100_000 + b"]" * 100_000 + b"}",
    b'<bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components><component>',
    b'{"spdxVersion": "SPDX-2.3", "packages": 5}',
])
def test_sbom_malformed_raises_sbom_error_only(data):
    try:
        parse_sbom(data)
    except SbomError:
        pass


# ------------------------------------------------------------------------------------------ feeds --
NVD_GOOD = {"cve": {"id": "CVE-2021-44228", "descriptions": [{"lang": "en", "value": "x"}]}}


def test_nvd_page_skips_and_counts_bad_records():
    page = {"resultsPerPage": 4, "startIndex": 0, "totalResults": 4,
            "vulnerabilities": [NVD_GOOD, "junk", {"cve": {"id": ["CVE-1"]}},
                                {"cve": {"id": "CVE-2022-0001", "references": ["https://e/"], "metrics": []}}]}
    advs, meta = P.parse_nvd_page(page)
    assert [a.id for a in advs] == ["CVE-2021-44228", "CVE-2022-0001"]
    assert meta["skipped"] == 2


def test_kev_skips_and_counts_bad_records():
    kev = {"catalogVersion": "1", "vulnerabilities": [{"cveID": "CVE-2021-44228", "cwes": "CWE-502"}, 7,
                                                      {"cveID": 5}]}
    advs, meta = P.parse_kev(kev)
    assert [a.id for a in advs] == ["CVE-2021-44228"] and meta["skipped"] == 2


def test_record_parsers_raise_feed_format_error_on_type_confusion():
    for fn, rec in ((P.parse_osv, {"id": "GHSA-x", "aliases": "CVE-1", "affected": {"a": 1}}),
                    (P.parse_ghsa_rest, {"ghsa_id": "GHSA-x", "identifiers": "x", "vulnerabilities": [1]})):
        assert fn(rec).id == "GHSA-x"        # wrongly typed fields are ignored, the record survives
    with pytest.raises(FeedFormatError):
        P.parse_ghsa_rest(["not", "a", "dict"])
    with pytest.raises(FeedFormatError):
        P.parse_nvd_cve(5)


def test_osv_bulk_import_skips_bad_record(svc, router):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("GHSA-jfh8-c2jp-5v3q.json", fixture_bytes("osv_GHSA-jfh8-c2jp-5v3q.json"))
        z.writestr("bad-type.json", json.dumps({"id": "GHSA-bad", "affected": ["x"], "modified": {"a": 1}}))
        z.writestr("not-json.json", b"{nope")
        z.writestr("list.json", b"[1, 2]")
    router.add(OsvConnector.BUCKET + "Maven/all.zip", (200, buf.getvalue(), {"etag": '"z1"'}))
    out = svc.sync("osv", {"ecosystems": ["Maven"]})["osv"]
    assert out["created"] >= 1
    assert out["skipped"] == 2               # not-json and list.json; the type-confused record is kept
    st = {s["source"]: s for s in svc.sync_status()}
    assert any(v.get("last_stats", {}).get("skipped") == 2 for v in st.values())


# ------------------------------------------------------------------------- retire.js -> npm purl --
EXCLUDED = {"retire-example", "dont check", "jquery.prettyPhoto", "sessvars", "prototypejs", "ExtJS", "pendo",
            "swfobject", "easyXDM", "mootools", "DWR"}


def test_every_retire_component_has_npm_coordinates_or_is_documented():
    data = _retire.repository().data
    missing = []
    for comp, entry in data.items():
        if comp in EXCLUDED:
            continue
        al = lookup_alias(comp)
        if not (al and al.ecosystem == "npm" and al.package):
            missing.append(comp)
            continue
        npm = (entry or {}).get("npmname")
        if npm:
            assert al.package == npm, (comp, al, npm)
        assert str(purl_for("npm", al.package, "1.0.0")).startswith("pkg:npm/")
    assert not missing, missing


def test_retire_aliases_do_not_invent_cpes():
    for name, pkg in RETIRE_NPM.items():
        al = PRODUCT_ALIASES[name]
        assert al.package == pkg
        if al.vendor:          # only reused from a curated entry (with a CPE) for the same npm package
            assert any(a == al for n, a in PRODUCT_ALIASES.items() if n not in RETIRE_NPM)
    assert lookup_alias("axios").vendor == "" and lookup_alias("Underscore.js").vendor == "underscorejs"


def test_scan_import_gives_npm_purl_without_cpe(svc):
    a = svc.add_asset("shop.example.org", authorization_note=AUTH)
    report = {"target": "shop.example.org", "results": [{"module": "js_libraries", "data": {"libraries": [
        {"key": "axios", "library": "axios", "version": "0.21.0"},
        {"key": "select2", "library": "select2", "version": "4.0.5"},
        {"key": "jquery", "library": "jQuery", "version": "3.4.1"}]}}]}
    res = svc.import_scan_report(report, a["id"], match=False)
    assert res["components"] == 3
    comps = {c["product"]: c for c in svc.list_components(a["id"])}
    assert comps["axios"]["purl"] == "pkg:npm/axios@0.21.0" and not comps["axios"]["cpe"]
    assert comps["select2"]["purl"] == "pkg:npm/select2@4.0.5"
    assert comps["jQuery"]["cpe"].startswith("cpe:2.3:a:jquery:jquery:3.4.1")

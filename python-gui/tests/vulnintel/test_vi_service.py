"""Service / sync / matching tests on SQLite and PostgreSQL with httpx.MockTransport serving fixtures
(tests/fixtures/vulnintel – recorded test data, never shipped as app data)."""

from __future__ import annotations

import gzip
import io
import json
import zipfile

import httpx
import pytest
from vi_helpers import FIX, fixture_bytes

from webcheck_pro.vulnintel import VulnIntelError, VulnIntelService
from webcheck_pro.vulnintel.sources import CveListConnector, KevConnector, NvdConnector, OsvConnector, Syncer

AUTH = "Owned by our team; assessment authorised by CISO ticket SEC-1"


def osv_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("GHSA-jfh8-c2jp-5v3q.json", fixture_bytes("osv_GHSA-jfh8-c2jp-5v3q.json"))
    return buf.getvalue()


def serve_kev(router, official_ok=False):
    if official_ok:
        router.add(KevConnector.URL, (200, fixture_bytes("kev_catalog.json"), {"etag": '"k1"'}))
    else:
        router.add(KevConnector.URL, lambda r: (_ for _ in ()).throw(httpx.ConnectError("blocked", request=r)))
    router.add(KevConnector.MIRROR, (200, fixture_bytes("kev_catalog.json"), {"etag": '"k1"'}))


def serve_osv(router):
    router.add(OsvConnector.BUCKET + "Maven/all.zip", (200, osv_zip(), {"etag": '"z1"'}))


def no_sleep(platform):
    platform.http.sleep = lambda s: None


# ---------------------------------------------------------------- end-to-end --
def test_sbom_log4j_matches_with_kev(svc, vplatform, router):
    serve_kev(router)
    serve_osv(router)
    a = svc.add_asset("billing-service", authorization_note=AUTH, owner="platform team", criticality="critical",
                      exposure="internet", tags=["pci"])
    res = svc.import_sbom(a["id"], FIX / "cyclonedx_1_5.json")
    assert res["format"] == "cyclonedx-json" and res["added_or_updated"] == 4
    assert res["matching"]["new"] == 0          # empty database: no fabricated matches
    out = svc.sync("osv", {"ecosystems": ["Maven"]})
    assert out["osv"]["created"] == 1
    out = svc.sync("kev")
    assert out["kev"]["entries"] == 2 and out["kev"]["url"] == KevConnector.MIRROR   # official blocked -> mirror
    ms = svc.list_matches(asset_id=a["id"])["items"]
    assert len(ms) == 1
    m = ms[0]
    assert m["vuln_id"] == "CVE-2021-44228" and m["kev"] is True and m["component"] == "log4j-core 2.14.1"
    assert m["method"] == "package" and m["confidence"] == 1.0 and "2.15.0" in m["fixed_versions"]
    assert m["priority_label"] == "P1" and m["priority_score"] == 90.0   # (40+20+5+10)*1.2, no EPSS yet
    assert {e["factor"] for e in m["risk_explanation"]} >= {"cvss", "kev", "ransomware", "exposure", "criticality"}
    rem = svc.remediation(m["id"])
    assert rem["known"] and "2.15.0" in rem["fixed_versions"] and "CISA KEV required action" in rem["summary"]
    v = svc.get_vuln("GHSA-jfh8-c2jp-5v3q")        # alias lookup
    assert v["vuln_id"] == "CVE-2021-44228" and v["kev_details"]["due_date"] == "2021-12-24"
    assert sorted(v["sources"]) == ["kev", "osv"] and v["matches"][0]["asset"] == "billing-service"
    # notifications: default KEV rule + critical rule fire once each, never again
    notes = vplatform.notifications.list()
    assert any("CVE-2021-44228" in n.title for n in notes)
    n_before = len(notes)
    assert svc.run_matching()["notifications"] == 0
    assert len(vplatform.notifications.list()) == n_before
    # VEX export
    svc.update_match(m["id"], status="accepted_risk", notes="WAF rule", assignee="alice", due_date="2027-01-15")
    bom = svc.export_sbom(a["id"])
    assert bom["vulnerabilities"][0]["analysis"]["state"] == "exploitable"
    assert len(bom["components"]) == 4
    # upgrading the component auto-resolves the match
    svc.import_sbom(a["id"], json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                                    "metadata": {"component": {"type": "application", "name": "billing-service"}},
                                    "components": [
        {"type": "library", "name": "log4j-core", "group": "org.apache.logging.log4j", "version": "2.17.1",
         "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1"}]}).encode())
    assert svc.list_matches(asset_id=a["id"])["total"] == 0
    old = svc.list_matches(asset_id=a["id"], active=False)["items"]
    assert old and old[0]["status"] == "accepted_risk"     # analyst decision kept
    actions = {e.action for e in vplatform.audit.query(action="vuln.*", limit=100)}
    assert {"vuln.asset.create", "vuln.sbom.import", "vuln.match.update", "vuln.sync"} <= actions


def test_nvd_pagination_incremental_and_backoff(svc, vplatform, router):
    no_sleep(vplatform)
    calls = []
    state = {"n403": 1}

    def nvd(req: httpx.Request):
        q = dict(req.url.params)
        calls.append(q)
        if state["n403"]:
            state["n403"] -= 1
            return httpx.Response(403, content=b"rate limited")
        if "lastModStartDate" in q:
            return httpx.Response(200, json={"resultsPerPage": 0, "startIndex": 0, "totalResults": 0,
                                             "vulnerabilities": []})
        page = "nvd_page1.json" if q.get("startIndex") == "0" else "nvd_page2.json"
        return httpx.Response(200, content=fixture_bytes(page))

    router.add(NvdConnector.API, nvd)
    vplatform.connectors.get("nvd").set_credential("api_key", "test-key-123")
    syncer = Syncer(vplatform)
    syncer.store.platform.http.sleep = lambda s: None
    import webcheck_pro.vulnintel.fetch as F
    orig = F.get_with_backoff
    stats = svc.sync("nvd", {"results_per_page": 1})
    assert stats["nvd"]["created"] == 2 and stats["nvd"]["pages"] == 2
    assert calls[0]["startIndex"] == "0" and len(calls) == 3      # 403, page1, page2
    assert all(r.headers.get("apikey") == "test-key-123" for r in router.requests)
    st = {s["source"]: s for s in svc.sync_status()}["nvd"]
    assert "last_modified" in st["cursor"] and not st["last_error"]
    # incremental: 120-day windows from the cursor
    from webcheck_pro.vulnintel.sources import StateStore
    StateStore(vplatform).save("nvd", cursor={"last_modified": "2026-01-01T00:00:00"})
    calls.clear()
    svc.sync("nvd")
    assert len(calls) >= 3 and all("lastModStartDate" in c for c in calls)
    assert calls[0]["lastModStartDate"] == "2026-01-01T00:00:00.000"
    assert calls[0]["lastModEndDate"] == "2026-05-01T00:00:00.000"
    assert F.get_with_backoff is orig
    r = svc.search("log4j")
    assert r["total"] == 1 and r["items"][0]["vuln_id"] == "CVE-2021-44228"
    assert svc.search(cvss_min=9.9)["total"] == 1
    assert svc.search(vendor="apache", product="http_server")["items"][0]["vuln_id"] == "CVE-2021-41773"
    assert svc.search(cwe="CWE-22")["total"] == 1
    assert svc.search(kev=True)["total"] == 1      # NVD cisaExploitAdd marks log4j
    assert svc.search("traversal", severity="critical")["total"] == 1
    assert svc.search(published_from="2021-12-01", published_to="2021-12-31")["total"] == 1


def test_history_versioning_and_merge(svc, vplatform, router):
    serve_osv(router)
    svc.sync("osv", {"ecosystems": ["Maven"]})
    h = svc.history("CVE-2021-44228")
    assert len(h) == 1 and h[0]["change_type"] == "created"
    # same data again: idempotent, no new version
    st = svc.sync("osv", {"ecosystems": ["Maven"], "full": True})
    assert st["osv"].get("unchanged", 0) >= 1 and len(svc.history("CVE-2021-44228")) == 1
    serve_kev(router, official_ok=True)
    svc.sync("kev")
    h = svc.history("CVE-2021-44228")
    assert len(h) == 2 and h[1]["source"] == "kev" and h[1]["changes"]["kev"] == {"old": False, "new": True}
    # CVE List V5 single fetch adds the CNA record
    router.add(CveListConnector.RAW + "cves/2021/44xxx/CVE-2021-44228.json",
               (200, fixture_bytes("cve5_CVE-2021-44228.json"), {}))
    svc.sync("cvelist", {"cve_ids": ["CVE-2021-44228"]})
    v = svc.get_vuln("CVE-2021-44228")
    assert {"osv", "kev", "cvelist"} <= set(v["sources"]) and v["record_version"] == 3
    assert v["cna_affected"] and v["title"]


def test_epss_csv_and_cwe_and_etag(svc, vplatform, router):
    serve_osv(router)
    svc.sync("osv", {"ecosystems": ["Maven"]})
    gz = gzip.compress(fixture_bytes("epss_scores.csv"))
    seen = []

    def epss(req):
        seen.append(req.headers.get("if-none-match"))
        if req.headers.get("if-none-match") == '"e1"':
            return httpx.Response(304)
        return httpx.Response(200, content=gz, headers={"etag": '"e1"'})

    router.add("https://epss.cyentia.com/", epss)
    assert svc.sync("epss")["epss"]["epss"] == 3
    assert svc.sync("epss")["epss"] == {"not_modified": True}
    assert seen == [None, '"e1"']
    v = svc.get_vuln("CVE-2021-44228")
    assert v["epss"] == pytest.approx(0.94358) and v["epss_date"] == "2026-12-19"
    assert svc.search(epss_min=0.9)["total"] == 1
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("cwec_v4.16.xml", fixture_bytes("cwec_sample.xml"))
    router.add("https://cwe.mitre.org/", (200, buf.getvalue(), {}))
    assert svc.sync("cwe")["cwe"]["cwe"] == 4
    c = svc.get_cwe("502")
    assert c["parents"] == ["CWE-913"] and svc.get_cwe("CWE-913")["children"] == ["CWE-502"]
    assert svc.get_vuln("CVE-2021-44228")["cwes"][0]["cwe_id"]


def test_scan_report_import_cpe_matching(svc, vplatform, router):
    def nvd(req):
        return httpx.Response(200, content=fixture_bytes("nvd_page2.json" if req.url.params.get("startIndex") == "1"
                                                         else "nvd_page1.json"))
    router.add(NvdConnector.API, nvd)
    svc.sync("nvd", {"results_per_page": 1})
    a = svc.add_asset("shop.example.org", authorization_note=AUTH, criticality="high", exposure="internet")
    report = json.loads(fixture_bytes("scan_report.json"))
    res = svc.import_scan_report(report, "shop.example.org")
    assert res["components"] == 3 and res["unversioned"] == 1      # Apache 2.4.49, PHP (no version), jQuery 3.4.1
    comps = {c["product"]: c for c in svc.list_components(a["id"])}
    assert comps["Apache"]["cpe"] == "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    assert comps["jQuery"]["purl"] == "pkg:npm/jquery@3.4.1"
    ms = svc.list_matches(asset_id=a["id"])["items"]
    assert [m["vuln_id"] for m in ms] == ["CVE-2021-41773"] and ms[0]["method"] == "cpe"
    # re-import is idempotent
    assert svc.import_scan_report(report, a["id"])["matching"]["new"] == 0
    summary = svc.risk_summary()
    assert summary["open_matches"] == 1 and summary["by_severity"]["critical"] == 1
    assert summary["per_asset"][0]["asset"] == "shop.example.org"
    svc.snapshot()
    t = svc.trends(30)
    assert t["series"]["open"] == [1] and t["heatmap"] and t["timeline"][0]["category"] == "shop.example.org"
    from webcheck_pro.viz import build_heatmap_html, build_timeline_html
    assert "<html" in build_heatmap_html(records=t["heatmap"], x_field="severity", y_field="asset",
                                         value_field="count", agg="sum").lower()
    assert "<html" in build_timeline_html(t["timeline"]).lower()


def test_manual_component_cpe_and_rbac(svc, vplatform, router):
    with pytest.raises(VulnIntelError):
        svc.add_asset("x", authorization_note="  ")
    a = svc.add_asset("x", authorization_note=AUTH)
    with pytest.raises(VulnIntelError):
        svc.add_component(a["id"], purl="not a purl")
    c = svc.add_component(a["id"], cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
    assert c["product"] == "http_server" and c["version"] == "2.4.49"
    from webcheck_pro.platform.security import Principal, PermissionDenied
    viewer = Principal(username="v", user_id=None, roles=["viewer"], permissions=frozenset({"vuln:read"}), via="test")
    with pytest.raises(PermissionDenied):
        svc.add_asset("y", authorization_note=AUTH, principal=viewer)
    assert svc.list_assets(principal=viewer)[0]["components"] == 1
    svc.delete_asset(a["id"])
    assert svc.list_assets() == []


def test_rules_and_connector_status(svc, vplatform, router):
    r = svc.add_rule("EPSS over 0.5", conditions={"min_epss": 0.5, "min_criticality": "medium"})
    assert r["id"] and any(x["name"] == "EPSS over 0.5" for x in svc.list_rules())
    with pytest.raises(VulnIntelError):
        svc.add_rule("bad", conditions={"nope": 1})
    names = {s["source"]: s for s in svc.sync_status()}
    assert set(names) >= {"nvd", "kev", "epss", "osv", "ghsa", "cvelist", "cwe"}
    assert names["nvd"]["state"] == "ready"         # key optional
    kinds = vplatform.jobs.registry.kinds()
    assert "vulnintel.sync_nvd" in kinds and "vulnintel.match" in kinds
    assert vplatform.scheduler.get("vulnintel.sync_kev") is not None


def test_sync_job_through_worker(splatform, router):
    from webcheck_pro.platform.worker import Worker
    serve_kev(router, official_ok=True)
    jid = VulnIntelService(splatform).sync("kev", background=True)["jobs"]["kev"]
    Worker(splatform, concurrency=1).run_until_idle(timeout=30)
    job = splatform.jobs.get(jid)
    assert job.status == "succeeded", job.error
    assert job.result["entries"] == 2
    # disabled connector -> permanent failure, no fabricated data
    splatform.connectors.set_enabled("kev", False)
    jid = splatform.jobs.enqueue("vulnintel.sync_kev", {})
    Worker(splatform, concurrency=1).run_until_idle(timeout=30)
    assert splatform.jobs.get(jid).status == "failed"


def test_ghsa_rest_paging(svc, vplatform, router):
    page = fixture_bytes("ghsa_rest_page.json")
    router.add("https://api.github.com/advisories?", (200, page, {
        "link": '<https://api.github.com/advisories/p2?after=x>; rel="next"'}))
    router.add("https://api.github.com/advisories/p2", (200, b"[]", {}))
    st = svc.sync("ghsa")
    assert st["ghsa"]["pages"] == 2 and st["ghsa"]["created"] == 1
    assert svc.get_vuln("CVE-2021-44228")["fixed"][0]["version"] == "2.15.0"


def test_retention_and_erasure(svc, vplatform, router):
    import datetime as dt
    serve_osv(router)
    svc.sync("osv", {"ecosystems": ["Maven"]})
    a = svc.add_asset("a1", authorization_note=AUTH, owner="Jane Doe")
    assert svc.purge_history(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)) >= 1
    assert svc.history("CVE-2021-44228") == []
    rid = vplatform.privacy.submit_request("erasure", "Jane Doe")
    vplatform.privacy.execute_request(rid, actor="dpo")
    assert svc.get_asset(a["id"])["owner"] == ""

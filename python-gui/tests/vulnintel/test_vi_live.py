"""LIVE checks against official sources reachable from restricted networks. Skipped unless WCP_LIVE=1."""

from __future__ import annotations

import os

import pytest

pytestmark = [pytest.mark.live,
              pytest.mark.skipif(os.environ.get("WCP_LIVE") != "1", reason="set WCP_LIVE=1 for live tests")]


@pytest.fixture
def live(tmp_path):
    from webcheck_pro.platform.services import Platform
    from webcheck_pro.vulnintel import VulnIntelService
    p = Platform.for_testing(tmp_path, migrate=False)
    p.load_plugins(["webcheck_pro.vulnintel"])
    p.migrate()
    p.ready()
    yield p, VulnIntelService(p)
    p.close()


def test_live_kev_mirror(live):
    p, svc = live
    out = svc.sync("kev", match_after=False)["kev"]
    assert out["entries"] > 1000                  # official URL may be blocked -> GitHub mirror used
    v = svc.get_vuln("CVE-2021-44228")
    assert v["kev"] and v["kev_details"]["date_added"] == "2021-12-10"


def test_live_cve_v5_raw_and_delta(live):
    p, svc = live
    svc.sync("cvelist", {"cve_ids": ["CVE-2021-44228"]}, match_after=False)
    v = svc.get_vuln("CVE-2021-44228")
    assert v and "cvelist" in v["sources"] and v["cvss_score"] == 10.0
    delta = p.connectors.get("cvelist").delta_log()
    assert isinstance(delta, list) and delta and "fetchTime" in delta[0]


def test_live_osv_bucket_and_match(live):
    p, svc = live
    a = svc.add_asset("live-check", authorization_note="test asset in temporary database")
    svc.add_component(a["id"], purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", match=False)
    out = svc.sync("osv", {"ecosystems": ["Maven"]})       # full Maven all.zip from the OSV bucket
    assert out["osv"]["Maven:records"] > 1000
    ids = {m["vuln_id"] for m in svc.list_matches(asset_id=a["id"])["items"]}
    assert "CVE-2021-44228" in ids and "CVE-2021-45046" in ids
    # incremental path (modified_id.csv) right after the full download
    out2 = svc.sync("osv", {"ecosystems": ["Maven"]}, match_after=False)
    assert "Maven:incremental" in out2["osv"] or out2["osv"].get("Maven:not_modified")


def test_live_ghsa_repo_file(live):
    p, svc = live
    from webcheck_pro.vulnintel.parsers.feeds import parse_osv
    rec = p.connectors.get("ghsa").repo_file(
        "advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json")
    a = parse_osv(rec, source="ghsa")
    assert a.canonical_id == "CVE-2021-44228" and a.affected

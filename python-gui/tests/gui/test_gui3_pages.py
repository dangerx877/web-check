"""Every page of the platform shell constructs and shows real data created through the service APIs."""

from __future__ import annotations

import datetime as dt
import html

from gui_helpers import FIX, settle, shot, wait_until
from PySide6.QtCore import Qt

AUTH = "Owned by the test team; assessment authorised (test fixture)"


def test_all_pages_construct(make_shell):
    w = make_shell()
    from webcheck_pro.gui.shell import NAV
    for key, *_ in NAV:
        page = w.show_page(key)
        assert page is not None, key
        settle()
        assert key not in w.page_errors, w.page_errors.get(key)
        shot(w, key)
    # the classic scanner is embedded unchanged as the Website Scan page
    from webcheck_pro.gui.main_window import MainWindow
    scan = w.page("scan")
    assert isinstance(scan, MainWindow) and scan.target_edit is not None


def test_jobs_monitor_follows_real_job(make_shell, gplatform):
    @gplatform.jobs.handler("test.gui_steps", max_attempts=1, description="GUI test job")
    def steps(ctx, payload):
        for i in range(4):
            ctx.progress((i + 1) / 4, f"step {i + 1}", force=True)
        ctx.log("all steps done")
        return {"steps": 4}

    w = make_shell(background=True)
    jid = gplatform.jobs.enqueue("test.gui_steps", {}, created_by="local")
    page = w.show_page("jobs", jid)
    wait_until(lambda: gplatform.jobs.get(jid).status == "succeeded", 30, "job finished")
    page.poll_events()
    wait_until(lambda: "step 4" in page.event_log.toPlainText(), 15, "progress events")
    text = page.event_log.toPlainText()
    assert "step 1" in text and "all steps done" in text
    assert page.progress.value() == 1000
    page.refresh()
    settle()
    assert any(r["id"] == jid and r["status"] == "succeeded" for r in page.table.model.rows)
    shot(w, "jobs_live")


def test_vuln_page_sbom_import_lists_matches(make_shell, gplatform, router):
    import io
    import zipfile

    from webcheck_pro.vulnintel import VulnIntelService
    from webcheck_pro.vulnintel.sources import KevConnector, OsvConnector
    vfix = FIX / "vulnintel"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("GHSA-jfh8-c2jp-5v3q.json", (vfix / "osv_GHSA-jfh8-c2jp-5v3q.json").read_bytes())
    router.add(OsvConnector.BUCKET + "Maven/all.zip", (200, buf.getvalue(), {}))
    router.add(KevConnector.URL, (200, (vfix / "kev_catalog.json").read_bytes(), {}))
    svc = VulnIntelService(gplatform)
    svc.sync("osv", {"ecosystems": ["Maven"]})          # fixture advisory into the local DB (test data)
    svc.sync("kev")
    asset = svc.add_asset("billing-service", authorization_note=AUTH, criticality="critical", exposure="internet")

    w = make_shell()
    page = w.show_page("vulns")
    settle()
    assert page.matches.model.rowCount() == 0
    done = []
    page.import_sbom(asset["id"], str(vfix / "cyclonedx_1_5.json"), on_done=done.append)
    wait_until(lambda: done, 30, "sbom import")
    settle()
    rows = page.matches.model.rows
    assert [r["vuln_id"] for r in rows] == ["CVE-2021-44228"]
    assert rows[0]["kev"] is True and rows[0]["component"] == "log4j-core 2.14.1"
    assert page.card_vals["open_matches"].text() == "1"
    page.matches.view.selectRow(0)
    settle()
    assert "CVE-2021-44228" in page.match_detail.toPlainText()
    # search + detail with CVSS/EPSS/KEV/remediation
    page.tabs.setCurrentIndex(1)
    page.s_query.setText("CVE-2021-44228")
    page.search()
    settle()
    assert page.results.model.rowCount() >= 1
    page.results.view.selectRow(0)
    settle()
    txt = page.vuln_detail.toPlainText()
    assert "CISA KEV" in txt and "Remediation" in txt
    page.tabs.setCurrentIndex(2)
    page.asset_table.select_where(lambda r: r["id"] == asset["id"])
    settle()
    assert page.comp_table.model.rowCount() == 4
    page.tabs.setCurrentIndex(3)
    settle()
    states = {r["source"]: r for r in page.sync_table.model.rows}
    assert states["kev"]["last_success"] and states["nvd"]["state"]
    page.tabs.setCurrentIndex(0)
    shot(w, "vulns_matches")


def test_research_not_configured_chips_and_org_detail(make_shell, gplatform):
    from webcheck_pro.platform.privacy import Provenance
    from webcheck_pro.research.records import OrgBundle, OrgRecord
    prov = Provenance("gleif", url="https://registry.test/L1", retrieved_at=dt.datetime(2026, 5, 1,
                                                                                       tzinfo=dt.timezone.utc),
                      reliability=0.9)
    org_id = gplatform.research.save_bundle(OrgBundle(OrgRecord(
        source="gleif", source_id="L1", name="Testco <script>alert(1)</script> Holdings", provenance=prov,
        identifiers={"lei": "TESTLEI0000000000009"}, country="GB", verification="verified")))
    w = make_shell()
    page = w.show_page("research")
    settle()
    from webcheck_pro.gui.pages.base import Chip
    chips = page.chip_host.findChildren(Chip)
    texts = [c.text() for c in chips]
    assert any("Companies House" in t and "not configured" in t for t in texts), texts
    assert any(c.state == "not_configured" for c in chips)
    assert page.org_table.model.rowCount() == 1
    page.tabs.setCurrentIndex(1)
    page.org_table.view.selectRow(0)
    settle()
    assert page.current_org == org_id
    top = [page.facts.topLevelItem(i).text(0) for i in range(page.facts.topLevelItemCount())]
    assert any(t.startswith("name") for t in top)
    # graph visualisation is generated (fallback view saves a standalone html file)
    page.detail_tabs.setCurrentIndex(2)
    settle()
    f = page.viz["graph"].current_file
    assert f is not None and f.exists()
    content = f.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in content
    shot(w, "research")


def test_ai_page_no_model_configured(make_shell):
    w = make_shell()
    page = w.show_page("ai")
    settle()
    assert "no model configured" in page.status_label.text().lower()
    assert not page.ask_btn.isEnabled()
    page.question.setText("anything")
    page.ask()      # must not call anything
    settle()
    assert page.transcript.toPlainText() == ""


def test_analysis_review_queue_confirm_reject(make_shell, gplatform):
    from webcheck_pro.analysis import Record, get_service
    svc = get_service(gplatform)
    svc.ingest([Record("organisation", "a", "Clitest Ltd", {"name": "Clitest Ltd", "city": "Leeds"}, source="gleif"),
                Record("organisation", "b", "Clitest Limited", {"name": "Clitest Limited", "city": "Leeds"},
                       source="opencorporates"),
                Record("organisation", "c", "Clitest Lt", {"name": "Clitest Lt"}, source="wikidata")])
    svc.resolve_now("organisation")
    w = make_shell()
    page = w.show_page("analysis")
    settle()
    pending = page.cands.model.rowCount()
    assert pending >= 1
    page.query.setText("clitest")
    page.search()
    settle()
    assert page.results.model.rowCount() == 3
    page.tabs.setCurrentIndex(1)
    page.cands.view.selectRow(0)
    cid = page.cands.selected_row()["id"]
    svc.confirm_candidate(cid, actor="local")      # same call the Confirm button makes (dialog-free)
    page.load_candidates()
    settle()
    assert page.cands.model.rowCount() == pending - 1
    shot(w, "analysis")


def test_crawler_page_lists_crawls(make_shell, gplatform):
    from webcheck_pro.crawler.service import CrawlerService
    svc = CrawlerService(gplatform)
    cid = svc.create_crawl(svc.make_config("https://site.test/"), "local")
    w = make_shell()
    page = w.show_page("crawler")
    settle()
    assert [r["id"] for r in page.crawls.model.rows] == [cid]
    page.open_report(cid)
    settle()
    assert page.report_title.text().startswith(f"Crawl #{cid}")
    shot(w, "crawler")


def test_xss_strings_render_escaped(make_shell, gplatform):
    from webcheck_pro.gui.pages.vulns import vuln_detail_html
    evil = "<img src=x onerror=alert(1)>"
    out = vuln_detail_html({"vuln_id": evil, "title": evil, "description": evil, "references": [
        {"url": "javascript:alert(1)", "tags": [evil]}]})
    assert "<img" not in out and html.escape(evil) in out and "href='javascript" not in out
    from webcheck_pro.vulnintel import VulnIntelService
    VulnIntelService(gplatform).add_asset(evil, authorization_note=AUTH)
    w = make_shell()
    page = w.show_page("vulns")
    settle()
    page.tabs.setCurrentIndex(2)
    m = page.asset_table.model
    assert m.data(m.index(0, 1), Qt.DisplayRole) == evil          # shown as plain text
    from webcheck_pro.gui.pages.base import Chip, plain
    assert plain(evil).textFormat() == Qt.PlainText and Chip(evil).textFormat() == Qt.PlainText


def test_dashboard_layout_saved_per_user(make_shell):
    w = make_shell()
    page = w.show_page("home")
    settle()
    assert page.widgets and page.viz.current_file is not None
    page.set_layout(["kpi_jobs", "jobs"])
    assert [x["id"] for x in page.widgets] == ["kpi_jobs", "jobs"]
    assert w.ctx.prefs.get("dashboard.local") == ["kpi_jobs", "jobs"]

"""Headless GUI tests (QT_QPA_PLATFORM=offscreen)."""

import os

os.environ["QT_QPA_PLATFORM"] = "offscreen"

import json  # noqa: E402
import stat  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import pytest  # noqa: E402
from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from webcheck_pro.core.models import Category, Finding, Intrusiveness, ModuleResult, ScanReport, Severity  # noqa: E402
from webcheck_pro.core.module import load_all  # noqa: E402

SCREENSHOT_DIR = os.environ.get("WCP_SCREENSHOT_DIR", "/tmp/claude-0/s/645521733498/scratchpad")


@pytest.fixture(scope="session")
def qapp(tmp_path_factory):
    os.environ["WEBCHECK_PRO_HOME"] = str(tmp_path_factory.mktemp("wcp_home"))
    from webcheck_pro.gui import theme
    from webcheck_pro.gui.app import create_app
    app = create_app(["test"])
    theme.apply_theme(app, "dark")
    yield app


@pytest.fixture
def window(qapp):
    from webcheck_pro.gui.main_window import MainWindow
    from webcheck_pro.gui.settings import AppSettings, ScanSettings
    settings = AppSettings()
    settings.set_scan(ScanSettings(timeout=3, module_timeout=10, workers=6, use_third_party=False))
    w = MainWindow(settings)
    w.notifications = []
    w.notify = lambda kind, title, text: w.notifications.append((kind, title, text))
    w.resize(1440, 900)
    w.show()
    qapp.processEvents()
    yield w
    if w.controller.running:
        w.controller.cancel()
        _wait_idle(w, 30)
    w.close()
    w.deleteLater()
    qapp.processEvents()


def _pump(ms=50):
    """Process events while releasing the GIL (QTest.qWait can starve the scan/server threads)."""
    end = time.monotonic() + ms / 1000
    app = QApplication.instance()
    while True:
        app.processEvents()
        if time.monotonic() >= end:
            break
        time.sleep(0.01)


def _wait_idle(w, timeout=60.0):
    end = time.monotonic() + timeout
    while w.controller.running and time.monotonic() < end:
        _pump(20)
    _pump(50)
    return not w.controller.running


def _fast_modules():
    reg = load_all()
    names = [n for n, cls in reg.items()
             if cls.level <= Intrusiveness.SAFE and not cls.third_party
             and cls.category in (Category.RECON, Category.SECURITY)]
    assert "http_info" in names
    return names


# --------------------------------------------------------------------------------------------
def test_main_window_constructs(window):
    assert window.windowTitle() == "WebCheck Pro"
    assert [window.tabs.tabText(i).split(" (")[0] for i in range(window.tabs.count())] == \
        ["Dashboard", "Findings", "Results", "Log"]
    assert window.profile_combo.count() == 3
    assert window.log_view.console.maximumBlockCount() == 5000
    assert not window.stop_btn.isEnabled()


def test_module_tree_and_profile_levels(window):
    reg = load_all()
    tree = window.module_tree
    assert set(tree._items) == set(reg)
    for name, cls in reg.items():
        assert tree.item(name).text(0) == (cls.label or name)

    window.profile_combo.setCurrentIndex(0)   # passive
    for name, cls in reg.items():
        if cls.level > Intrusiveness.PASSIVE:
            assert not tree.is_enabled(name)
            assert tree.item(name).checkState(0) == Qt.Unchecked
    assert all(reg[n].level == Intrusiveness.PASSIVE for n in tree.selected())
    assert not window.auth_check.isVisible()

    window.profile_combo.setCurrentIndex(1)   # standard
    for name, cls in reg.items():
        assert tree.is_enabled(name) == (cls.level <= Intrusiveness.SAFE)
    safe = [n for n, c in reg.items() if c.level == Intrusiveness.SAFE]
    assert all(n in tree.selected() for n in safe)   # re-enabled modules are re-checked

    window.profile_combo.setCurrentIndex(2)   # active
    assert window.auth_check.isVisible()
    assert all(tree.is_enabled(n) for n in reg)

    tree.set_all(False)
    assert tree.selected() == []
    tree.set_all(True)
    assert set(tree.selected()) == set(reg)
    tree.search.setText("http overview")
    assert not tree.item("http_info").isHidden()
    assert any(tree.item(n).isHidden() for n in reg if n != "http_info") or len(reg) == 1
    tree.search.setText("")


def test_scan_against_vulnerable_server(window, vuln_url):
    names = _fast_modules()
    window.profile_combo.setCurrentIndex(1)
    window.module_tree.set_selected(names)
    assert set(window.module_tree.selected()) == set(names)
    window.target_edit.setText(vuln_url)
    assert "private/loopback" in window.target_status.text()

    assert window.start_scan() is True
    assert window.controller.running
    assert not window.scan_btn.isEnabled() and window.stop_btn.isEnabled()
    assert _wait_idle(window, 60), "scan did not finish within 60s"
    assert window.notifications == []

    rep = window.report
    assert rep is not None and len(rep.results) == len(names)
    assert window.scan_btn.isEnabled()
    # dashboard
    assert window.dashboard.status_table.rowCount() == len(names)
    assert window.dashboard.score_label.text().endswith("/ 100")
    assert window.dashboard.badge.grade in "ABCDEF"
    assert window.dashboard.summary["host"].text() == "127.0.0.1"
    assert window.dashboard.summary["requests"].text().isdigit()
    statuses = {window.dashboard.status_table.item(r, 1).text()
                for r in range(window.dashboard.status_table.rowCount())}
    assert statuses <= {"ok", "error", "skipped"} and "ok" in statuses
    # findings
    assert window.findings_view.model.rowCount() == len(rep.findings)
    if any(reg_cls.category == Category.SECURITY for reg_cls in (load_all()[n] for n in names)):
        assert window.findings_view.model.rowCount() > 0
        assert window.dashboard.top_table.rowCount() == min(10, len(rep.findings))
    total = sum(int(window.dashboard.cards[s].value.text()) for s in Severity)
    assert total == len(rep.findings)
    # results tree
    assert window.results_view.select_module("http_info")
    tree = window.results_view.tree
    keys = {tree.topLevelItem(i).text(0) for i in range(tree.topLevelItemCount())}
    assert {"status", "headers", "final_url"} <= keys
    window.results_view.raw_toggle.setChecked(True)
    assert json.loads(window.results_view.raw.toPlainText())["status"] == 200
    # log + history
    assert "Finished" in window.log_view.text()
    assert window.last_history_path is not None and window.last_history_path.exists()
    if os.name != "nt":                # Windows has no POSIX mode bits; the profile directory's ACL applies
        assert stat.S_IMODE(window.last_history_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(window.last_history_path.parent.stat().st_mode) == 0o700

    # screenshots for visual review
    if SCREENSHOT_DIR and os.path.isdir(SCREENSHOT_DIR):
        window.tabs.setCurrentWidget(window.dashboard)
        _pump(50)
        window.grab().save(os.path.join(SCREENSHOT_DIR, "gui_dashboard.png"))
        window.tabs.setCurrentWidget(window.findings_view)
        window.findings_view.table.selectRow(0)
        _pump(50)
        window.grab().save(os.path.join(SCREENSHOT_DIR, "gui_findings.png"))

    # export (JSON always works; via reports package or built-in fallback)
    out = Path(os.environ["WEBCHECK_PRO_HOME"]) / "export.json"
    assert window.export_to(str(out), "json")
    assert json.loads(out.read_text())["host"] == "127.0.0.1"


def test_stop_cancels_scan(window, vuln_url):
    window.module_tree.set_selected(_fast_modules())
    window.target_edit.setText(vuln_url)
    assert window.start_scan()
    window.stop_scan()
    assert _wait_idle(window, 60)
    assert window.scan_btn.isEnabled()


def _sample_report_dict():
    rep = ScanReport(target="https://example.test/", host="example.test", profile="standard",
                     started_at="2026-01-01T10:00:00", finished_at="2026-01-01T10:00:12")
    rep.results.append(ModuleResult("security_headers", "Security Headers", Category.SECURITY,
                                    data={"headers": {"server": "nginx"}, "list": [1, 2, {"a": None}]},
                                    findings=[Finding("CSP missing", Severity.MEDIUM, "desc", "ev", "fix",
                                                      ["https://owasp.org/"], "security_headers"),
                                              Finding("HSTS missing", Severity.HIGH, module="security_headers")],
                                    duration=0.5))
    rep.results.append(ModuleResult("dns_records", "DNS Records", Category.RECON,
                                    data={"A": ["93.184.216.34"]}, duration=0.2))
    rep.results.append(ModuleResult("whois_rdap", "WHOIS", Category.RECON, skipped="IP target"))
    return rep.to_dict()


def test_load_report_dict(window):
    d = _sample_report_dict()
    d["results"][0]["findings"].append({"title": "weird", "severity": "BOGUS", "references": "notalist"})
    rep = window.load_report_dict(d, source="sample.json")
    assert window.read_only and window.banner.isVisible()
    assert window.findings_view.model.rowCount() == 3
    assert window.dashboard.summary["ip"].text() == "93.184.216.34"
    assert window.dashboard.summary["duration"].text() == "12.0s"
    assert window.dashboard.status_table.rowCount() == 3
    assert window.dashboard.badge.grade == rep.grade()
    assert window.results_view.list.count() == 3
    # severity filter through the proxy
    window.findings_view.sev_checks[int(Severity.HIGH)].setChecked(False)
    assert window.findings_view.proxy.rowCount() == 2
    window.findings_view.search.setText("csp")
    assert window.findings_view.proxy.rowCount() == 1


def test_history_roundtrip_and_sanitising(window):
    from webcheck_pro.gui.settings import delete_history, list_history, sanitize_filename, save_history
    assert sanitize_filename("../../etc/passwd") == "etc_passwd"
    assert sanitize_filename("<script>") == "script"
    assert sanitize_filename("") == "target"
    d = _sample_report_dict()
    d["host"] = "../evil/<x>"
    p = save_history(d)
    assert p.parent.name == "history" and "/" not in p.name and ".." not in p.name
    assert any(e.path == p for e in list_history())
    assert window.open_report_file(str(p))
    assert window.report.host == "../evil/<x>"
    assert window.dashboard.summary["host"].textFormat() == Qt.PlainText
    assert delete_history(p) and not p.exists()
    assert not delete_history(Path("/etc/passwd"))


def test_finding_detail_is_html_escaped(window):
    payload = "<img src=x onerror=alert(1)>"
    d = _sample_report_dict()
    d["results"][0]["findings"] = [{
        "title": payload, "severity": "CRITICAL", "module": "security_headers",
        "description": "<script>alert('d')</script>", "evidence": "<b>bold</b>",
        "recommendation": "<a href='javascript:alert(1)'>x</a>",
        "references": ["javascript:alert(1)", "https://example.org/?a=<b>"]}]
    window.load_report_dict(d)
    view = window.findings_view
    view.table.selectRow(0)
    _pump(10)
    html = view.detail.toHtml()
    text = view.detail.toPlainText()
    assert payload in text                      # shown literally...
    assert "<img" not in html                   # ...but never as markup
    assert "<script" not in html
    assert "<b>bold" not in html
    assert '<a href="javascript' not in html and "<a href='javascript" not in html
    assert "<a href=" not in html.split("REFERENCES")[0]     # no anchors outside the references list
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert 'href="https://example.org/?a=&lt;b&gt;"' in html
    # table cell is plain text too
    assert view.proxy.index(0, 1).data() == payload


def test_active_profile_requires_authorisation(window, vuln_url):
    window.target_edit.setText(vuln_url)
    window.profile_combo.setCurrentIndex(2)
    window.module_tree.set_selected(["http_info"])
    assert not window.auth_check.isChecked()
    asked = []
    window.confirm_active = lambda host, mods: asked.append(mods) or False
    assert window.start_scan() is False
    assert not window.controller.running
    assert window.notifications and window.notifications[-1][1] == "Authorisation required"
    assert asked == []                         # never reached the confirmation dialog

    window.auth_check.setChecked(True)
    assert window.start_scan() is False        # user declined confirmation
    assert len(asked) == 1 and not window.controller.running

    window.confirm_active = lambda host, mods: True
    assert window.start_scan() is True
    assert window.controller.worker.config.authorized is True
    assert window.controller.worker.config.profile == "active"
    assert _wait_idle(window, 60)

    # switching away from active clears the authorisation box
    window.profile_combo.setCurrentIndex(1)
    assert not window.auth_check.isChecked()
    assert window.start_scan() is True
    assert window.controller.worker.config.authorized is False
    assert _wait_idle(window, 60)


def test_theme_toggle(window, qapp):
    from webcheck_pro.gui import theme
    start = theme.current_theme()
    window.toggle_theme()
    assert theme.current_theme() != start
    window.toggle_theme()
    assert theme.current_theme() == start


def test_main_module_cli_delegation(monkeypatch):
    import sys
    import types

    import webcheck_pro.__main__ as entry
    fake = types.ModuleType("webcheck_pro.cli")
    calls = []
    fake.main = lambda argv: calls.append(argv) or 0
    monkeypatch.setitem(sys.modules, "webcheck_pro.cli", fake)
    assert entry.main(["--cli", "example.com", "--profile", "passive"]) == 0
    assert calls == [["example.com", "--profile", "passive"]]


def test_results_tree_copy_and_hostile_report_file(window, tmp_path):
    from webcheck_pro.gui.widgets.results import ResultsView
    window.load_report_dict(_sample_report_dict())
    assert window.results_view.select_module("security_headers")
    tree = window.results_view.tree
    headers = next(tree.topLevelItem(i) for i in range(tree.topLevelItemCount())
                   if tree.topLevelItem(i).text(0) == "headers")
    assert json.loads(ResultsView.value_text(headers)) == {"server": "nginx"}
    assert ResultsView.value_text(headers.child(0)) == "nginx"
    # malformed / hostile files are rejected with a message, never crash
    bad = tmp_path / "bad.json"
    bad.write_text("[" * 100000)
    assert window.open_report_file(str(bad)) is False
    bad.write_text("[1, 2, 3]")
    assert window.open_report_file(str(bad)) is False
    assert window.notifications and window.notifications[-1][0] == "error"

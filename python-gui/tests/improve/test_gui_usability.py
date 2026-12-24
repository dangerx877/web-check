"""Usability / accessibility tests of the desktop GUI (agent 19-gui): contrast, accessible names, keyboard
navigation, slow-module responsiveness and safe close, embedded scan page, persistence, actionable errors."""

from __future__ import annotations

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import sys  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

import httpx  # noqa: E402
import pytest  # noqa: E402
from PySide6.QtCore import Qt, QTimer  # noqa: E402
from PySide6.QtGui import QGuiApplication  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from webcheck_pro.core.models import Category, Finding, Intrusiveness, ModuleResult, ScanReport, Severity  # noqa: E402
from webcheck_pro.core.module import REGISTRY, BaseModule, load_all  # noqa: E402

SHOTS = Path(os.environ.get("WCP_SCREENSHOT_DIR", "/tmp/claude-0/s/645521733498/scratchpad")) / "19-gui"


@pytest.fixture(scope="module")
def qapp(tmp_path_factory):
    os.environ["WEBCHECK_PRO_HOME"] = str(tmp_path_factory.mktemp("wcp_home_19"))
    from webcheck_pro.gui import theme
    from webcheck_pro.gui.app import create_app
    app = create_app(["test"])
    theme.apply_theme(app, "dark")
    yield app
    theme.apply_theme(app, "dark")


def pump(ms: float = 50) -> None:
    app = QApplication.instance()
    end = time.monotonic() + ms / 1000
    while True:
        app.processEvents()
        time.sleep(0.005)
        if time.monotonic() >= end:
            break


def wait_until(pred, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        pump(20)
        if pred():
            return True
    raise AssertionError("timed out")


class _SlowModule(BaseModule):
    """Deliberately slow fake module that ignores cancellation (worst case for responsiveness)."""
    name = "zz_slow_fake_19"
    label = "Slow fake module"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    seconds = 3.0

    def run(self):
        time.sleep(self.seconds)
        return {"slept": self.seconds}


@pytest.fixture
def slow_module():
    load_all()
    REGISTRY[_SlowModule.name] = _SlowModule
    yield _SlowModule
    REGISTRY.pop(_SlowModule.name, None)


@pytest.fixture
def window(qapp, tmp_path):
    from webcheck_pro.gui.main_window import MainWindow
    from webcheck_pro.gui.settings import AppSettings
    w = MainWindow(AppSettings(tmp_path / "gui.ini"))
    w.notifications = []
    w.notify = lambda kind, title, text: w.notifications.append((kind, title, text))
    w.confirm_quit_during_scan = lambda: True
    w.resize(1400, 880)
    w.show()
    pump(50)
    yield w
    if w.controller.running:
        w.controller.abandon()
    w.close()
    w.deleteLater()
    pump(50)


def _report() -> ScanReport:
    rep = ScanReport(target="https://example.test/", host="example.test", profile="standard",
                     started_at="2026-12-24T10:00:00")
    for i, sev in enumerate(Severity):
        rep.results.append(ModuleResult(f"mod{i}", f"Module {i}", Category.SECURITY, data={"evidence": {"n": i}},
                                        findings=[Finding(f"{sev.label} example", sev, "desc", "ev", "fix",
                                                          module=f"mod{i}")]))
    return rep


# ------------------------------------------------------------------------------------------ contrast --
def test_theme_palette_meets_wcag_aa():
    from webcheck_pro.gui.theme import THEMES, contrast_ratio
    pairs = [("text", "bg"), ("text", "surface"), ("text", "surface2"), ("text", "raised"), ("muted", "bg"),
             ("muted", "surface"), ("muted", "surface2"), ("accent_text", "accent"),
             ("selection_text", "selection"), ("warn_text", "warn_bg"), ("danger", "bg"), ("danger", "raised"),
             ("link", "surface"), ("link", "bg")]
    for name, c in THEMES.items():
        bad = [(a, b, round(contrast_ratio(c[a], c[b]), 2)) for a, b in pairs if contrast_ratio(c[a], c[b]) < 4.5]
        assert not bad, (name, bad)
        assert contrast_ratio(c["focus"], c["bg"]) >= 3.0      # WCAG 1.4.11 non-text contrast


def test_ensure_contrast_and_pills():
    from webcheck_pro.gui.theme import contrast_ratio, ensure_contrast, pill_background
    from webcheck_pro.gui.theme import LEVEL_COLORS
    for col in [s.color for s in Severity] + list(LEVEL_COLORS.values()):
        assert contrast_ratio("#ffffff", pill_background(col)) >= 4.5
        for bg in ("#ffffff", "#161b22", "#f6f8fa", "#0d1117"):
            assert contrast_ratio(ensure_contrast(col, bg), bg) >= 4.5
    assert ensure_contrast("#000000", "#ffffff") == "#000000"      # already fine: unchanged


def test_table_severity_colours_readable_in_light_theme(qapp):
    from webcheck_pro.gui import theme
    from webcheck_pro.gui.tables import Column, DictTableModel, rows_text
    theme.apply_theme(qapp, "light")
    try:
        m = DictTableModel([Column("severity", color="severity")])
        m.set_rows([{"severity": "medium"}])
        fg = m.data(m.index(0, 0), Qt.ForegroundRole)
        assert theme.contrast_ratio(fg.name(), theme.color("surface")) >= 4.5
    finally:
        theme.apply_theme(qapp, "dark")
    assert rows_text(1, 1) == "1 row" and rows_text(0, 3) == "0 of 3 rows"


def test_stylesheet_scales_with_system_font(qapp):
    from webcheck_pro.gui.theme import stylesheet_for
    assert "font-size: 10pt" in stylesheet_for("dark", 10)
    big = stylesheet_for("dark", 13)
    assert "font-size: 13.0pt" in big and "font-size: 10pt" not in big
    assert "down-arrow" in big and ":focus" in big    # combo arrows and focus rings are styled


# ------------------------------------------------------------------------------------- accessibility --
def test_scan_window_widgets_have_accessible_names(window):
    from webcheck_pro.gui.a11y import ensure_names, missing_names
    ensure_names(window)
    assert missing_names(window) == []
    assert window.target_edit.accessibleName() == "Scan target"


def test_all_shell_pages_have_accessible_names(qapp, tmp_path):
    from webcheck_pro.gui.a11y import missing_names
    from webcheck_pro.gui.settings import AppSettings
    from webcheck_pro.gui.shell import NAV, PlatformWindow
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path / "home", transport=httpx.MockTransport(lambda r: httpx.Response(404)),
                             load_plugins=True)
    w = PlatformWindow(p, p.security.local_principal(), AppSettings(tmp_path / "g.ini"), start_background=False,
                       viz_fallback=True)
    try:
        w.show()
        problems = {}
        for key, *_ in NAV:
            page = w.show_page(key)
            pump(80)
            miss = missing_names(page)
            if miss:
                problems[key] = miss
        assert not missing_names(w.nav) and w.nav.accessibleName() == "Navigation"
        assert not problems, problems
    finally:
        w.close()
        w.deleteLater()
        pump(100)
        p.close()


# -------------------------------------------------------------------------------- keyboard navigation --
def test_keyboard_shortcuts_and_finding_to_evidence(window):
    window.display_report(_report(), 3)
    QTest.keyClick(window, Qt.Key_2, Qt.ControlModifier)
    assert window.tabs.currentWidget() is window.findings_view
    QTest.keyClick(window, Qt.Key_F, Qt.ControlModifier)
    pump(20)
    assert window.findings_view.search.hasFocus() or QApplication.focusWidget() is window.findings_view.search
    fv = window.findings_view
    fv.table.setFocus()
    fv.table.selectRow(0)
    f, _label = fv.current_finding()
    QTest.keyClick(fv.table, Qt.Key_Return)
    pump(20)
    assert window.tabs.currentWidget() is window.results_view
    assert window.results_view.list.currentItem().data(Qt.UserRole) == f.module
    window.tabs.setCurrentWidget(fv)
    fv.copy_current()
    assert f.title in QGuiApplication.clipboard().text()
    QTest.keyClick(window, Qt.Key_L, Qt.ControlModifier)
    pump(20)
    assert QApplication.focusWidget() is window.target_edit


def test_profile_hint_and_inline_target_validation(window):
    window.profile_combo.setCurrentIndex(2)
    assert "permission" in window.profile_hint.text() and window.auth_check.isVisible()
    window.profile_combo.setCurrentIndex(0)
    assert window.profile_hint.text().startswith("Passive")
    window.target_edit.setText("http://exa mple .com/<>")
    assert window.target_status.property("state") == "error"
    assert window.target_status.text().startswith("Invalid target")
    window.target_edit.setText("127.0.0.1")
    assert window.target_status.property("state") == "warn"


def test_shortcuts_dialog_lists_keys(window):
    from webcheck_pro.gui.main_window import SHORTCUTS
    from webcheck_pro.gui.widgets.dialogs import ShortcutsDialog
    d = ShortcutsDialog(SHORTCUTS, window)
    assert d.table.rowCount() == len(SHORTCUTS)
    d.deleteLater()


# ------------------------------------------------------------------- long-running work / cancellation --
def test_slow_module_keeps_ui_responsive_and_stop_reports_it(slow_module, window):
    slow_module.seconds = 2.5
    window.target_edit.setText("127.0.0.1")
    window.module_tree.set_selected([slow_module.name])
    ticks: list[float] = []
    timer = QTimer()
    timer.setInterval(20)
    timer.timeout.connect(lambda: ticks.append(time.monotonic()))
    timer.start()
    assert window.start_scan()
    wait_until(lambda: slow_module.label in window.phase_label.text(), 5)
    window.stop_scan()
    assert "waiting for 1 running module" in window.phase_label.text()
    assert slow_module.label in window.phase_label.text()
    wait_until(lambda: not window.controller.running, 15)
    timer.stop()
    gaps = [b - a for a, b in zip(ticks, ticks[1:])]
    assert gaps and max(gaps) < 0.5, max(gaps)          # the event loop never froze
    assert window.scan_btn.isEnabled() and not window.stop_btn.isEnabled()


def test_closing_during_hung_scan_neither_freezes_nor_crashes(tmp_path):
    """Before: close() blocked the UI for 5 s and then aborted the process with
    'QThread: Destroyed while thread is still running'."""
    script = tmp_path / "close_during_scan.py"
    script.write_text(f"""
import os, sys, time, gc
os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["WEBCHECK_PRO_HOME"] = {str(tmp_path / 'home')!r}
sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
from webcheck_pro.core.module import BaseModule, REGISTRY, load_all
from webcheck_pro.core.models import Category, Intrusiveness
load_all()
class Hung(BaseModule):
    name = "zz_hung"; label = "Hung"; category = Category.RECON; level = Intrusiveness.PASSIVE
    def run(self):
        time.sleep(6); return {{}}
REGISTRY["zz_hung"] = Hung
from webcheck_pro.gui.app import create_app
from webcheck_pro.gui.main_window import MainWindow
from webcheck_pro.gui.settings import AppSettings
from webcheck_pro.gui import worker
app = create_app(["x"])
w = MainWindow(AppSettings()); w.confirm_quit_during_scan = lambda: True
w.show(); w.target_edit.setText("127.0.0.1"); w.module_tree.set_selected(["zz_hung"])
assert w.start_scan()
end = time.monotonic() + 0.4
while time.monotonic() < end: app.processEvents(); time.sleep(0.01)
t = time.monotonic(); closed = w.close(); took = time.monotonic() - t
assert closed and took < 3.0, took
assert worker.abandoned_count() == 1
w.deleteLater(); del w; gc.collect()
for _ in range(20): app.processEvents(); time.sleep(0.01)
print("OK", round(took, 2))
""", encoding="utf-8")
    import subprocess
    r = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=60)  # noqa: S603
    assert r.returncode == 0, r.stderr[-2000:]
    assert "OK" in r.stdout and "Destroyed while thread" not in r.stderr


def test_close_can_be_refused_while_scanning(slow_module, window):
    slow_module.seconds = 1.0
    window.target_edit.setText("127.0.0.1")
    window.module_tree.set_selected([slow_module.name])
    assert window.start_scan()
    window.confirm_quit_during_scan = lambda: False
    assert window.close() is False and window.controller.running
    wait_until(lambda: not window.controller.running, 15)


# ------------------------------------------------------------------------------- shell integration --
def test_shell_embeds_scan_page_persists_state_and_syncs_theme(qapp, tmp_path):
    from webcheck_pro.gui import theme
    from webcheck_pro.gui.settings import AppSettings
    from webcheck_pro.gui.shell import PlatformWindow
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path / "home", transport=httpx.MockTransport(lambda r: httpx.Response(404)),
                             load_plugins=True)
    settings = AppSettings(tmp_path / "g.ini")
    try:
        w = PlatformWindow(p, p.security.local_principal(), settings, start_background=False, viz_fallback=True)
        w.show()
        scan = w.show_page("scan")
        pump(50)
        assert scan.embedded and not scan.statusBar().isVisible()
        scan.statusBar().showMessage("hello from scan")
        assert w.status_label.text() == "hello from scan"
        scan.toggle_theme()                          # the scan page's own View-menu toggle
        pump(20)
        assert w.ctx.theme == theme.current_theme() == "light" and w.theme_btn.text() == "Dark theme"
        w.toggle_theme()
        assert theme.current_theme() == "dark"
        w.resize(1300, 820)
        w.close()
        assert settings.shell_page() == "scan" and settings.shell_geometry() is not None
        assert settings.geometry()[0] is None         # the classic window's geometry is not overwritten
        w.deleteLater()
        pump(50)
        w2 = PlatformWindow(p, p.security.local_principal(), settings, start_background=False, viz_fallback=True)
        assert w2.current_page_key() == "scan"
        w2.close()
        w2.deleteLater()
        pump(50)
    finally:
        theme.apply_theme(qapp, "dark")
        p.close()


def test_screenshots_of_main_screens(window):
    """Visual review aid (written to the scratchpad); also checks grabbing works in both themes."""
    from webcheck_pro.gui import theme
    SHOTS.mkdir(parents=True, exist_ok=True)
    window.display_report(_report(), 3)
    for name in ("dark", "light"):
        theme.apply_theme(QApplication.instance(), name)
        for i, tab in enumerate(("dashboard", "findings", "results")):
            window.tabs.setCurrentIndex(i)
            pump(30)
            img = window.grab()
            assert not img.isNull()
            img.save(str(SHOTS / f"test_{name}_{tab}.png"))
    theme.apply_theme(QApplication.instance(), "dark")


# ---------------------------------------------------------------------------------- error dialogs --
def test_error_dialog_explains_how_to_fix(qapp):
    from webcheck_pro.gui.errors import ErrorDialog, show_error, suggest_fix
    assert "network" in suggest_fix(httpx.ConnectError("boom")).lower()
    assert "time" in suggest_fix(httpx.ReadTimeout("slow")).lower()
    e = PermissionError(13, "denied", "/x/report.json")
    assert "/x/report.json" in suggest_fix(e)
    try:
        try:
            raise httpx.ConnectError("inner")
        except httpx.ConnectError as inner:
            raise RuntimeError("wrapped") from inner
    except RuntimeError as outer:
        assert "connect" in suggest_fix(outer).lower()          # follows the cause chain
    assert suggest_fix(ValueError("x")) == ""
    dlg = show_error(None, "Sync failed", httpx.ConnectError("no route"))
    assert isinstance(dlg, ErrorDialog) and dlg.fix and "How to fix" in dlg.full_text()
    assert not dlg.fix_label.isHidden()
    dlg.close()


def test_empty_table_explains_itself(qapp):
    from webcheck_pro.gui.tables import DataTable
    t = DataTable(["a"], title="assets")
    t.resize(400, 300)
    t.show()
    t.set_empty_text("No assets yet – import an SBOM.")
    assert t.empty_label.isVisible() and "SBOM" in t.empty_label.text()
    t.set_rows([{"a": "x"}, {"a": "y"}])
    assert not t.empty_label.isVisible()
    t.quick.setText("zzz")
    assert t.empty_label.isVisible() and "match" in t.empty_label.text()
    assert t.quick.accessibleName() == "Filter assets"
    t.close()


def test_crawler_private_seed_checkbox_requires_owner(qapp, tmp_path, monkeypatch):
    from webcheck_pro.gui.context import AppContext
    from webcheck_pro.gui.pages.crawler import CrawlerPage
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path / "home", transport=httpx.MockTransport(lambda r: httpx.Response(404)),
                             load_plugins=True)
    try:
        page = CrawlerPage(AppContext(p, p.security.local_principal(), viz_fallback=True))
        assert not page.private.isEnabled()
        page.owner.setChecked(True)
        assert page.private.isEnabled()
        page.private.setChecked(True)
        monkeypatch.setattr(CrawlerPage, "_supports_private_seeds", staticmethod(lambda: True))
        assert page.build_config()["allow_private_seeds"] is True
        page.owner.setChecked(False)
        assert not page.private.isChecked() and page.build_config()["allow_private_seeds"] is False
        monkeypatch.setattr(CrawlerPage, "_supports_private_seeds", staticmethod(lambda: False))
        assert "allow_private_seeds" not in page.build_config()      # older CrawlOptions: key omitted
        page.deleteLater()
    finally:
        p.close()

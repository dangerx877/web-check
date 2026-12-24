"""WebCheck Pro main window."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import QElapsedTimer, QStringListModel, Qt, QTimer
from PySide6.QtGui import QAction, QCloseEvent, QKeySequence
from PySide6.QtWidgets import (QCheckBox, QComboBox, QCompleter, QDockWidget, QFileDialog, QHBoxLayout,
                               QLineEdit, QMainWindow, QMessageBox, QProgressBar, QPushButton, QTabWidget,
                               QToolBar, QVBoxLayout, QWidget)

from .. import __version__
from ..core.context import ScanConfig
from ..core.models import Intrusiveness, ModuleResult, ScanReport
from ..core.module import load_all
from ..core.target import Target
from . import theme
from .adapter import as_report, report_from_dict
from .settings import AppSettings, list_history, load_report_file, sanitize_filename, save_history
from .widgets.common import plain_label
from .widgets.dashboard import Dashboard
from .widgets.dialogs import ABOUT_HTML, RESPONSIBLE_USE_HTML, HistoryDialog, SettingsDialog
from .widgets.findings import FindingsView
from .widgets.log_view import LogView
from .widgets.module_tree import ModuleTree
from .worker import ScanController

PROFILES = [
    ("Passive", "passive", "Normal page load, DNS and third-party data only."),
    ("Standard", "standard", "Adds a handful of benign probes (GET/HEAD/OPTIONS)."),
    ("Active", "active", "Port scans and heavier probing. Requires authorisation."),
]
AUTH_TEXT = "I own this target or have written permission to test it"
EXPORT_FORMATS = {"json": ("JSON", "JSON files (*.json)"), "html": ("HTML", "HTML files (*.html)"),
                  "md": ("Markdown", "Markdown files (*.md)")}


class MainWindow(QMainWindow):
    def __init__(self, settings: AppSettings | None = None, registry: dict | None = None):
        super().__init__()
        self.settings = settings or AppSettings()
        self.registry = registry if registry is not None else load_all()
        self.controller = ScanController(self)
        self.report: ScanReport | None = None        # last completed or loaded report
        self.live_report: ScanReport | None = None   # report being built during a scan
        self.request_count: int | None = None
        self.read_only = False
        self.last_history_path: Path | None = None
        self._scan_total = 0
        self._elapsed = QElapsedTimer()
        self._timer = QTimer(self)
        self._timer.setInterval(500)
        self._timer.timeout.connect(self._tick)

        self.setWindowTitle("WebCheck Pro")
        self.resize(1360, 860)
        self.setMinimumSize(980, 640)
        self.setDockOptions(QMainWindow.AnimatedDocks)

        self._build_header()
        self._build_dock()
        self._build_tabs()
        self._build_statusbar()
        self._build_menu()
        self._connect_controller()

        self.profile_combo.setCurrentIndex([p[1] for p in PROFILES].index(self.settings.last_profile()))
        self._on_profile_changed()
        self._on_target_changed(self.target_edit.text())
        self._set_running(False)
        geom, state = self.settings.geometry()
        if geom is not None:
            self.restoreGeometry(geom)
        if state is not None:
            self.restoreState(state)
        self.log_view.append(f"WebCheck Pro {__version__} ready – {len(self.registry)} modules loaded.")

    # ================================================================= building ==
    def _build_header(self) -> None:
        tb = QToolBar("Scan")
        tb.setObjectName("HeaderToolbar")
        tb.setMovable(False)
        tb.setFloatable(False)
        tb.setContextMenuPolicy(Qt.PreventContextMenu)
        header = QWidget()
        header.setObjectName("Header")
        lay = QVBoxLayout(header)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(8)

        row = QHBoxLayout()
        row.setSpacing(10)
        title = plain_label("WebCheck Pro", "AppTitle")
        row.addWidget(title)
        row.addSpacing(8)
        self.target_edit = QLineEdit()
        self.target_edit.setObjectName("TargetEdit")
        self.target_edit.setPlaceholderText("Enter a domain, URL or IP – e.g. example.com")
        self.target_edit.setClearButtonEnabled(True)
        self.target_edit.setMaxLength(2048)
        self._completer_model = QStringListModel(self.settings.recent_targets(), self)
        completer = QCompleter(self._completer_model, self)
        completer.setCaseSensitivity(Qt.CaseInsensitive)
        completer.setFilterMode(Qt.MatchContains)
        self.target_edit.setCompleter(completer)
        self.target_edit.returnPressed.connect(self.start_scan)
        self.target_edit.textChanged.connect(self._on_target_changed)
        row.addWidget(self.target_edit, 1)

        self.profile_combo = QComboBox()
        self.profile_combo.setMinimumWidth(120)
        for i, (label, key, tip) in enumerate(PROFILES):
            self.profile_combo.addItem(label, key)
            self.profile_combo.setItemData(i, tip, Qt.ToolTipRole)
        self.profile_combo.currentIndexChanged.connect(self._on_profile_changed)
        row.addWidget(self.profile_combo)

        self.scan_btn = QPushButton("Scan")
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.setToolTip("Start scan (F5)")
        self.scan_btn.clicked.connect(self.start_scan)
        row.addWidget(self.scan_btn)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setObjectName("DangerButton")
        self.stop_btn.setToolTip("Stop scan (Esc)")
        self.stop_btn.clicked.connect(self.stop_scan)
        row.addWidget(self.stop_btn)
        lay.addLayout(row)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self.auth_check = QCheckBox(AUTH_TEXT)
        self.auth_check.setObjectName("AuthCheck")
        row2.addWidget(self.auth_check)
        self.phase_label = plain_label("Idle", "Muted")
        row2.addWidget(self.phase_label, 1)
        self.progress = QProgressBar()
        self.progress.setFixedWidth(260)
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.progress.setTextVisible(False)
        self.progress.valueChanged.connect(self._update_progress_label)
        row2.addWidget(self.progress)
        self.progress_label = plain_label("", "Muted")
        self.progress_label.setMinimumWidth(96)
        self.progress_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        row2.addWidget(self.progress_label)
        self.elapsed_label = plain_label("00:00", "ElapsedLabel")
        self.elapsed_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        row2.addWidget(self.elapsed_label)
        lay.addLayout(row2)

        tb.addWidget(header)
        self.addToolBar(Qt.TopToolBarArea, tb)
        tb.setStyleSheet("QToolBar { border: none; padding: 0; spacing: 0; }")

    def _build_dock(self) -> None:
        self.module_tree = ModuleTree(self.registry)
        dock = QDockWidget("Modules", self)
        dock.setObjectName("ModulesDock")
        dock.setFeatures(QDockWidget.DockWidgetMovable | QDockWidget.DockWidgetFloatable)
        dock.setWidget(self.module_tree)
        dock.setMinimumWidth(300)
        self.addDockWidget(Qt.LeftDockWidgetArea, dock)
        self.module_dock = dock
        self.resizeDocks([dock], [350], Qt.Horizontal)

    def _build_tabs(self) -> None:
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(False)
        self.dashboard = Dashboard()
        self.findings_view = FindingsView()
        from .widgets.results import ResultsView
        self.results_view = ResultsView()
        self.log_view = LogView()
        self.tabs.addTab(self.dashboard, "Dashboard")
        self.tabs.addTab(self.findings_view, "Findings")
        self.tabs.addTab(self.results_view, "Results")
        self.tabs.addTab(self.log_view, "Log")
        self.findings_view.count_changed.connect(
            lambda n: self.tabs.setTabText(1, f"Findings ({n})" if n else "Findings"))
        self.dashboard.finding_activated.connect(self._show_finding)
        wrap = QWidget()
        wl = QVBoxLayout(wrap)
        wl.setContentsMargins(8, 8, 8, 8)
        self.banner = plain_label("", "Banner")
        self.banner.hide()
        wl.addWidget(self.banner)
        wl.addWidget(self.tabs, 1)
        self.setCentralWidget(wrap)

    def _build_statusbar(self) -> None:
        sb = self.statusBar()
        self.target_status = plain_label("")
        sb.addPermanentWidget(self.target_status)
        self.theme_status = plain_label("")
        sb.addPermanentWidget(self.theme_status)
        sb.showMessage("Ready")

    def _build_menu(self) -> None:
        mb = self.menuBar()
        m_file = mb.addMenu("&File")
        self.act_new = self._action(m_file, "&New scan", self.new_scan, QKeySequence.New)
        self._action(m_file, "&Open report JSON…", self.open_report_dialog, QKeySequence.Open)
        m_exp = m_file.addMenu("&Export")
        self.export_actions = {}
        for fmt, (label, _flt) in EXPORT_FORMATS.items():
            self.export_actions[fmt] = self._action(m_exp, f"{label}…", lambda f=fmt: self.export_dialog(f))
        m_file.addSeparator()
        self.recent_menu = m_file.addMenu("&Recent scans")
        self.recent_menu.aboutToShow.connect(self._fill_recent)
        self._action(m_file, "Scan &history…", self.show_history, "Ctrl+H")
        m_file.addSeparator()
        self._action(m_file, "&Quit", self.close, QKeySequence.Quit)

        m_scan = mb.addMenu("&Scan")
        self._action(m_scan, "&Start scan", self.start_scan, "F5")
        self._action(m_scan, "S&top scan", self.stop_scan, "Esc")

        m_view = mb.addMenu("&View")
        self.act_theme = self._action(m_view, "Toggle &light/dark theme", self.toggle_theme, "Ctrl+T")
        m_view.addAction(self.module_dock.toggleViewAction())

        m_set = mb.addMenu("Se&ttings")
        self._action(m_set, "&Preferences…", self.show_settings, QKeySequence.Preferences)

        m_help = mb.addMenu("&Help")
        self._action(m_help, "&Responsible use", self.show_responsible_use)
        self._action(m_help, "&About WebCheck Pro", self.show_about)

    def _action(self, menu, text, slot, shortcut=None) -> QAction:
        act = QAction(text, self)
        if shortcut:
            act.setShortcut(QKeySequence(shortcut))
        act.triggered.connect(lambda *_: slot())
        menu.addAction(act)
        return act

    def _connect_controller(self) -> None:
        c = self.controller
        c.module_started.connect(self._on_module_started)
        c.module_result.connect(self._on_module_result)
        c.log.connect(self.log_view.append)
        c.finished.connect(self._on_finished)
        c.failed.connect(self._on_failed)
        c.stopped.connect(self._on_stopped)

    # ============================================================ user dialogs ==
    # (kept as methods so tests can replace them; all use plain text formatting)
    def notify(self, kind: str, title: str, text: str) -> None:
        box = QMessageBox(self)
        box.setIcon({"error": QMessageBox.Critical, "warning": QMessageBox.Warning}.get(kind,
                                                                                       QMessageBox.Information))
        box.setWindowTitle(title)
        box.setTextFormat(Qt.PlainText)
        box.setText(text)
        box.exec()

    def confirm_active(self, host: str, active_modules: list[str]) -> bool:
        lines = "\n".join(f"  •  {self.registry[m].label} ({m})" for m in active_modules) or \
            "  (no active modules selected)"
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Warning)
        box.setWindowTitle("Confirm active scan")
        box.setTextFormat(Qt.PlainText)
        box.setText(f"You are about to run an ACTIVE scan against:\n\n    {host}\n\n"
                    f"The following active modules will run:\n{lines}\n\n"
                    "Active modules send many requests (e.g. port scans). Only continue if you own this "
                    "target or have written permission to test it.")
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.Cancel)
        box.setDefaultButton(QMessageBox.Cancel)
        box.button(QMessageBox.Yes).setText("I am authorised – start scan")
        return box.exec() == QMessageBox.Yes

    # ================================================================ scanning ==
    def profile(self) -> str:
        return self.profile_combo.currentData()

    def _on_profile_changed(self, *_):
        prof = self.profile()
        self.module_tree.set_max_level(ScanConfig.PROFILES[prof])
        is_active = prof == "active"
        self.auth_check.setVisible(is_active)
        if not is_active:
            self.auth_check.setChecked(False)
        self.settings.set_last_profile(prof)

    def _on_target_changed(self, text: str) -> None:
        text = text.strip()
        if not text:
            self.target_status.setText("")
            return
        try:
            t = Target.parse(text)
        except ValueError:
            self.target_status.setText("Invalid target")
            self.target_status.setStyleSheet(f"color: {theme.color('danger')};")
            return
        if t.is_private:
            self.target_status.setText(f"Lab target – private/loopback address: {t.host}")
            self.target_status.setStyleSheet(f"color: {theme.color('warn_text')};")
        else:
            self.target_status.setText(f"Target: {t.host}")
            self.target_status.setStyleSheet("")

    def start_scan(self) -> bool:
        """Validate input and authorisation, then start the background scan. Returns True if started."""
        if self.controller.running:
            return False
        try:
            target = Target.parse(self.target_edit.text())
        except ValueError as e:
            self.notify("warning", "Invalid target", str(e))
            return False
        modules = self.module_tree.selected()
        if not modules:
            self.notify("warning", "No modules", "Select at least one module to run.")
            return False
        profile = self.profile()
        authorized = False
        if profile == "active":
            if not self.auth_check.isChecked():
                self.notify("warning", "Authorisation required",
                            "The Active profile runs intrusive modules.\n\nTick the box \""
                            f"{AUTH_TEXT}\" to continue, or choose the Passive/Standard profile.")
                self.statusBar().showMessage("Active scan blocked: authorisation not confirmed", 8000)
                return False
            active = [m for m in modules if self.registry[m].level >= Intrusiveness.ACTIVE]
            if not self.confirm_active(target.host, active):
                self.statusBar().showMessage("Active scan cancelled", 5000)
                return False
            authorized = True
        config = self.settings.scan().to_config(profile, authorized=authorized)

        self._reset_views()
        self.read_only = False
        self.report = None
        self.request_count = None
        self.live_report = ScanReport(target=target.url, host=target.host, profile=profile,
                                      started_at=dt.datetime.now().isoformat(timespec="seconds"))
        self._scan_total = len(modules)
        self.progress.setRange(0, max(1, len(modules)))
        self.progress.setValue(0)
        self.dashboard.set_target(target.url, target.host, profile, len(modules), self.live_report.started_at)
        self.dashboard.set_modules_pending([(m, self.registry[m].label) for m in modules])
        self.log_view.append(f"Starting {profile} scan of {target.url} ({len(modules)} modules"
                             f"{', authorised' if authorized else ''})")
        if target.is_private:
            self.log_view.append("Note: target is a private/loopback address (lab mode).")
        self._completer_model.setStringList(self.settings.add_recent_target(self.target_edit.text().strip()))
        self.setWindowTitle(f"WebCheck Pro — {target.host}")
        self.controller.start(target, config, modules)
        self._elapsed.start()
        self._timer.start()
        self._set_running(True)
        self.phase_label.setText(f"Scanning {target.host}…")
        self.statusBar().showMessage(f"Scanning {target.url}")
        self.tabs.setCurrentWidget(self.dashboard)
        return True

    def stop_scan(self) -> None:
        if self.controller.running:
            self.controller.cancel()
            self.stop_btn.setEnabled(False)
            self.phase_label.setText("Stopping… waiting for running modules")
            self.log_view.append("Cancellation requested")

    def _set_running(self, running: bool) -> None:
        self.scan_btn.setEnabled(not running)
        self.stop_btn.setEnabled(running)
        self.target_edit.setEnabled(not running)
        self.profile_combo.setEnabled(not running)
        self.auth_check.setEnabled(not running)
        self.module_tree.setEnabled(not running)
        for a in self.export_actions.values():
            a.setEnabled(not running)
        self.act_new.setEnabled(not running)

    def _update_progress_label(self, *_):
        if self.progress.maximum() <= 1 and self.progress.value() == 0:
            self.progress_label.setText("")
        else:
            self.progress_label.setText(f"{self.progress.value()} / {self.progress.maximum()} modules")

    def _tick(self) -> None:
        s = int(self._elapsed.elapsed() / 1000)
        self.elapsed_label.setText(f"{s // 60:02d}:{s % 60:02d}")

    def _on_module_started(self, name: str) -> None:
        cls = self.registry.get(name)
        self.dashboard.module_started(name, cls.label if cls else name)

    def _on_module_result(self, r: ModuleResult) -> None:
        if self.live_report is None:
            return
        self.live_report.results.append(r)
        self.dashboard.module_result(r)
        self.dashboard.update_report(self.live_report, duration=self._elapsed.elapsed() / 1000)
        self.findings_view.add_result(r)
        self.results_view.add_result(r)
        self.progress.setValue(min(self.progress.maximum(), len(self.live_report.results)))

    def _on_finished(self, report: ScanReport, request_count: int) -> None:
        self.live_report = None
        duration = self._elapsed.elapsed() / 1000 if self._elapsed.isValid() else None
        self.display_report(report, request_count)
        if duration is not None:
            self.dashboard.summary["duration"].setText(f"{duration:.1f}s")
        try:
            self.last_history_path = save_history(report.to_dict())
            self.log_view.append(f"Saved to history: {self.last_history_path.name}")
        except OSError as e:
            self.log_view.append(f"Could not save history: {e}")
        cancelled = any(r.skipped == "cancelled" for r in report.results)
        msg = (f"{'Cancelled' if cancelled else 'Finished'}: grade {report.grade()}, score {report.score()}, "
               f"{len(report.findings)} findings, {request_count} requests")
        self.phase_label.setText(msg)
        self.statusBar().showMessage(msg, 15000)

    def _on_failed(self, message: str) -> None:
        self.live_report = None
        self.phase_label.setText("Scan failed")
        self.notify("error", "Scan failed", message)

    def _on_stopped(self) -> None:
        self._timer.stop()
        self._tick()
        self._set_running(False)
        self.progress.setValue(self.progress.maximum() if self.report else self.progress.value())

    # ============================================================== displaying ==
    def _reset_views(self) -> None:
        self.dashboard.clear()
        self.findings_view.clear()
        self.results_view.clear()
        self.banner.hide()

    def display_report(self, report: ScanReport | dict[str, Any], request_count: int | None = None,
                       read_only: bool = False, source: str = "") -> ScanReport:
        rep = as_report(report)
        self._reset_views()
        self.report = rep
        self.request_count = request_count
        self.read_only = read_only
        self.dashboard.load_report(rep, request_count)
        for r in rep.results:
            self.findings_view.add_result(r)
            self.results_view.add_result(r)
        self.progress.setRange(0, max(1, len(rep.results)))
        self.progress.setValue(len(rep.results))
        if read_only:
            self.banner.setText(f"Viewing saved report (read-only): {source or rep.host}")
            self.banner.show()
            self.setWindowTitle(f"WebCheck Pro — {rep.host} (saved report)")
            self.phase_label.setText(f"Loaded report: grade {rep.grade()}, {len(rep.findings)} findings")
        return rep

    def load_report_dict(self, data: dict[str, Any], source: str = "") -> ScanReport:
        rep = report_from_dict(data)
        return self.display_report(rep, read_only=True, source=source)

    def _show_finding(self, f) -> None:
        self.tabs.setCurrentWidget(self.findings_view)
        self.findings_view.select_finding(f)

    def new_scan(self) -> None:
        if self.controller.running:
            return
        self._reset_views()
        self.report = None
        self.read_only = False
        self.target_edit.clear()
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.elapsed_label.setText("00:00")
        self.phase_label.setText("Idle")
        self.setWindowTitle("WebCheck Pro")
        self.tabs.setCurrentWidget(self.dashboard)
        self.target_edit.setFocus()

    # ======================================================== files & history ==
    def open_report_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open report", str(Path.home()), "JSON reports (*.json)")
        if path:
            self.open_report_file(path)

    def open_report_file(self, path: str) -> bool:
        if self.controller.running:
            self.notify("warning", "Scan running", "Stop the current scan before opening a report.")
            return False
        try:
            data = load_report_file(path)
            self.load_report_dict(data, source=Path(path).name)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as e:
            self.notify("error", "Could not open report", f"{Path(path).name}: {e}")
            return False
        self.log_view.append(f"Opened report {Path(path).name}")
        return True

    def _fill_recent(self) -> None:
        self.recent_menu.clear()
        entries = list_history()[:10]
        if not entries:
            a = self.recent_menu.addAction("(no saved scans)")
            a.setEnabled(False)
        for e in entries:
            a = self.recent_menu.addAction(f"{e.host}  —  {e.when}")
            a.triggered.connect(lambda *_, p=str(e.path): self.open_report_file(p))
        self.recent_menu.addSeparator()
        self.recent_menu.addAction("Show all…").triggered.connect(lambda *_: self.show_history())

    def show_history(self) -> None:
        dlg = HistoryDialog(self)
        dlg.open_requested.connect(self.open_report_file)
        dlg.exec()

    def export_dialog(self, fmt: str) -> None:
        if self.report is None:
            self.notify("info", "Nothing to export", "Run a scan or open a report first.")
            return
        label, flt = EXPORT_FORMATS[fmt]
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        default = str(Path.home() / f"webcheck-{sanitize_filename(self.report.host)}-{stamp}.{fmt}")
        path, _ = QFileDialog.getSaveFileName(self, f"Export {label}", default, flt)
        if path:
            self.export_to(path, fmt)

    def export_to(self, path: str, fmt: str) -> bool:
        if self.report is None:
            return False
        try:
            from .. import reports  # lazy: provided by another component
            export = getattr(reports, "export", None)
        except ImportError:
            export = None
        try:
            if export is not None:
                export(self.report, path, fmt)
            elif fmt == "json":
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(self.report.to_dict(), fh, indent=2, ensure_ascii=False, default=str)
            else:
                self.notify("error", "Export unavailable",
                            "The reports package (webcheck_pro.reports) is not available, so HTML/Markdown "
                            "export cannot be produced. JSON export still works.")
                return False
        except Exception as e:  # noqa: BLE001 - report the failure, never crash the UI
            self.notify("error", "Export failed", f"{type(e).__name__}: {e}")
            return False
        self.statusBar().showMessage(f"Exported {EXPORT_FORMATS[fmt][0]} to {path}", 8000)
        self.log_view.append(f"Exported {fmt} report to {path}")
        return True

    # ============================================================== settings ==
    def toggle_theme(self) -> None:
        from PySide6.QtWidgets import QApplication
        new = "light" if theme.current_theme() == "dark" else "dark"
        theme.apply_theme(QApplication.instance(), new)
        self.settings.set_theme(new)
        self._on_target_changed(self.target_edit.text())
        self.dashboard.badge.update()
        cur = self.findings_view.table.currentIndex()
        if cur.isValid():
            self.findings_view._on_current(cur)
        else:
            self.findings_view.detail.show_placeholder()

    def show_settings(self) -> None:
        dlg = SettingsDialog(self.settings.scan(), self)
        if dlg.exec():
            self.settings.set_scan(dlg.values())
            self.statusBar().showMessage("Settings saved", 4000)

    def show_about(self) -> None:
        QMessageBox.about(self, "About WebCheck Pro", ABOUT_HTML.format(version=__version__))

    def show_responsible_use(self) -> None:
        box = QMessageBox(self)
        box.setWindowTitle("Responsible use")
        box.setTextFormat(Qt.RichText)
        box.setText(RESPONSIBLE_USE_HTML)  # static, trusted text
        box.exec()

    # ================================================================= closing ==
    def closeEvent(self, ev: QCloseEvent) -> None:
        if self.controller.running:
            self.controller.cancel()
            self.controller.wait(5000)
        self.settings.save_geometry(self.saveGeometry(), self.saveState())
        super().closeEvent(ev)

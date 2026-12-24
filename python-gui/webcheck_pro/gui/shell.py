"""WebCheck Pro 3 desktop shell: sidebar navigation over a stack of workspace pages (the classic website
scanner is the "Website Scan" page), investigation workspaces, live status bar, background workers."""

from __future__ import annotations

import logging
from typing import Any, Callable

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QCloseEvent, QKeySequence
from PySide6.QtWidgets import (QApplication, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
                               QPushButton, QStackedWidget, QStyle, QVBoxLayout, QWidget)

from . import a11y, theme
from .context import AppContext, ServiceUnavailable
from .pages.base import UnavailablePage, plain

log = logging.getLogger("webcheck_pro.gui")

#: key, label, standard icon, permission needed to open (None = always)
NAV = [
    ("home", "Dashboard", QStyle.SP_DesktopIcon, None),
    ("scan", "Website Scan", QStyle.SP_BrowserReload, "scan:run"),
    ("crawler", "Crawler", QStyle.SP_DirLinkIcon, "data:read"),
    ("vulns", "Vulnerabilities", QStyle.SP_MessageBoxWarning, "vuln:read"),
    ("research", "Research", QStyle.SP_FileDialogContentsView, "research:read"),
    ("analysis", "Search & Analysis", QStyle.SP_FileDialogDetailedView, "data:read"),
    ("ai", "AI Assistant", QStyle.SP_MessageBoxQuestion, "ai:use"),
    ("jobs", "Jobs", QStyle.SP_FileDialogListView, None),
    ("settings", "Settings", QStyle.SP_FileDialogInfoView, None),
    ("admin", "Admin", QStyle.SP_VistaShield if hasattr(QStyle, "SP_VistaShield") else QStyle.SP_ComputerIcon,
     "users:manage"),
]

PAGE_SERVICES = {"crawler": "crawler", "vulns": "vulnintel", "research": "research", "analysis": "analysis",
                 "ai": "ai"}


class _Bridge(QObject):
    notification = Signal(object)


class PlatformWindow(QMainWindow):
    def __init__(self, platform: Any, principal: Any, settings: Any = None, *, registry: dict | None = None,
                 start_background: bool = True, viz_fallback: bool = False):
        super().__init__()
        from .settings import AppSettings
        self.platform = platform
        self.settings = settings or AppSettings()
        self.registry = registry
        app = QApplication.instance()
        self.ctx = AppContext(platform, principal, viz_fallback=viz_fallback,
                              theme=(app.property("wcp_theme") if app else None) or self.settings.theme())
        self.pages: dict[str, QWidget] = {}
        self.page_errors: dict[str, str] = {}
        self._background = False
        self.setWindowTitle(f"WebCheck Pro – {self.ctx.username}")
        self.resize(1440, 900)
        self.setMinimumSize(1080, 680)
        geom = self.settings.shell_geometry()
        if geom is not None:
            self.restoreGeometry(geom)

        central = QWidget()
        h = QHBoxLayout(central)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)
        h.addWidget(self._build_sidebar())
        self.stack = QStackedWidget()
        h.addWidget(self.stack, 1)
        self.setCentralWidget(central)

        self.status_label = QLabel("Ready")
        self.status_label.setTextFormat(Qt.PlainText)
        self.jobs_label = QLabel("")
        self.jobs_label.setTextFormat(Qt.PlainText)
        self.statusBar().addWidget(self.status_label, 1)
        self.statusBar().addPermanentWidget(self.jobs_label)
        self.ctx.status_message.connect(self._status)
        self.ctx.navigate.connect(self.show_page)
        self.ctx.data_changed.connect(self._data_changed)
        self._build_shortcuts()

        self._bridge = _Bridge()
        self._bridge.notification.connect(self._on_notification)
        try:
            platform.notifications.on_desktop(self._bridge.notification.emit)
        except Exception:  # noqa: BLE001
            log.debug("desktop notifications unavailable", exc_info=True)
        if start_background:
            try:
                platform.start_background()
                self._background = True
            except Exception as e:  # noqa: BLE001
                self.ctx.error(self, "Background workers could not start", e)
        self.job_timer = QTimer(self)
        self.job_timer.setInterval(3000)
        self.job_timer.timeout.connect(self._update_job_count)
        self.job_timer.start()
        self._update_job_count()
        self.load_workspaces()
        theme.notifier().changed.connect(self._on_theme_changed)
        start = self.settings.shell_page()
        perm = next((n[3] for n in NAV if n[0] == start), "missing")
        if perm == "missing" or (perm and not self.ctx.can(perm)):
            start = "home"
        self.show_page(start)

    # ---------------------------------------------------------------- sidebar --
    def _build_sidebar(self) -> QWidget:
        side = QWidget()
        side.setObjectName("Sidebar")
        side.setFixedWidth(232)
        v = QVBoxLayout(side)
        v.setContentsMargins(8, 12, 8, 8)
        v.setSpacing(2)
        v.addWidget(plain("WebCheck Pro", "SidebarTitle"))
        roles = ", ".join(getattr(self.ctx.principal, "roles", ()) or ())
        v.addWidget(plain(f"{self.ctx.username}  ·  {roles}", "UserBadge"))
        self.nav = QListWidget()
        self.nav.setObjectName("NavList")
        self.nav.setFocusPolicy(Qt.StrongFocus)
        self.nav.setAccessibleName("Navigation")
        self.nav.setAccessibleDescription("Workspace pages. Alt+1 to Alt+9 and Alt+0 jump directly.")
        style = self.style()
        for i, (key, label, icon, perm) in enumerate(NAV):
            ic = style.standardIcon(icon)
            if ic.isNull():
                ic = style.standardIcon(QStyle.SP_ComputerIcon)
            it = QListWidgetItem(ic, label)
            it.setData(Qt.UserRole, key)
            if perm and not self.ctx.can(perm):
                it.setFlags(it.flags() & ~Qt.ItemIsEnabled)
                it.setToolTip(f"Requires the '{perm}' permission")
            elif i < 10:
                it.setToolTip(f"{label} (Alt+{(i + 1) % 10})")
            self.nav.addItem(it)
        self.nav.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav.setFixedHeight(max(self.nav.sizeHintForRow(0), 34) * len(NAV) + 4 * len(NAV) + 8)
        self.nav.currentItemChanged.connect(lambda cur, _prev: cur and self.show_page(cur.data(Qt.UserRole)))
        v.addWidget(self.nav)
        v.addWidget(plain("INVESTIGATION WORKSPACES", "SidebarSection"))
        self.ws_list = QListWidget()
        self.ws_list.setObjectName("WorkspaceList")
        self.ws_list.setAccessibleName("Investigation workspaces")
        self.ws_list.itemActivated.connect(self._open_workspace)
        self.ws_list.itemClicked.connect(self._open_workspace)
        v.addWidget(self.ws_list, 1)
        row = QHBoxLayout()
        self.theme_btn = QPushButton("Light theme" if self.ctx.theme == "dark" else "Dark theme")
        self.theme_btn.setToolTip("Toggle dark / light theme (Ctrl+Shift+L)")
        self.theme_btn.setAccessibleDescription("Switch between the dark and the light colour theme")
        self.theme_btn.clicked.connect(self.toggle_theme)
        row.addWidget(self.theme_btn)
        v.addLayout(row)
        return side

    def _build_shortcuts(self) -> None:
        for i, (key, *_rest) in enumerate(NAV[:10]):
            act = QAction(self)
            act.setShortcut(QKeySequence(f"Alt+{(i + 1) % 10}"))
            act.triggered.connect(lambda _=False, k=key: self.show_page(k))
            self.addAction(act)
        for seq, slot in (("Ctrl+Shift+L", self.toggle_theme), ("F1", self.show_shortcuts),
                          ("Ctrl+Shift+N", lambda: self.nav.setFocus(Qt.ShortcutFocusReason))):
            act = QAction(self)
            act.setShortcut(QKeySequence(seq))
            act.triggered.connect(lambda *_, f=slot: f())
            self.addAction(act)

    def shortcuts(self) -> list[tuple[str, str]]:
        rows = [(f"Alt+{(i + 1) % 10}", f"Open {label}") for i, (_k, label, *_r) in enumerate(NAV[:10])]
        rows += [("Ctrl+Shift+N", "Move keyboard focus to the navigation list"),
                 ("Ctrl+Shift+L", "Toggle light / dark theme"), ("F1", "This list"),
                 ("Ctrl+F (in a table)", "Filter the table"), ("Ctrl+C (in a table)", "Copy the selected rows")]
        from .main_window import SHORTCUTS
        rows += [(k, f"Website Scan: {a}") for k, a in SHORTCUTS if k not in ("Ctrl+T",)]
        return rows

    def show_shortcuts(self) -> None:
        from .widgets.dialogs import ShortcutsDialog
        ShortcutsDialog(self.shortcuts(), self).exec()

    def load_workspaces(self) -> None:
        if not self.ctx.can("research:read"):
            self.ws_list.addItem(QListWidgetItem("(requires research:read)"))
            return
        try:
            svc = self.ctx.service("research")
        except ServiceUnavailable:
            return

        def done(rows: list[dict]) -> None:
            self.ws_list.clear()
            for w in rows:
                it = QListWidgetItem(self.style().standardIcon(QStyle.SP_DirIcon), w["name"])
                it.setData(Qt.UserRole, w["id"])
                it.setToolTip(f"{w['items']} item(s) – owner {w['owner']}")
                self.ws_list.addItem(it)
            if not rows:
                hint = QListWidgetItem("No workspaces yet")
                hint.setFlags(Qt.NoItemFlags)
                self.ws_list.addItem(hint)

        self.ctx.run(self, lambda: svc.list_workspaces(principal=self.ctx.principal), done,
                     on_error=lambda e: log.warning("workspaces: %s", e))

    def _open_workspace(self, item: QListWidgetItem) -> None:
        ws_id = item.data(Qt.UserRole)
        if ws_id is not None:
            self.show_page("research", {"workspace": ws_id})

    # ------------------------------------------------------------------ pages --
    def _create(self, key: str) -> QWidget:
        if key == "scan":
            from .main_window import MainWindow
            w = MainWindow(self.settings, self.registry, embedded=True)
            w.setWindowFlags(Qt.Widget)
            w.status_message.connect(self._status)
            a11y.ensure_names(w)
            return w
        factories: dict[str, Callable[[], QWidget]] = {}
        from .pages import admin, ai, analysis, crawler, home, jobs, research, settings_page, vulns
        factories = {"home": home.HomePage, "crawler": crawler.CrawlerPage, "vulns": vulns.VulnsPage,
                     "research": research.ResearchPage, "analysis": analysis.AnalysisPage, "ai": ai.AIPage,
                     "jobs": jobs.JobsPage, "settings": settings_page.SettingsPage, "admin": admin.AdminPage}
        label = next(n[1] for n in NAV if n[0] == key)
        try:
            page = factories[key](self.ctx)
            a11y.ensure_names(page)
            return page
        except ServiceUnavailable as e:
            self.page_errors[key] = str(e)
            return UnavailablePage(self.ctx, key, label, e)
        except Exception as e:  # noqa: BLE001 - a broken page must not take down the shell
            log.exception("page %s failed to build", key)
            import traceback
            self.page_errors[key] = traceback.format_exc()
            return UnavailablePage(self.ctx, key, label, f"{type(e).__name__}: {e}\n\n{traceback.format_exc()}")

    def page(self, key: str) -> QWidget:
        if key not in self.pages:
            w = self._create(key)
            self.pages[key] = w
            self.stack.addWidget(w)
        return self.pages[key]

    def show_page(self, key: str, arg: Any = None) -> QWidget | None:
        perm = next((n[3] for n in NAV if n[0] == key), None)
        if perm and not self.ctx.can(perm):
            self._status(f"You do not have permission to open {key} ({perm})")
            return None
        w = self.page(key)
        self.stack.setCurrentWidget(w)
        for i in range(self.nav.count()):
            if self.nav.item(i).data(Qt.UserRole) == key and self.nav.currentRow() != i:
                self.nav.blockSignals(True)
                self.nav.setCurrentRow(i)
                self.nav.blockSignals(False)
        if hasattr(w, "on_show"):
            w.on_show(arg)
        return w

    # ----------------------------------------------------------------- status --
    def _status(self, text: str) -> None:
        self.status_label.setText(text[:300])

    def _update_job_count(self) -> None:
        jobs = self.platform.jobs

        def done(n: tuple) -> None:
            running, queued = n
            self.jobs_label.setText(f"Jobs: {running} running, {queued} queued")

        self.ctx.run(self, lambda: (len(jobs.list(status="running", limit=1000)),
                                    len(jobs.list(status="queued", limit=1000))), done,
                     on_error=lambda e: self.jobs_label.setText("Jobs: unavailable"))

    def _on_notification(self, n: Any) -> None:
        title = getattr(n, "title", "") or ""
        msg = getattr(n, "message", "") or ""
        self._status(f"🔔 {title}: {msg}")

    def _data_changed(self, domain: str) -> None:
        if domain in ("research", "workspaces", "all"):
            self.load_workspaces()
        if domain == "all":
            for w in self.pages.values():
                if hasattr(w, "refresh") and hasattr(w, "ctx"):
                    w.refresh()

    def toggle_theme(self) -> None:
        app = QApplication.instance()
        new = "light" if self.ctx.theme == "dark" else "dark"
        theme.apply_theme(app, new)           # -> notifier -> _on_theme_changed
        self.settings.set_theme(new)

    def _on_theme_changed(self, name: str) -> None:
        """Keep the shell in sync whichever control changed the theme (sidebar button, Ctrl+Shift+L or the
        scan page's View menu) and re-render the visible page's theme-coloured HTML / charts."""
        if name == self.ctx.theme:
            return
        self.ctx.theme = name
        self.theme_btn.setText("Light theme" if name == "dark" else "Dark theme")
        cur = self.stack.currentWidget()
        if hasattr(cur, "refresh") and hasattr(cur, "ctx"):
            cur.refresh()

    def current_page_key(self) -> str:
        cur = self.stack.currentWidget()
        return next((k for k, w in self.pages.items() if w is cur), "home")

    def closeEvent(self, ev: QCloseEvent) -> None:  # noqa: N802
        scan = self.pages.get("scan")
        if scan is not None and not scan.close():      # running scan and the user chose to keep it
            ev.ignore()
            return
        self.job_timer.stop()
        try:
            self.settings.save_shell(self.saveGeometry(), self.current_page_key())
        except Exception:  # noqa: BLE001 - never block closing on preferences
            log.warning("could not save window state", exc_info=True)
        if self._background:
            try:
                self.platform.stop_background()
            except Exception:  # noqa: BLE001
                log.warning("stopping background workers failed", exc_info=True)
            self._background = False
        super().closeEvent(ev)

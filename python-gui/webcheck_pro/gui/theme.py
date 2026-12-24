"""Dark / light themes: Fusion style + QPalette + a QSS stylesheet."""

from __future__ import annotations

import atexit
import shutil
import tempfile
from pathlib import Path
from string import Template

from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from ..core.models import Intrusiveness, Severity

THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0d1117", "surface": "#161b22", "surface2": "#1c2330", "raised": "#21262d",
        "border": "#30363d", "text": "#e6edf3", "muted": "#8b949e", "accent": "#2f81f7",
        "accent_hover": "#4493f8", "accent_text": "#ffffff", "danger": "#da3633",
        "danger_hover": "#f85149", "selection": "#1f6feb", "selection_text": "#ffffff",
        "alt": "#11161d", "warn_bg": "#3b2e0a", "warn_text": "#e3b341",
    },
    "light": {
        "bg": "#f6f8fa", "surface": "#ffffff", "surface2": "#f0f3f6", "raised": "#eaeef2",
        "border": "#d0d7de", "text": "#1f2328", "muted": "#59636e", "accent": "#0969da",
        "accent_hover": "#0860c7", "accent_text": "#ffffff", "danger": "#cf222e",
        "danger_hover": "#a40e26", "selection": "#0969da", "selection_text": "#ffffff",
        "alt": "#f6f8fa", "warn_bg": "#fff8c5", "warn_text": "#7d4e00",
    },
}

LEVEL_COLORS = {
    Intrusiveness.PASSIVE: "#2da44e",
    Intrusiveness.SAFE: "#2f81f7",
    Intrusiveness.ACTIVE: "#da3633",
}
LEVEL_LABELS = {Intrusiveness.PASSIVE: "Passive", Intrusiveness.SAFE: "Safe", Intrusiveness.ACTIVE: "Active"}

GRADE_COLORS = {"A": "#2da44e", "B": "#57ab5a", "C": "#d29922", "D": "#f0883e", "E": "#e5534b", "F": "#da3633"}

STATUS_COLORS = {"ok": "#2da44e", "error": "#da3633", "skipped": "#8b949e", "running": "#2f81f7",
                 "pending": "#6e7781"}


def severity_color(sev: Severity | int) -> str:
    return Severity(int(sev)).color


_QSS = Template("""
* { font-size: 10pt; }
QMainWindow, QDialog { background: $bg; }
QWidget { color: $text; }
QToolTip { background: $raised; color: $text; border: 1px solid $border; padding: 6px; }
QMenuBar { background: $surface; border-bottom: 1px solid $border; padding: 2px; }
QMenuBar::item { padding: 4px 10px; background: transparent; border-radius: 4px; }
QMenuBar::item:selected { background: $raised; }
QMenu { background: $surface; border: 1px solid $border; padding: 4px; }
QMenu::item { padding: 6px 24px 6px 20px; border-radius: 4px; }
QMenu::item:selected { background: $selection; color: $selection_text; }
QMenu::separator { height: 1px; background: $border; margin: 4px 8px; }
QStatusBar { background: $surface; border-top: 1px solid $border; color: $muted; }
QStatusBar QLabel { color: $muted; padding: 0 6px; }

#Header { background: $surface; border-bottom: 1px solid $border; }
#AppTitle { font-size: 15pt; font-weight: 700; color: $text; }
#AppSubtitle { color: $muted; }

QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextBrowser {
    background: $bg; border: 1px solid $border; border-radius: 6px; padding: 5px 8px;
    selection-background-color: $selection; selection-color: $selection_text;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus { border: 1px solid $accent; }
#TargetEdit { font-size: 11pt; padding: 7px 10px; min-width: 320px; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView { background: $surface; border: 1px solid $border;
    selection-background-color: $selection; selection-color: $selection_text; }

QPushButton { background: $raised; border: 1px solid $border; border-radius: 6px; padding: 6px 14px; }
QPushButton:hover { border-color: $muted; }
QPushButton:pressed { background: $surface2; }
QPushButton:disabled { color: $muted; background: $surface2; border-color: $border; }
QPushButton#PrimaryButton { background: $accent; color: $accent_text; border: 1px solid $accent; font-weight: 600;
    padding: 7px 22px; }
QPushButton#PrimaryButton:hover { background: $accent_hover; }
QPushButton#PrimaryButton:disabled { background: $surface2; color: $muted; border-color: $border; }
QPushButton#DangerButton { background: transparent; color: $danger; border: 1px solid $danger; padding: 7px 18px; }
QPushButton#DangerButton:hover { background: $danger; color: #ffffff; }
QPushButton#DangerButton:disabled { color: $muted; border-color: $border; }
QPushButton#LinkButton { background: transparent; border: none; color: $accent; padding: 2px 6px; }
QPushButton#LinkButton:hover { text-decoration: underline; }

QCheckBox { spacing: 6px; }
QCheckBox::indicator, QTreeView::indicator, QTableView::indicator, QListView::indicator {
    width: 14px; height: 14px; border: 1px solid $muted; border-radius: 3px; background: $bg; }
QCheckBox::indicator:checked, QTreeView::indicator:checked, QTableView::indicator:checked,
QListView::indicator:checked { background: $accent; border: 1px solid $accent; image: url("$check_icon"); }
QCheckBox::indicator:indeterminate, QTreeView::indicator:indeterminate {
    background: $accent; border: 1px solid $accent; image: url("$partial_icon"); }
QCheckBox::indicator:disabled, QTreeView::indicator:disabled { background: $surface2; border: 1px solid $border;
    image: none; }
QCheckBox::indicator:hover, QTreeView::indicator:hover { border: 1px solid $accent; }
QCheckBox#AuthCheck { color: $warn_text; background: $warn_bg; border-radius: 6px; padding: 5px 8px; }

QProgressBar { background: $bg; border: 1px solid $border; border-radius: 5px; text-align: center;
    color: $text; min-height: 8px; max-height: 8px; }
QProgressBar::chunk { background: $accent; border-radius: 4px; }

QTabWidget::pane { border: 1px solid $border; border-radius: 6px; top: -1px; background: $surface; }
QTabBar::tab { background: transparent; color: $muted; padding: 8px 18px; border: none;
    border-bottom: 2px solid transparent; margin-right: 2px; }
QTabBar::tab:selected { color: $text; border-bottom: 2px solid $accent; font-weight: 600; }
QTabBar::tab:hover:!selected { color: $text; }

QDockWidget { titlebar-close-icon: none; color: $text; font-weight: 600; }
QDockWidget::title { background: $surface; padding: 8px; border-bottom: 1px solid $border; text-align: left; }
#DockBody { background: $surface; }

QTreeView, QTreeWidget, QTableView, QTableWidget, QListWidget, QListView {
    background: $surface; alternate-background-color: $alt; border: 1px solid $border; border-radius: 6px;
    gridline-color: $border; selection-background-color: $selection; selection-color: $selection_text;
    outline: 0;
}
QTreeView::item, QListView::item { padding: 3px 2px; }
QTableView::item { padding: 2px 6px; }
QHeaderView::section { background: $surface2; color: $muted; border: none; border-bottom: 1px solid $border;
    border-right: 1px solid $border; padding: 6px 8px; font-weight: 600; }
QHeaderView { background: $surface2; }
QTableCornerButton::section { background: $surface2; border: none; }

QScrollBar:vertical { background: transparent; width: 11px; margin: 0; }
QScrollBar::handle:vertical { background: $border; min-height: 30px; border-radius: 5px; margin: 2px; }
QScrollBar::handle:vertical:hover { background: $muted; }
QScrollBar:horizontal { background: transparent; height: 11px; margin: 0; }
QScrollBar::handle:horizontal { background: $border; min-width: 30px; border-radius: 5px; margin: 2px; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }

QSplitter::handle { background: $border; }
QSplitter::handle:horizontal { width: 1px; }
QSplitter::handle:vertical { height: 1px; }
QGroupBox { border: 1px solid $border; border-radius: 6px; margin-top: 14px; padding: 10px 8px 8px 8px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: $muted; font-weight: 600; }

#Card { background: $surface2; border: 1px solid $border; border-radius: 10px; }
#CardTitle { color: $muted; font-size: 9pt; font-weight: 600; letter-spacing: 0.5px; }
#CardValue { font-size: 22pt; font-weight: 700; }
#SectionTitle { font-size: 11pt; font-weight: 700; color: $text; padding: 4px 0 2px 0; }
#Muted { color: $muted; }
#ScoreValue { font-size: 26pt; font-weight: 800; }
#SummaryKey { color: $muted; }
#SummaryValue { font-weight: 600; }
#Banner { background: $warn_bg; color: $warn_text; border-radius: 6px; padding: 6px 10px; }
#Console { font-family: "DejaVu Sans Mono", "Menlo", "Consolas", monospace; font-size: 9pt; }
#RawJson { font-family: "DejaVu Sans Mono", "Menlo", "Consolas", monospace; font-size: 9pt; }
#ElapsedLabel { color: $muted; font-family: "DejaVu Sans Mono", monospace; min-width: 52px; }
QTabBar { qproperty-usesScrollButtons: false; }
#Sidebar { background: $surface; border-right: 1px solid $border; }
#SidebarTitle { font-size: 13pt; font-weight: 800; color: $text; padding: 2px 4px; }
#SidebarSection { color: $muted; font-size: 8pt; font-weight: 700; letter-spacing: 1px; padding: 8px 6px 2px 6px; }
#NavList, #WorkspaceList { background: transparent; border: none; }
#NavList::item, #WorkspaceList::item { padding: 7px 8px; border-radius: 6px; margin: 1px 4px; color: $text; }
#NavList::item:selected, #WorkspaceList::item:selected { background: $selection; color: $selection_text; }
#NavList::item:hover:!selected, #WorkspaceList::item:hover:!selected { background: $surface2; }
#NavList::item:disabled { color: $muted; }
#UserBadge { color: $muted; padding: 6px; }
#PageTitle { font-size: 16pt; font-weight: 700; color: $text; }
#Page { background: $bg; }
#LoginTitle { font-size: 16pt; font-weight: 800; }
""")


def palette_for(name: str) -> QPalette:
    c = THEMES[name]
    pal = QPalette()
    roles = {
        QPalette.Window: c["bg"], QPalette.WindowText: c["text"], QPalette.Base: c["surface"],
        QPalette.AlternateBase: c["alt"], QPalette.ToolTipBase: c["raised"], QPalette.ToolTipText: c["text"],
        QPalette.Text: c["text"], QPalette.Button: c["raised"], QPalette.ButtonText: c["text"],
        QPalette.BrightText: "#ffffff", QPalette.Highlight: c["selection"],
        QPalette.HighlightedText: c["selection_text"], QPalette.Link: c["accent"],
        QPalette.LinkVisited: c["accent"], QPalette.PlaceholderText: c["muted"],
        QPalette.Mid: c["border"], QPalette.Dark: c["border"], QPalette.Light: c["surface2"],
    }
    for role, col in roles.items():
        pal.setColor(role, QColor(col))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        pal.setColor(QPalette.Disabled, role, QColor(c["muted"]))
    return pal


_ICON_DIR: Path | None = None
_CHECK_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 14 14">'
              '<path d="M3 7.2l2.6 2.6L11 4.4" fill="none" stroke="#ffffff" stroke-width="2" '
              'stroke-linecap="round" stroke-linejoin="round"/></svg>')
_PARTIAL_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 14 14">'
                '<path d="M3.5 7h7" stroke="#ffffff" stroke-width="2" stroke-linecap="round"/></svg>')


def _icon_dir() -> Path:
    """Static SVG indicator images written once to a private temp dir (QSS needs file URLs)."""
    global _ICON_DIR
    if _ICON_DIR is None or not _ICON_DIR.exists():
        _ICON_DIR = Path(tempfile.mkdtemp(prefix="wcp-icons-"))
        (_ICON_DIR / "check.svg").write_text(_CHECK_SVG, encoding="utf-8")
        (_ICON_DIR / "partial.svg").write_text(_PARTIAL_SVG, encoding="utf-8")
        atexit.register(shutil.rmtree, _ICON_DIR, True)
    return _ICON_DIR


def stylesheet_for(name: str) -> str:
    d = _icon_dir()
    return _QSS.substitute(THEMES[name], check_icon=(d / "check.svg").as_posix(),
                           partial_icon=(d / "partial.svg").as_posix())


def apply_theme(app: QApplication, name: str) -> str:
    """Apply theme 'dark' or 'light' to the whole application. Returns the applied name."""
    if name not in THEMES:
        name = "dark"
    app.setStyle("Fusion")
    app.setPalette(palette_for(name))
    app.setStyleSheet(stylesheet_for(name))
    app.setProperty("wcp_theme", name)
    return name


def current_theme() -> str:
    app = QApplication.instance()
    return (app.property("wcp_theme") if app else None) or "dark"


def color(key: str) -> str:
    return THEMES[current_theme()][key]

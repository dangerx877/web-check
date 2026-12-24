"""Dark / light themes: Fusion style + QPalette + a QSS stylesheet."""

from __future__ import annotations

import atexit
import re
import shutil
import tempfile
from pathlib import Path
from string import Template

from PySide6.QtCore import QObject, Signal
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

from ..core.models import Intrusiveness, Severity

THEMES: dict[str, dict[str, str]] = {
    "dark": {
        "bg": "#0d1117", "surface": "#161b22", "surface2": "#1c2330", "raised": "#21262d",
        "border": "#30363d", "text": "#e6edf3", "muted": "#8b949e", "accent": "#1f6feb",
        "accent_hover": "#1a60d0", "accent_text": "#ffffff", "danger": "#f85149",
        "danger_hover": "#da3633", "focus": "#58a6ff", "link": "#58a6ff", "selection": "#1f6feb", "selection_text": "#ffffff",
        "alt": "#11161d", "warn_bg": "#3b2e0a", "warn_text": "#e3b341",
    },
    "light": {
        "bg": "#f6f8fa", "surface": "#ffffff", "surface2": "#f0f3f6", "raised": "#eaeef2",
        "border": "#d0d7de", "text": "#1f2328", "muted": "#59636e", "accent": "#0969da",
        "accent_hover": "#0860c7", "accent_text": "#ffffff", "danger": "#cf222e",
        "danger_hover": "#a40e26", "focus": "#0969da", "link": "#0969da", "selection": "#0969da", "selection_text": "#ffffff",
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
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QPlainTextEdit:focus,
QTextBrowser:focus { border: 1px solid $focus; }
#TargetEdit { font-size: 11pt; padding: 7px 10px; min-width: 320px; }
QComboBox { padding-right: 24px; }
QComboBox::drop-down { border: none; width: 22px; subcontrol-origin: padding; subcontrol-position: center right; }
QComboBox::down-arrow { image: url("$down_icon"); width: 10px; height: 10px; }
QComboBox::down-arrow:disabled { image: url("$down_icon_muted"); }
QSpinBox, QDoubleSpinBox { padding-right: 20px; }
QSpinBox::up-button, QDoubleSpinBox::up-button { subcontrol-origin: border; subcontrol-position: top right;
    width: 18px; border: none; border-left: 1px solid $border; border-top-right-radius: 6px; }
QSpinBox::down-button, QDoubleSpinBox::down-button { subcontrol-origin: border; subcontrol-position: bottom right;
    width: 18px; border: none; border-left: 1px solid $border; border-bottom-right-radius: 6px; }
QSpinBox::up-button:hover, QDoubleSpinBox::up-button:hover, QSpinBox::down-button:hover,
QDoubleSpinBox::down-button:hover { background: $raised; }
QSpinBox::up-arrow, QDoubleSpinBox::up-arrow { image: url("$up_icon"); width: 8px; height: 8px; }
QSpinBox::down-arrow, QDoubleSpinBox::down-arrow { image: url("$down_icon"); width: 8px; height: 8px; }
QComboBox QAbstractItemView { background: $surface; border: 1px solid $border;
    selection-background-color: $selection; selection-color: $selection_text; }

QPushButton { background: $raised; border: 1px solid $border; border-radius: 6px; padding: 6px 14px; }
QPushButton:hover { border-color: $muted; }
QPushButton:pressed { background: $surface2; }
QPushButton:focus, QToolButton:focus { border: 2px solid $focus; }
QToolButton { background: $raised; border: 1px solid $border; border-radius: 6px; padding: 4px 10px; }
QToolButton:hover { border-color: $muted; }
QToolButton:checked { background: $selection; color: $selection_text; border-color: $selection; }
QToolButton:disabled { color: $muted; background: $surface2; }
QToolButton[popupMode="2"] { padding-right: 20px; }
QToolButton::menu-indicator { image: url("$down_icon"); width: 9px; height: 9px;
    subcontrol-origin: padding; subcontrol-position: center right; right: 6px; }
QPushButton:disabled { color: $muted; background: $surface2; border-color: $border; }
QPushButton#PrimaryButton { background: $accent; color: $accent_text; border: 1px solid $accent; font-weight: 600;
    padding: 7px 22px; }
QPushButton#PrimaryButton:hover { background: $accent_hover; }
QPushButton#PrimaryButton:disabled { background: $surface2; color: $muted; border-color: $border; }
QPushButton#DangerButton { background: transparent; color: $danger; border: 1px solid $danger; padding: 7px 18px; }
QPushButton#DangerButton:hover { background: $danger_hover; color: #ffffff; border-color: $danger_hover; }
QPushButton#DangerButton:disabled { color: $muted; border-color: $border; }
QPushButton#LinkButton { background: transparent; border: none; color: $link; padding: 2px 6px; }
QPushButton#LinkButton:hover, QPushButton#LinkButton:focus { text-decoration: underline; }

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
QCheckBox:focus, QRadioButton:focus { color: $text; border-bottom: 2px solid $focus; }
QCheckBox#AuthCheck { color: $warn_text; background: $warn_bg; border-radius: 6px; padding: 5px 8px; }

QProgressBar { background: $bg; border: 1px solid $border; border-radius: 5px; text-align: center;
    color: $text; min-height: 8px; max-height: 8px; }
QProgressBar::chunk { background: $accent; border-radius: 4px; }

QTabWidget::pane { border: 1px solid $border; border-radius: 6px; top: -1px; background: $surface; }
QTabBar::tab { background: transparent; color: $muted; padding: 8px 18px; border: none;
    border-bottom: 2px solid transparent; margin-right: 2px; }
QTabBar::tab:selected { color: $text; border-bottom: 2px solid $accent; font-weight: 600; }
QTabBar::tab:hover:!selected { color: $text; }
QTabBar::tab:focus { color: $text; border-bottom: 2px solid $focus; }

QDockWidget { titlebar-close-icon: none; color: $text; font-weight: 600; }
QDockWidget::title { background: $surface; padding: 8px; border-bottom: 1px solid $border; text-align: left; }
#DockBody { background: $surface; }

QTreeView, QTreeWidget, QTableView, QTableWidget, QListWidget, QListView {
    background: $surface; alternate-background-color: $alt; border: 1px solid $border; border-radius: 6px;
    gridline-color: $border; selection-background-color: $selection; selection-color: $selection_text;
    outline: 0;
}
QTreeView:focus, QTreeWidget:focus, QTableView:focus, QTableWidget:focus, QListWidget:focus, QListView:focus {
    border: 1px solid $focus; }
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
#ProfileHint { color: $muted; }
#TargetStatus { color: $muted; }
#TargetStatus[state="error"] { color: $danger; }
#TargetStatus[state="warn"] { color: $warn_text; }
#Console { font-family: "DejaVu Sans Mono", "Menlo", "Consolas", monospace; font-size: 9pt; }
#RawJson { font-family: "DejaVu Sans Mono", "Menlo", "Consolas", monospace; font-size: 9pt; }
#ElapsedLabel { color: $muted; font-family: "DejaVu Sans Mono", monospace; min-width: 52px; }
QTabBar { qproperty-usesScrollButtons: false; }
#Sidebar { background: $surface; border-right: 1px solid $border; }
#SidebarTitle { font-size: 13pt; font-weight: 800; color: $text; padding: 2px 4px; }
#SidebarSection { color: $muted; font-size: 8pt; font-weight: 700; letter-spacing: 1px; padding: 8px 6px 2px 6px; }
#NavList, #WorkspaceList { background: transparent; border: 1px solid transparent; }
#NavList:focus, #WorkspaceList:focus { border: 1px solid $focus; }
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
        QPalette.HighlightedText: c["selection_text"], QPalette.Link: c["link"],
        QPalette.LinkVisited: c["link"], QPalette.PlaceholderText: c["muted"],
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
_CHEVRON_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10" viewBox="0 0 10 10">'
                '<path d="{d}" fill="none" stroke="{c}" stroke-width="1.6" stroke-linecap="round" '
                'stroke-linejoin="round"/></svg>')
_DOWN_PATH = "M2 3.5l3 3 3-3"
_UP_PATH = "M2 6.5l3-3 3 3"


def _icon_dir() -> Path:
    """Static SVG indicator images written once to a private temp dir (QSS needs file URLs)."""
    global _ICON_DIR
    if _ICON_DIR is None or not _ICON_DIR.exists():
        _ICON_DIR = Path(tempfile.mkdtemp(prefix="wcp-icons-"))
        (_ICON_DIR / "check.svg").write_text(_CHECK_SVG, encoding="utf-8")
        (_ICON_DIR / "partial.svg").write_text(_PARTIAL_SVG, encoding="utf-8")
        atexit.register(shutil.rmtree, _ICON_DIR, True)
    return _ICON_DIR


def _chevron(name: str, path: str, colour: str) -> str:
    """Theme-coloured arrow image for combo boxes / spin boxes / menu buttons (Fusion's native arrows are
    dropped once a stylesheet styles the sub-control, which left combo boxes without any visible arrow)."""
    f = _icon_dir() / f"{name}-{colour.lstrip('#')}.svg"
    if not f.exists():
        f.write_text(_CHEVRON_SVG.format(d=path, c=colour), encoding="utf-8")
    return f.as_posix()


#: Base body font size in points; every ``font-size`` in the stylesheet is scaled relative to 10pt.
DEFAULT_POINT_SIZE = 10.0
_FONT_RE = re.compile(r"font-size: (\d+(?:\.\d+)?)pt")


def base_point_size(app: QApplication | None = None) -> float:
    """The body text size: the platform's default UI font size (13pt on macOS, 11pt on GNOME …) but never
    smaller than 10pt, so users who enlarged their system font get larger text here too."""
    app = app or QApplication.instance()
    v = app.property("wcp_base_pt") if app else None
    try:
        return max(8.0, min(32.0, float(v)))
    except (TypeError, ValueError):
        return DEFAULT_POINT_SIZE


def stylesheet_for(name: str, base_pt: float = DEFAULT_POINT_SIZE) -> str:
    d = _icon_dir()
    c = THEMES[name]
    qss = _QSS.substitute(c, check_icon=(d / "check.svg").as_posix(), partial_icon=(d / "partial.svg").as_posix(),
                          down_icon=_chevron("down", _DOWN_PATH, c["text"]),
                          down_icon_muted=_chevron("down", _DOWN_PATH, c["muted"]),
                          up_icon=_chevron("up", _UP_PATH, c["text"]))
    factor = base_pt / DEFAULT_POINT_SIZE
    if abs(factor - 1.0) > 0.01:
        qss = _FONT_RE.sub(lambda m: f"font-size: {float(m.group(1)) * factor:.1f}pt", qss)
    return qss


class _ThemeNotifier(QObject):
    changed = Signal(str)


_NOTIFIER: _ThemeNotifier | None = None


def notifier() -> _ThemeNotifier:
    """``notifier().changed`` is emitted with the theme name after every :func:`apply_theme`, so widgets that
    paint theme colours themselves (cards, badges, HTML views) can refresh."""
    global _NOTIFIER
    if _NOTIFIER is None:
        _NOTIFIER = _ThemeNotifier()
    return _NOTIFIER


def apply_theme(app: QApplication, name: str) -> str:
    """Apply theme 'dark' or 'light' to the whole application. Returns the applied name."""
    if name not in THEMES:
        name = "dark"
    app.setStyle("Fusion")
    app.setPalette(palette_for(name))
    app.setStyleSheet(stylesheet_for(name, base_point_size(app)))
    app.setProperty("wcp_theme", name)
    notifier().changed.emit(name)
    return name


def current_theme() -> str:
    app = QApplication.instance()
    return (app.property("wcp_theme") if app else None) or "dark"


def color(key: str) -> str:
    return THEMES[current_theme()][key]


# ------------------------------------------------------------------------------ contrast (WCAG 2.x) --
def _channel(v: float) -> float:
    return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color: str) -> float:
    q = QColor(hex_color)
    return 0.2126 * _channel(q.redF()) + 0.7152 * _channel(q.greenF()) + 0.0722 * _channel(q.blueF())


def contrast_ratio(a: str, b: str) -> float:
    la, lb = sorted((relative_luminance(a), relative_luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def _mix(a: QColor, b: QColor, t: float) -> QColor:
    return QColor(round(a.red() + (b.red() - a.red()) * t), round(a.green() + (b.green() - a.green()) * t),
                  round(a.blue() + (b.blue() - a.blue()) * t))


def ensure_contrast(fg: str, bg: str, minimum: float = 4.5) -> str:
    """``fg`` unchanged if it already reaches ``minimum`` contrast against ``bg``; otherwise the closest
    shade of ``fg`` (mixed towards white on dark backgrounds, towards black on light ones) that does.
    Keeps the hue recognisable (severity orange stays orange) while meeting WCAG AA."""
    if contrast_ratio(fg, bg) >= minimum:
        return QColor(fg).name()
    start = QColor(fg)
    target = QColor("#ffffff") if relative_luminance(bg) < 0.18 else QColor("#000000")
    lo, hi = 0.0, 1.0
    for _ in range(14):                      # binary search for the smallest mix that passes
        mid = (lo + hi) / 2
        if contrast_ratio(_mix(start, target, mid).name(), bg) >= minimum:
            hi = mid
        else:
            lo = mid
    return _mix(start, target, hi).name()


def readable(fg: str, bg_key: str = "surface", minimum: float = 4.5) -> str:
    """``fg`` adjusted for text on the current theme's ``bg_key`` background."""
    return ensure_contrast(fg, color(bg_key), minimum)


def pill_background(bg: str, text: str = "#ffffff", minimum: float = 4.5) -> str:
    """Darken (or lighten) a badge colour until ``text`` on it reaches ``minimum`` contrast."""
    return ensure_contrast(bg, text, minimum)

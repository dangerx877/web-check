"""Findings tab: sortable/filterable table + detail panel (all target data HTML-escaped)."""

from __future__ import annotations

import html
from urllib.parse import urlsplit

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, QUrl, Signal
from PySide6.QtGui import QAction, QDesktopServices, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QHBoxLayout, QHeaderView,
                               QLineEdit, QMenu, QPushButton, QSplitter, QTableView, QTextBrowser, QVBoxLayout,
                               QWidget)

from ...core.models import Finding, Severity
from ..theme import color, pill_background
from .common import PillDelegate, plain_label

SEV_ROLE = Qt.UserRole + 1
COLOR_ROLE = Qt.UserRole + 2
FINDING_ROLE = Qt.UserRole + 3

COLUMNS = ["Severity", "Title", "Module", "Category"]


class FindingsModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._rows: list[tuple[Finding, str, str]] = []   # finding, module label, category

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        f, mod_label, cat = self._rows[index.row()]
        col = index.column()
        if role == Qt.DisplayRole:
            return (f.severity.label, f.title, mod_label, cat.title())[col]
        if role == SEV_ROLE:
            return int(f.severity)
        if role == COLOR_ROLE and col == 0:
            return f.severity.color
        if role == FINDING_ROLE:
            return f
        if role == Qt.UserRole:   # sort key
            return (int(f.severity), f.title.lower(), mod_label.lower(), cat)[col]
        return None

    def clear(self) -> None:
        self.beginResetModel()
        self._rows = []
        self.endResetModel()

    def add(self, findings: list[Finding], module_label: str, category: str) -> None:
        if not findings:
            return
        n = len(self._rows)
        self.beginInsertRows(QModelIndex(), n, n + len(findings) - 1)
        self._rows.extend((f, module_label, category) for f in findings)
        self.endInsertRows()

    def finding(self, row: int) -> Finding:
        return self._rows[row][0]

    def modules(self) -> list[str]:
        return sorted({r[1] for r in self._rows})


class FindingsProxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.severities = set(int(s) for s in Severity)
        self.module = ""
        self.text = ""
        self.setSortRole(Qt.UserRole)

    def set_filters(self, severities=None, module=None, text=None) -> None:
        begin = getattr(self, "beginFilterChange", None)
        if begin is not None:
            begin()
        if severities is not None:
            self.severities = set(severities)
        if module is not None:
            self.module = module
        if text is not None:
            self.text = text.strip().lower()
        if begin is not None:
            self.endFilterChange()
        else:
            self.invalidateFilter()

    def filterAcceptsRow(self, row, parent):
        m = self.sourceModel()
        f, mod_label, cat = m._rows[row]
        if int(f.severity) not in self.severities:
            return False
        if self.module and mod_label != self.module:
            return False
        if self.text:
            hay = f"{f.title}\n{f.description}\n{f.evidence}\n{f.module}\n{mod_label}".lower()
            if self.text not in hay:
                return False
        return True


def _safe_http_url(u: str) -> bool:
    try:
        p = urlsplit(u.strip())
    except ValueError:
        return False
    return p.scheme in ("http", "https") and bool(p.netloc)


def finding_html(f: Finding, module_label: str = "") -> str:
    """Render a finding as HTML. EVERY dynamic value is escaped."""
    e = html.escape
    mono = color("surface2")
    border = color("border")
    muted = color("muted")
    parts = [
        f"<div style='margin-bottom:6px'><span style='background:{pill_background(f.severity.color)};color:#fff;"
        f"font-weight:bold;padding:2px 8px;border-radius:8px'>&nbsp;{e(f.severity.label.upper())}&nbsp;</span>"
        f"&nbsp;&nbsp;<span style='color:{muted}'>{e(module_label or f.module)}</span></div>",
        f"<h3 style='margin:4px 0 8px 0'>{e(f.title)}</h3>",
    ]
    if f.description:
        parts.append(f"<p>{e(f.description)}</p>".replace("\n", "<br>"))
    if f.evidence:
        parts.append(f"<p style='color:{muted};font-weight:bold;margin-bottom:2px'>EVIDENCE</p>")
        parts.append(f"<pre style='background:{mono};border:1px solid {border};padding:8px;"
                     f"font-family:\"DejaVu Sans Mono\",monospace;white-space:pre-wrap'>{e(f.evidence)}</pre>")
    if f.recommendation:
        parts.append(f"<p style='color:{muted};font-weight:bold;margin-bottom:2px'>RECOMMENDATION</p>")
        parts.append(f"<p>{e(f.recommendation)}</p>".replace("\n", "<br>"))
    if f.references:
        parts.append(f"<p style='color:{muted};font-weight:bold;margin-bottom:2px'>REFERENCES</p><ul>")
        for ref in f.references:
            if _safe_http_url(ref):
                parts.append(f"<li><a href=\"{e(ref, quote=True)}\">{e(ref)}</a></li>")
            else:
                parts.append(f"<li>{e(ref)}</li>")
        parts.append("</ul>")
    return "".join(parts)


class FindingDetail(QTextBrowser):
    """Read-only detail view. Links are never followed internally; only http(s) opens externally."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setOpenLinks(False)
        self.setOpenExternalLinks(False)
        self.setReadOnly(True)
        self.anchorClicked.connect(self._open)
        self.show_placeholder()

    def show_placeholder(self):
        self.setHtml(f"<p style='color:{color('muted')}'>Select a finding to see details.</p>")

    def show_finding(self, f: Finding, module_label: str = "") -> None:
        self.setHtml(finding_html(f, module_label))

    def loadResource(self, rtype, url):  # never fetch images/resources referenced by content
        return None

    @staticmethod
    def _open(url: QUrl) -> None:
        if url.scheme() in ("http", "https") and url.host():
            QDesktopServices.openUrl(url)


def finding_text(f: Finding, module_label: str = "") -> str:
    """Plain-text rendering of a finding (clipboard / tickets)."""
    parts = [f"[{f.severity.label.upper()}] {f.title}", f"Module: {module_label or f.module}"]
    for name, value in (("Description", f.description), ("Evidence", f.evidence),
                        ("Recommendation", f.recommendation)):
        if value:
            parts.append(f"{name}:\n{value}")
    if f.references:
        parts.append("References:\n" + "\n".join(f.references))
    return "\n\n".join(parts)


class FindingsView(QWidget):
    count_changed = Signal(int)
    #: module name whose full result (the raw evidence) the user wants to see
    module_requested = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.model = FindingsModel(self)
        self.proxy = FindingsProxy(self)
        self.proxy.setSourceModel(self.model)
        self._module_labels: dict[str, str] = {}

        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        lay.setSpacing(8)

        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.sev_checks: dict[int, QCheckBox] = {}
        for s in sorted(Severity, reverse=True):
            cb = QCheckBox(s.label)
            cb.setChecked(True)
            cb.setStyleSheet(f"QCheckBox::indicator:checked {{ background:{s.color}; border:1px solid {s.color};"
                             f" border-radius:3px; }}")
            cb.toggled.connect(self._update_filter)
            cb.setAccessibleName(f"Show {s.label.lower()} findings")
            self.sev_checks[int(s)] = cb
            bar.addWidget(cb)
        bar.addSpacing(12)
        self.module_combo = QComboBox()
        self.module_combo.addItem("All modules", "")
        self.module_combo.setMinimumWidth(170)
        self.module_combo.currentIndexChanged.connect(self._update_filter)
        self.module_combo.setAccessibleName("Filter findings by module")
        bar.addWidget(self.module_combo)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search findings…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._update_filter)
        self.search.setAccessibleName("Search findings")
        self.search.setToolTip("Search title, description, evidence and module (Ctrl+F)")
        bar.addWidget(self.search, 1)
        self.count_label = plain_label("0 findings", "Muted")
        bar.addWidget(self.count_label)
        lay.addLayout(bar)

        split = QSplitter(Qt.Vertical)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.DescendingOrder)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(30)
        self.table.setItemDelegateForColumn(0, PillDelegate(COLOR_ROLE, self.table, min_width=70))
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.Fixed)
        hdr.resizeSection(0, 100)
        hdr.setSectionResizeMode(1, QHeaderView.Stretch)
        hdr.setSectionResizeMode(2, QHeaderView.Interactive)
        hdr.resizeSection(2, 180)
        hdr.setSectionResizeMode(3, QHeaderView.Interactive)
        hdr.resizeSection(3, 100)
        hdr.setHighlightSections(False)
        self.table.selectionModel().currentRowChanged.connect(self._on_current)
        self.table.setAccessibleName("Findings")
        self.table.setAccessibleDescription("Sortable list of findings. Enter or double-click shows the module "
                                            "result with the full evidence.")
        self.table.doubleClicked.connect(lambda _i: self.request_module())
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        for seq, slot in ((QKeySequence(Qt.Key_Return), self.request_module),
                          (QKeySequence(Qt.Key_Enter), self.request_module),
                          (QKeySequence.Copy, self.copy_current)):
            act = QAction(self.table)
            act.setShortcut(seq)
            act.setShortcutContext(Qt.WidgetShortcut)
            act.triggered.connect(lambda *_, f=slot: f())
            self.table.addAction(act)
        split.addWidget(self.table)
        detail_box = QWidget()
        dl = QVBoxLayout(detail_box)
        dl.setContentsMargins(0, 4, 0, 0)
        dl.setSpacing(4)
        actions = QHBoxLayout()
        actions.addStretch(1)
        self.copy_btn = QPushButton("Copy finding")
        self.copy_btn.setObjectName("LinkButton")
        self.copy_btn.setToolTip("Copy the selected finding as text (Ctrl+C)")
        self.copy_btn.clicked.connect(self.copy_current)
        actions.addWidget(self.copy_btn)
        self.evidence_btn = QPushButton("Show module result ›")
        self.evidence_btn.setObjectName("LinkButton")
        self.evidence_btn.setToolTip("Open the full data the module collected for this finding (Enter)")
        self.evidence_btn.clicked.connect(self.request_module)
        actions.addWidget(self.evidence_btn)
        dl.addLayout(actions)
        self.detail = FindingDetail()
        self.detail.setAccessibleName("Finding details")
        dl.addWidget(self.detail, 1)
        split.addWidget(detail_box)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        split.setSizes([380, 260])
        lay.addWidget(split, 1)
        self._set_actions_enabled(False)

    # ---------------------------------------------------------------- api --
    def clear(self) -> None:
        self.model.clear()
        self._module_labels.clear()
        self.module_combo.blockSignals(True)
        self.module_combo.clear()
        self.module_combo.addItem("All modules", "")
        self.module_combo.blockSignals(False)
        self.detail.show_placeholder()
        self._set_actions_enabled(False)
        self._update_count()

    def add_result(self, result) -> None:
        self._module_labels[result.module] = result.label
        if not result.findings:
            return
        self.model.add(list(result.findings), result.label, result.category)
        if self.module_combo.findData(result.label) < 0:
            self.module_combo.addItem(result.label, result.label)
        self._update_count()

    def select_finding(self, f: Finding) -> bool:
        for row in range(self.model.rowCount()):
            if self.model.finding(row) is f:
                idx = self.proxy.mapFromSource(self.model.index(row, 0))
                if idx.isValid():
                    self.table.selectRow(idx.row())
                    self.table.scrollTo(idx)
                    return True
        return False

    def current_finding(self) -> tuple[Finding, str] | None:
        idx = self.table.currentIndex()
        if not idx.isValid():
            return None
        f, mod_label, _cat = self.model._rows[self.proxy.mapToSource(idx).row()]
        return f, mod_label

    def request_module(self) -> None:
        cur = self.current_finding()
        if cur is not None and cur[0].module:
            self.module_requested.emit(cur[0].module)

    def copy_current(self) -> None:
        cur = self.current_finding()
        if cur is not None:
            QGuiApplication.clipboard().setText(finding_text(*cur))

    def _context_menu(self, pos) -> None:
        if not self.table.indexAt(pos).isValid():
            return
        menu = QMenu(self)
        menu.addAction("Show module result (evidence)").triggered.connect(lambda *_: self.request_module())
        menu.addAction("Copy finding").triggered.connect(lambda *_: self.copy_current())
        menu.exec(self.table.viewport().mapToGlobal(pos))

    def _set_actions_enabled(self, on: bool) -> None:
        self.copy_btn.setEnabled(on)
        self.evidence_btn.setEnabled(on)

    # ------------------------------------------------------------- internals --
    def _update_filter(self, *_):
        sev = [k for k, cb in self.sev_checks.items() if cb.isChecked()]
        self.proxy.set_filters(sev, self.module_combo.currentData() or "", self.search.text())
        self._update_count()

    def _update_count(self):
        shown, total = self.proxy.rowCount(), self.model.rowCount()
        self.count_label.setText(f"{shown} of {total} findings" if shown != total else f"{total} findings")
        self.count_changed.emit(total)

    def _on_current(self, current: QModelIndex, _prev=None):
        self._set_actions_enabled(current.isValid())
        if not current.isValid():
            self.detail.show_placeholder()
            return
        src = self.proxy.mapToSource(current)
        f, mod_label, _cat = self.model._rows[src.row()]
        self.detail.show_finding(f, mod_label)

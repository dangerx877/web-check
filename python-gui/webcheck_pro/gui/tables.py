"""Generic data tables: QAbstractTableModel over a list of dicts, a multi-column filter proxy (global text +
per-column filter row), sorting, a column chooser and export of the current view via webcheck_pro.exports.

All cell values are shown as plain text (``Qt.DisplayRole``) – data from sources is never rendered as HTML.

Per-column filter syntax: ``text`` (contains, case-insensitive), ``!text`` (does not contain), ``=text``
(equals), ``>n`` / ``>=n`` / ``<n`` / ``<=n`` (numeric comparison)."""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QAction, QColor, QKeySequence
from PySide6.QtWidgets import (QAbstractItemView, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QMenu,
                               QTableView, QToolButton, QVBoxLayout, QWidget)

SEVERITY_COLORS = {"critical": "#da3633", "high": "#f0883e", "medium": "#d29922", "low": "#2f81f7",
                   "info": "#8b949e", "none": "#8b949e"}
STATE_COLORS = {"ok": "#2da44e", "ready": "#2da44e", "succeeded": "#2da44e", "completed": "#2da44e",
                "verified": "#2da44e", "running": "#2f81f7", "queued": "#8b949e", "empty": "#8b949e",
                "not_configured": "#d29922", "not_approved": "#d29922", "disabled": "#8b949e",
                "failed": "#da3633", "error": "#da3633", "cancelled": "#8b949e", "disputed": "#f0883e",
                "unconfirmed": "#d29922", "open": "#f0883e", "pending": "#d29922"}

EXPORT_FORMATS = [("csv", "CSV", "CSV files (*.csv)"), ("xlsx", "Excel", "Excel workbooks (*.xlsx)"),
                  ("pdf", "PDF", "PDF documents (*.pdf)"), ("json", "JSON", "JSON files (*.json)")]

RAW_ROLE = Qt.UserRole + 1


def fmt_value(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "Yes" if v else "No"
    if isinstance(v, float):
        return f"{v:.3f}".rstrip("0").rstrip(".") if abs(v) < 1 else f"{v:.2f}".rstrip("0").rstrip(".")
    if isinstance(v, (_dt.datetime, _dt.date)):
        return v.isoformat(sep=" ", timespec="seconds") if isinstance(v, _dt.datetime) else v.isoformat()
    if isinstance(v, (list, tuple, set)):
        return ", ".join(fmt_value(x) for x in v)
    if isinstance(v, Mapping):
        return ", ".join(f"{k}={fmt_value(x)}" for k, x in v.items())
    s = str(v)
    if len(s) >= 19 and s[4:5] == "-" and s[10:11] == "T":   # ISO timestamps -> readable
        return s[:19].replace("T", " ")
    return s.replace("\r", " ").replace("\n", " ")[:2000]


class Column:
    def __init__(self, key: str, label: str | None = None, *, width: int | None = None, color: str | None = None,
                 getter: Callable[[Mapping[str, Any]], Any] | None = None, hidden: bool = False,
                 kind: str = "text"):
        self.key = key
        self.label = label or key.replace("_", " ").title()
        self.width = width
        self.color = color          # "severity" | "state" -> coloured foreground
        self.getter = getter
        self.hidden = hidden
        self.kind = kind

    def value(self, row: Mapping[str, Any]) -> Any:
        return self.getter(row) if self.getter else row.get(self.key)


def _cols(columns: Sequence[Column | str | tuple]) -> list[Column]:
    out = []
    for c in columns:
        if isinstance(c, Column):
            out.append(c)
        elif isinstance(c, tuple):
            out.append(Column(*c))
        else:
            out.append(Column(c))
    return out


class DictTableModel(QAbstractTableModel):
    def __init__(self, columns: Sequence[Column | str | tuple], parent=None):
        super().__init__(parent)
        self.columns = _cols(columns)
        self.rows: list[Mapping[str, Any]] = []

    def set_rows(self, rows: Iterable[Mapping[str, Any]]) -> None:
        self.beginResetModel()
        self.rows = list(rows)
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):  # noqa: N802
        if orientation == Qt.Horizontal and role == Qt.DisplayRole and 0 <= section < len(self.columns):
            return self.columns[section].label
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        col = self.columns[index.column()]
        v = col.value(row)
        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            s = fmt_value(v)
            return s if role == Qt.DisplayRole or len(s) > 40 else None
        if role == RAW_ROLE:
            return v
        if role == Qt.UserRole:
            return row
        if role == Qt.ForegroundRole and col.color and v is not None:
            table = SEVERITY_COLORS if col.color == "severity" else STATE_COLORS
            c = table.get(str(v).lower())
            if not c:
                return None
            from .theme import readable
            return QColor(readable(c))     # WCAG AA (4.5:1) against the table background in either theme
        if role == Qt.TextAlignmentRole and isinstance(v, (int, float)) and not isinstance(v, bool):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        return None


def _num(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def match_filter(expr: str, value: Any) -> bool:
    expr = expr.strip()
    if not expr:
        return True
    text = fmt_value(value).lower()
    for op in (">=", "<=", ">", "<"):
        if expr.startswith(op):
            a, b = _num(value), _num(expr[len(op):].strip())
            if b is None:
                break
            if a is None:
                return False
            return {">=": a >= b, "<=": a <= b, ">": a > b, "<": a < b}[op]
    if expr.startswith("!"):
        return expr[1:].lower() not in text
    if expr.startswith("="):
        return text == expr[1:].lower()
    return expr.lower() in text


class FilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.global_text = ""
        self.column_filters: dict[int, str] = {}
        self.setSortRole(RAW_ROLE)
        self.setSortCaseSensitivity(Qt.CaseInsensitive)

    def _refilter(self) -> None:
        if hasattr(self, "beginFilterChange"):      # Qt >= 6.10
            self.beginFilterChange()
            self.endFilterChange(QSortFilterProxyModel.Direction.Rows)
        else:
            self.invalidateRowsFilter()

    def set_global(self, text: str) -> None:
        self.global_text = text.strip().lower()
        self._refilter()

    def set_column_filter(self, col: int, text: str) -> None:
        if text.strip():
            self.column_filters[col] = text
        else:
            self.column_filters.pop(col, None)
        self._refilter()

    def filterAcceptsRow(self, source_row, source_parent):  # noqa: N802
        m = self.sourceModel()
        if not isinstance(m, DictTableModel):
            return True
        row = m.rows[source_row]
        for col, expr in self.column_filters.items():
            if col < len(m.columns) and not match_filter(expr, m.columns[col].value(row)):
                return False
        if self.global_text:
            return any(self.global_text in fmt_value(c.value(row)).lower() for c in m.columns)
        return True

    def lessThan(self, left, right):  # noqa: N802
        a, b = left.data(RAW_ROLE), right.data(RAW_ROLE)
        na, nb = _num(a) if not isinstance(a, str) else None, _num(b) if not isinstance(b, str) else None
        if na is not None and nb is not None:
            return na < nb
        if a is None:
            return b is not None
        if b is None:
            return False
        return fmt_value(a).lower() < fmt_value(b).lower()


class DataTable(QWidget):
    """Table view + toolbar (quick filter, per-column filter row, column chooser, export)."""

    row_activated = Signal(object)
    selection_changed = Signal(object)

    def __init__(self, columns: Sequence[Column | str | tuple], parent: QWidget | None = None, *,
                 title: str = "", export_name: str = "table", selection: str = "single"):
        super().__init__(parent)
        self.title = title
        self.export_name = export_name
        self.model = DictTableModel(columns, self)
        self.proxy = FilterProxy(self)
        self.proxy.setSourceModel(self.model)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(4)
        bar = QHBoxLayout()
        bar.setSpacing(6)
        self.quick = QLineEdit()
        self.quick.setPlaceholderText("Filter rows…")
        self.quick.setClearButtonEnabled(True)
        self.quick.textChanged.connect(self._on_quick)
        what = title or export_name.replace("_", " ")
        self.quick.setAccessibleName(f"Filter {what}")
        self.quick.setToolTip("Filter rows: text in any column (Ctrl+F)")
        bar.addWidget(self.quick, 1)
        self.count_label = QLabel("0 rows")
        self.count_label.setObjectName("Muted")
        bar.addWidget(self.count_label)
        self.filters_btn = QToolButton()
        self.filters_btn.setText("Column filters")
        self.filters_btn.setCheckable(True)
        self.filters_btn.setToolTip("Show a filter box per column.\nSyntax: text, !text, =text, >n, >=n, <n, <=n")
        self.filters_btn.toggled.connect(self._toggle_filters)
        bar.addWidget(self.filters_btn)
        self.columns_btn = QToolButton()
        self.columns_btn.setText("Columns")
        self.columns_btn.setPopupMode(QToolButton.InstantPopup)
        self.columns_menu = QMenu(self)
        self.columns_btn.setMenu(self.columns_menu)
        bar.addWidget(self.columns_btn)
        self.export_btn = QToolButton()
        self.export_btn.setText("Export")
        self.export_btn.setPopupMode(QToolButton.InstantPopup)
        menu = QMenu(self)
        for fmt, label, _ in EXPORT_FORMATS:
            act = menu.addAction(f"Export view as {label}…")
            act.triggered.connect(lambda _=False, f=fmt: self.export_dialog(f))
        self.export_btn.setMenu(menu)
        self.export_btn.setToolTip("Export the rows currently shown (filters and sorting applied)")
        bar.addWidget(self.export_btn)
        lay.addLayout(bar)

        self.filter_row = QWidget()
        self.filter_row.setVisible(False)
        self.filter_row.setFixedHeight(30)
        self.filter_edits: list[QLineEdit] = []
        lay.addWidget(self.filter_row)

        self.view = QTableView()
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.setAlternatingRowColors(True)
        self.view.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.ExtendedSelection if selection == "multi"
                                   else QAbstractItemView.SingleSelection)
        self.view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.view.setWordWrap(False)
        self.view.verticalHeader().setVisible(False)
        self.view.verticalHeader().setDefaultSectionSize(26)
        hh = self.view.horizontalHeader()
        hh.setStretchLastSection(True)
        hh.setSectionsMovable(True)
        hh.setHighlightSections(False)
        hh.setContextMenuPolicy(Qt.CustomContextMenu)
        hh.customContextMenuRequested.connect(lambda pos: self.columns_menu.exec(hh.mapToGlobal(pos)))
        hh.sectionResized.connect(lambda *_: self._layout_filters())
        hh.sectionMoved.connect(lambda *_: self._layout_filters())
        hh.geometriesChanged.connect(self._layout_filters)
        self.view.horizontalScrollBar().valueChanged.connect(lambda *_: self._layout_filters())
        self.view.doubleClicked.connect(self._on_double)
        self.view.selectionModel().selectionChanged.connect(lambda *_: self.selection_changed.emit(self.selected_row()))
        self.view.setAccessibleName(what.capitalize() if what else "Table")
        find = QAction(self)
        find.setShortcut(QKeySequence.Find)
        find.setShortcutContext(Qt.WidgetWithChildrenShortcut)
        find.triggered.connect(lambda *_: (self.quick.setFocus(Qt.ShortcutFocusReason), self.quick.selectAll()))
        self.addAction(find)
        copy = QAction("Copy", self.view)
        copy.setShortcut(QKeySequence.Copy)
        copy.triggered.connect(self.copy_selection)
        self.view.addAction(copy)
        lay.addWidget(self.view, 1)
        self.empty_text = "No rows yet."
        self.empty_label = QLabel(self.view.viewport())
        self.empty_label.setObjectName("Muted")
        self.empty_label.setTextFormat(Qt.PlainText)
        self.empty_label.setAlignment(Qt.AlignCenter)
        self.empty_label.setWordWrap(True)
        self.empty_label.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.proxy.rowsInserted.connect(self._update_count)
        self.proxy.rowsRemoved.connect(self._update_count)
        self.proxy.modelReset.connect(self._update_count)
        self.proxy.layoutChanged.connect(self._update_count)
        self._build_columns()
        self._update_count()

    # --------------------------------------------------------------- columns --
    def _build_columns(self) -> None:
        self.columns_menu.clear()
        for edit in self.filter_edits:
            edit.deleteLater()
        self.filter_edits = []
        for i, c in enumerate(self.model.columns):
            act = self.columns_menu.addAction(c.label)
            act.setCheckable(True)
            act.setChecked(not c.hidden)
            act.toggled.connect(lambda on, col=i: self.set_column_visible(col, on))
            self.view.setColumnHidden(i, c.hidden)
            if c.width:
                # never narrower than the header text plus the sort indicator ("Pri▲" was cut off)
                hh = self.view.horizontalHeader()
                self.view.setColumnWidth(i, max(c.width, hh.fontMetrics().horizontalAdvance(c.label) + 34))
            edit = QLineEdit(self.filter_row)
            edit.setPlaceholderText(c.label)
            edit.setClearButtonEnabled(True)
            edit.setToolTip(f"Filter {c.label}: text, !text, =text, >n, <n")
            edit.setAccessibleName(f"Filter column {c.label}")
            edit.textChanged.connect(lambda t, col=i: self.proxy.set_column_filter(col, t))
            self.filter_edits.append(edit)
        self._layout_filters()

    def set_column_visible(self, col: int, on: bool) -> None:
        self.view.setColumnHidden(col, not on)
        self._layout_filters()

    def _toggle_filters(self, on: bool) -> None:
        self.filter_row.setVisible(on)
        if not on:
            for e in self.filter_edits:
                e.clear()
        self._layout_filters()

    def _layout_filters(self) -> None:
        if not self.filter_row.isVisible():
            return
        hh = self.view.horizontalHeader()
        x0 = self.view.frameWidth()
        for i, e in enumerate(self.filter_edits):
            if self.view.isColumnHidden(i):
                e.hide()
                continue
            x = hh.sectionViewportPosition(i) + x0
            e.setGeometry(x, 2, max(20, hh.sectionSize(i) - 2), 26)
            e.show()

    def resizeEvent(self, ev) -> None:  # noqa: N802
        super().resizeEvent(ev)
        self._layout_filters()
        if self.empty_label.isVisible():
            self._place_empty_label()

    # ------------------------------------------------------------------ data --
    def set_rows(self, rows: Iterable[Mapping[str, Any]]) -> None:
        sel = self.selected_row()
        self.model.set_rows(rows)
        self._update_count()
        if sel is not None and "id" in sel:
            self.select_where(lambda r: r.get("id") == sel.get("id"))

    def set_columns(self, columns: Sequence[Column | str | tuple]) -> None:
        self.model.beginResetModel()
        self.model.columns = _cols(columns)
        self.model.endResetModel()
        self._build_columns()

    def set_empty_text(self, text: str) -> None:
        """Message shown inside the table while it has no rows (e.g. what to do to get some)."""
        self.empty_text = text
        self._update_count()

    def _update_count(self, *_: Any) -> None:
        n, total = self.proxy.rowCount(), self.model.rowCount()
        self.count_label.setText(rows_text(n, total))
        if n == 0:
            self.empty_label.setText(self.empty_text if total == 0 else
                                     f"No rows match the filter ({total} hidden).")
            self._place_empty_label()
            self.empty_label.show()
        else:
            self.empty_label.hide()

    def _place_empty_label(self) -> None:
        vp = self.view.viewport()
        self.empty_label.setGeometry(12, 12, max(40, vp.width() - 24), max(40, min(120, vp.height() - 24)))

    def _on_quick(self, text: str) -> None:
        self.proxy.set_global(text)
        self._update_count()

    def selected_row(self) -> Mapping[str, Any] | None:
        idx = self.view.selectionModel().selectedRows() if self.view.selectionModel() else []
        if not idx:
            return None
        return self.proxy.mapToSource(idx[0]).data(Qt.UserRole) if idx[0].isValid() else None

    def selected_rows(self) -> list[Mapping[str, Any]]:
        return [self.proxy.mapToSource(i).data(Qt.UserRole) for i in self.view.selectionModel().selectedRows()]

    def select_where(self, pred: Callable[[Mapping[str, Any]], bool]) -> bool:
        for r in range(self.proxy.rowCount()):
            src = self.proxy.mapToSource(self.proxy.index(r, 0))
            if pred(self.model.rows[src.row()]):
                self.view.selectRow(r)
                return True
        return False

    def visible_columns(self) -> list[Column]:
        hh = self.view.horizontalHeader()
        order = sorted(range(len(self.model.columns)), key=hh.visualIndex)
        return [self.model.columns[i] for i in order if not self.view.isColumnHidden(i)]

    def view_rows(self) -> list[dict[str, Any]]:
        """Rows as shown (filtered + sorted, visible columns only, display labels as keys)."""
        cols = self.visible_columns()
        out = []
        for r in range(self.proxy.rowCount()):
            src = self.model.rows[self.proxy.mapToSource(self.proxy.index(r, 0)).row()]
            out.append({c.label: _export_value(c.value(src)) for c in cols})
        return out

    def _on_double(self, index) -> None:
        row = self.proxy.mapToSource(index).data(Qt.UserRole)
        if row is not None:
            self.row_activated.emit(row)

    def copy_selection(self) -> None:
        from PySide6.QtGui import QGuiApplication
        cols = self.visible_columns()
        lines = ["\t".join(c.label for c in cols)]
        for row in self.selected_rows():
            lines.append("\t".join(fmt_value(c.value(row)) for c in cols))
        QGuiApplication.clipboard().setText("\n".join(lines))

    # ---------------------------------------------------------------- export --
    def export(self, path: str | Path, fmt: str) -> Path:
        from webcheck_pro.exports import export_table
        rows = self.view_rows()
        cols = [c.label for c in self.visible_columns()]
        export_table(rows, cols, str(path), fmt, title=self.title or self.export_name,
                     metadata={"rows": len(rows), "filter": self.quick.text()}, bom=(fmt == "csv"))
        return Path(path)

    def export_dialog(self, fmt: str) -> None:
        from .errors import show_error
        label, filt = next((l, f) for k, l, f in EXPORT_FORMATS if k == fmt)
        path, _ = QFileDialog.getSaveFileName(self, f"Export as {label}", f"{self.export_name}.{fmt}", filt)
        if not path:
            return
        try:
            self.export(path, fmt)
        except Exception as e:  # noqa: BLE001
            show_error(self, "Export failed", e)


def rows_text(shown: int, total: int) -> str:
    noun = "row" if total == 1 else "rows"
    return f"{shown} {noun}" if shown == total else f"{shown} of {total} {noun}"


def _export_value(v: Any) -> Any:
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple, set, Mapping)):
        return fmt_value(v)
    return str(v)


def json_text(data: Any) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, default=str)

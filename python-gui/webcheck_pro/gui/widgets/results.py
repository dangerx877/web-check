"""Results tab: module list + recursive data tree (or raw JSON) for the selected module."""

from __future__ import annotations

import json
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (QCheckBox, QHBoxLayout, QHeaderView, QListWidget, QListWidgetItem, QMenu,
                               QPlainTextEdit, QSplitter, QStackedWidget, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from ...core.models import ModuleResult
from ..adapter import result_status
from .common import plain_label, status_icon

MAX_CHILDREN = 1000        # per container, to keep the UI responsive with huge data
MAX_DEPTH = 25
MAX_DISPLAY = 400          # characters shown in the value column (full value copyable)
VALUE_ROLE = Qt.UserRole + 1


class _Ref:
    """Opaque holder for an item's full value. Storing a dict/list directly with setData() makes PySide6
    convert the whole nested structure to a QVariant recursively in C++, which overflows the (small,
    1 MB) Windows thread stack on deeply nested data before Python's recursion limit can intervene."""
    __slots__ = ("value",)

    def __init__(self, value: Any) -> None:
        self.value = value


def _short(v: str) -> str:
    v = v.replace("\r", "\\r").replace("\n", "\\n")
    return v if len(v) <= MAX_DISPLAY else v[:MAX_DISPLAY] + "…"


def _scalar_text(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def populate(parent: QTreeWidgetItem | QTreeWidget, key: str, value: Any, depth: int = 0) -> QTreeWidgetItem:
    """Recursively add (key, value) under parent. All text goes into plain-text items."""
    item = QTreeWidgetItem([key, ""])
    if isinstance(parent, QTreeWidget):
        parent.addTopLevelItem(item)
    else:
        parent.addChild(item)
    if isinstance(value, dict):
        item.setText(1, f"{{{len(value)}}}")
        item.setData(1, VALUE_ROLE, _Ref(value))      # serialised lazily on copy
        if depth >= MAX_DEPTH:
            return item
        for i, (k, v) in enumerate(value.items()):
            if i >= MAX_CHILDREN:
                QTreeWidgetItem(item, ["…", f"{len(value) - MAX_CHILDREN} more"])
                break
            populate(item, str(k), v, depth + 1)
    elif isinstance(value, (list, tuple)):
        item.setText(1, f"[{len(value)}]")
        item.setData(1, VALUE_ROLE, _Ref(list(value)))
        if depth >= MAX_DEPTH:
            return item
        for i, v in enumerate(value):
            if i >= MAX_CHILDREN:
                QTreeWidgetItem(item, ["…", f"{len(value) - MAX_CHILDREN} more"])
                break
            populate(item, f"[{i}]", v, depth + 1)
    else:
        text = _scalar_text(value)
        item.setText(1, _short(text))
        item.setData(1, VALUE_ROLE, text)
    return item


class ResultsView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._results: dict[str, ModuleResult] = {}
        lay = QHBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        split = QSplitter(Qt.Horizontal)
        lay.addWidget(split)

        self.list = QListWidget()
        self.list.setMinimumWidth(200)
        self.list.currentItemChanged.connect(self._on_select)
        self.list.setAccessibleName("Modules with results")
        split.addWidget(self.list)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(10, 0, 0, 0)
        rl.setSpacing(8)
        head = QHBoxLayout()
        self.title = plain_label("Select a module", "SectionTitle")
        head.addWidget(self.title, 1)
        self.raw_toggle = QCheckBox("Raw JSON")
        self.raw_toggle.toggled.connect(self._toggle_raw)
        self.raw_toggle.setAccessibleName("Show raw JSON")
        head.addWidget(self.raw_toggle)
        rl.addLayout(head)
        self.status = plain_label("", "Muted", wrap=True)
        rl.addWidget(self.status)

        self.stack = QStackedWidget()
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Key", "Value"])
        self.tree.setAlternatingRowColors(True)
        self.tree.setUniformRowHeights(True)
        self.tree.header().setSectionResizeMode(0, QHeaderView.Interactive)
        self.tree.header().resizeSection(0, 240)
        self.tree.header().setStretchLastSection(True)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._context_menu)
        self.tree.setAccessibleName("Module result data")
        copy = QAction("Copy value", self.tree)
        copy.setShortcut(QKeySequence.Copy)
        copy.setShortcutContext(Qt.WidgetShortcut)
        copy.triggered.connect(self._copy_current)
        self.tree.addAction(copy)
        self.raw = QPlainTextEdit()
        self.raw.setObjectName("RawJson")
        self.raw.setReadOnly(True)
        self.raw.setLineWrapMode(QPlainTextEdit.NoWrap)
        self.raw.setAccessibleName("Module result as JSON")
        self.stack.addWidget(self.tree)
        self.stack.addWidget(self.raw)
        rl.addWidget(self.stack, 1)
        split.addWidget(right)
        split.setStretchFactor(0, 1)
        split.setStretchFactor(1, 4)
        split.setSizes([220, 800])

    def clear(self) -> None:
        self._results.clear()
        self.list.clear()
        self.tree.clear()
        self.raw.clear()
        self.title.setText("Select a module")
        self.status.setText("")

    def add_result(self, r: ModuleResult) -> None:
        existing = self._results.get(r.module)
        self._results[r.module] = r
        if existing is not None:
            for i in range(self.list.count()):
                it = self.list.item(i)
                if it.data(Qt.UserRole) == r.module:
                    it.setIcon(status_icon(result_status(r)))
            return
        it = QListWidgetItem(status_icon(result_status(r)), r.label or r.module)
        it.setData(Qt.UserRole, r.module)
        self.list.addItem(it)
        if self.list.count() == 1:
            self.list.setCurrentRow(0)

    def select_module(self, name: str) -> bool:
        for i in range(self.list.count()):
            if self.list.item(i).data(Qt.UserRole) == name:
                self.list.setCurrentRow(i)
                return True
        return False

    def _on_select(self, cur: QListWidgetItem | None, _prev=None) -> None:
        self.tree.clear()
        self.raw.clear()
        if cur is None:
            return
        r = self._results.get(cur.data(Qt.UserRole))
        if r is None:
            return
        self.title.setText(f"{r.label}  ({r.module})")
        bits = [f"Status: {result_status(r)}", f"{r.duration:.2f}s", f"{len(r.findings)} findings"]
        if r.error:
            bits.append(f"Error: {r.error}")
        if r.skipped:
            bits.append(f"Skipped: {r.skipped}")
        self.status.setText("  ·  ".join(bits))
        self.tree.setUpdatesEnabled(False)
        data = r.data if isinstance(r.data, dict) else {"data": r.data}
        for k, v in data.items():
            populate(self.tree, str(k), v)
        self.tree.setUpdatesEnabled(True)
        if self.tree.topLevelItemCount() <= 30:
            for i in range(self.tree.topLevelItemCount()):
                top = self.tree.topLevelItem(i)
                if top.childCount() <= 30:
                    top.setExpanded(True)
        try:
            self.raw.setPlainText(json.dumps(r.data, indent=2, ensure_ascii=False, default=str))
        except (TypeError, ValueError, RecursionError):   # hostile / hand-edited report data
            try:
                self.raw.setPlainText(repr(r.data)[:1_000_000])
            except RecursionError:
                self.raw.setPlainText("(data too deeply nested to display)")

    def _toggle_raw(self, on: bool) -> None:
        self.stack.setCurrentIndex(1 if on else 0)

    @staticmethod
    def value_text(item: QTreeWidgetItem) -> str:
        v = item.data(1, VALUE_ROLE)
        if isinstance(v, _Ref):
            v = v.value
        if isinstance(v, (dict, list)):
            try:
                return json.dumps(v, indent=2, default=str, ensure_ascii=False)
            except (TypeError, ValueError, RecursionError):
                return item.text(1)
        return str(v) if v is not None else item.text(1)

    def _copy_current(self) -> None:
        item = self.tree.currentItem()
        if item is not None:
            QGuiApplication.clipboard().setText(self.value_text(item))

    def _context_menu(self, pos) -> None:
        item = self.tree.itemAt(pos)
        if item is None:
            return
        menu = QMenu(self)
        a_val = QAction("Copy value", menu)
        a_key = QAction("Copy key", menu)
        a_val.triggered.connect(lambda: QGuiApplication.clipboard().setText(self.value_text(item)))
        a_key.triggered.connect(lambda: QGuiApplication.clipboard().setText(item.text(0)))
        menu.addAction(a_val)
        menu.addAction(a_key)
        menu.exec(self.tree.viewport().mapToGlobal(pos))

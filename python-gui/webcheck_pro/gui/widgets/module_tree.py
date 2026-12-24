"""Left dock: module selection tree grouped by category, filtered by the scan profile."""

from __future__ import annotations

import html

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QHBoxLayout, QHeaderView, QLineEdit, QPushButton, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)

from ...core.models import Category, Intrusiveness
from ..theme import LEVEL_COLORS, LEVEL_LABELS
from .common import PillDelegate, plain_label

NAME_ROLE = Qt.UserRole + 1
LEVEL_ROLE = Qt.UserRole + 2
COLOR_ROLE = Qt.UserRole + 3

CATEGORY_TITLES = {Category.RECON: "Recon", Category.SECURITY: "Security"}


class ModuleTree(QWidget):
    selection_changed = Signal()

    def __init__(self, registry: dict, parent=None):
        super().__init__(parent)
        self.setObjectName("DockBody")
        self.registry = registry
        self.max_level = Intrusiveness.SAFE
        self._items: dict[str, QTreeWidgetItem] = {}
        self._categories: dict[str, QTreeWidgetItem] = {}

        lay = QVBoxLayout(self)
        lay.setContentsMargins(10, 10, 10, 10)
        lay.setSpacing(8)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter modules…")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self.apply_filter)
        self.search.setAccessibleName("Filter modules")
        lay.addWidget(self.search)

        btns = QHBoxLayout()
        self.btn_all = QPushButton("Select all")
        self.btn_none = QPushButton("Select none")
        self.btn_all.clicked.connect(lambda: self.set_all(True))
        self.btn_none.clicked.connect(lambda: self.set_all(False))
        btns.addWidget(self.btn_all)
        btns.addWidget(self.btn_none)
        lay.addLayout(btns)

        self.tree = QTreeWidget()
        self.tree.setColumnCount(2)
        self.tree.setHeaderLabels(["Module", "Level"])
        self.tree.setRootIsDecorated(True)
        self.tree.setUniformRowHeights(True)
        self.tree.setAlternatingRowColors(False)
        hdr = self.tree.header()
        hdr.setStretchLastSection(False)
        hdr.setSectionResizeMode(0, QHeaderView.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.Fixed)
        hdr.resizeSection(1, 84)
        self.tree.setItemDelegateForColumn(1, PillDelegate(COLOR_ROLE, self.tree, min_width=62))
        self.tree.itemChanged.connect(self._on_item_changed)
        self.tree.setAccessibleName("Modules to run")
        self.tree.setAccessibleDescription("Tick the modules to run. Space toggles the current module. Modules "
                                           "above the selected profile's level are disabled.")
        lay.addWidget(self.tree, 1)

        self.count_label = plain_label("", "Muted")
        lay.addWidget(self.count_label)
        self._build()

    # ------------------------------------------------------------------ build --
    def _build(self) -> None:
        self.tree.blockSignals(True)
        self.tree.clear()
        for cat in (Category.RECON, Category.SECURITY):
            mods = [cls for cls in self.registry.values() if cls.category == cat]
            top = QTreeWidgetItem([CATEGORY_TITLES.get(cat, cat.title()), ""])
            top.setFlags(Qt.ItemIsEnabled | Qt.ItemIsUserCheckable)
            f = top.font(0)
            f.setBold(True)
            top.setFont(0, f)
            top.setCheckState(0, Qt.Checked)
            self.tree.addTopLevelItem(top)
            self._categories[cat] = top
            for cls in sorted(mods, key=lambda c: (c.order, c.name)):
                level = Intrusiveness(int(cls.level))
                it = QTreeWidgetItem([cls.label or cls.name, LEVEL_LABELS[level]])
                it.setData(0, NAME_ROLE, cls.name)
                it.setData(0, LEVEL_ROLE, int(level))
                it.setData(1, COLOR_ROLE, LEVEL_COLORS[level])
                it.setFlags(Qt.ItemIsEnabled | Qt.ItemIsUserCheckable | Qt.ItemIsSelectable)
                it.setCheckState(0, Qt.Checked)
                tip = (f"<b>{html.escape(cls.label or cls.name)}</b> "
                       f"<span>({html.escape(cls.name)})</span><br>"
                       f"{html.escape(cls.description or 'No description.')}<br><br>"
                       f"Intrusiveness: <b>{LEVEL_LABELS[level]}</b>")
                if cls.third_party:
                    tip += "<br><i>Uses a third-party service (target info is sent to an external API).</i>"
                it.setToolTip(0, tip)
                it.setToolTip(1, tip)
                top.addChild(it)
                self._items[cls.name] = it
            top.setHidden(not mods)
        self.tree.expandAll()
        self.tree.blockSignals(False)
        self.set_max_level(self.max_level)

    # ------------------------------------------------------------------- api --
    def set_max_level(self, level: Intrusiveness) -> None:
        """Grey out & uncheck modules above `level`; re-check newly allowed ones."""
        self.max_level = Intrusiveness(int(level))
        self.tree.blockSignals(True)
        for it in self._items.values():
            allowed = it.data(0, LEVEL_ROLE) <= self.max_level
            was_disabled = not (it.flags() & Qt.ItemIsEnabled)
            if allowed:
                it.setFlags(it.flags() | Qt.ItemIsEnabled)
                if was_disabled:
                    it.setCheckState(0, Qt.Checked)
            else:
                it.setCheckState(0, Qt.Unchecked)
                it.setFlags(it.flags() & ~Qt.ItemIsEnabled)
        self.tree.blockSignals(False)
        self._refresh_parents()
        self._emit()

    def selected(self) -> list[str]:
        return [n for n, it in self._items.items()
                if it.checkState(0) == Qt.Checked and (it.flags() & Qt.ItemIsEnabled)]

    def is_enabled(self, name: str) -> bool:
        it = self._items.get(name)
        return bool(it and it.flags() & Qt.ItemIsEnabled)

    def set_selected(self, names) -> None:
        names = set(names)
        self.tree.blockSignals(True)
        for n, it in self._items.items():
            if it.flags() & Qt.ItemIsEnabled:
                it.setCheckState(0, Qt.Checked if n in names else Qt.Unchecked)
        self.tree.blockSignals(False)
        self._refresh_parents()
        self._emit()

    def set_all(self, checked: bool) -> None:
        self.tree.blockSignals(True)
        for it in self._items.values():
            if (it.flags() & Qt.ItemIsEnabled) and not it.isHidden():
                it.setCheckState(0, Qt.Checked if checked else Qt.Unchecked)
        self.tree.blockSignals(False)
        self._refresh_parents()
        self._emit()

    def item(self, name: str) -> QTreeWidgetItem | None:
        return self._items.get(name)

    def apply_filter(self, text: str) -> None:
        q = text.strip().lower()
        for cat, top in self._categories.items():
            visible = 0
            for i in range(top.childCount()):
                it = top.child(i)
                cls = self.registry[it.data(0, NAME_ROLE)]
                hay = f"{cls.name} {cls.label} {cls.description}".lower()
                hide = bool(q) and q not in hay
                it.setHidden(hide)
                visible += not hide
            top.setHidden(visible == 0)

    # ---------------------------------------------------------------- internals --
    def _refresh_parents(self) -> None:
        self.tree.blockSignals(True)
        for top in self._categories.values():
            states = [top.child(i).checkState(0) for i in range(top.childCount())
                      if top.child(i).flags() & Qt.ItemIsEnabled]
            if not states or all(s == Qt.Unchecked for s in states):
                top.setCheckState(0, Qt.Unchecked)
            elif all(s == Qt.Checked for s in states):
                top.setCheckState(0, Qt.Checked)
            else:
                top.setCheckState(0, Qt.PartiallyChecked)
        self.tree.blockSignals(False)

    def _on_item_changed(self, item: QTreeWidgetItem, column: int) -> None:
        if column != 0:
            return
        if item.parent() is None and item.checkState(0) != Qt.PartiallyChecked:
            # Category toggled: apply to enabled children only (disabled stay unchecked).
            state = item.checkState(0)
            self.tree.blockSignals(True)
            for i in range(item.childCount()):
                ch = item.child(i)
                ch.setCheckState(0, state if ch.flags() & Qt.ItemIsEnabled else Qt.Unchecked)
            self.tree.blockSignals(False)
        self._refresh_parents()
        self._emit()

    def _emit(self) -> None:
        sel = len(self.selected())
        self.count_label.setText(f"{sel} of {len(self._items)} modules selected")
        self.selection_changed.emit()

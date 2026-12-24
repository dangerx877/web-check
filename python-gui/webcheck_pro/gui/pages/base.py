"""Shared page building blocks: page base class, state chips, permission gating, viz factory."""

from __future__ import annotations

import html
from typing import Any, Iterable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QLayout, QPushButton, QSizePolicy, QTextBrowser,
                               QVBoxLayout, QWidget)

from ..tables import STATE_COLORS

esc = html.escape


def plain(text: str = "", obj: str | None = None, wrap: bool = False) -> QLabel:
    lab = QLabel()
    lab.setTextFormat(Qt.PlainText)
    lab.setText(text)
    lab.setWordWrap(wrap)
    if obj:
        lab.setObjectName(obj)
    return lab


def gate(ctx: Any, perm: str, *widgets: QWidget) -> bool:
    """Disable ``widgets`` with an explanatory tooltip when the principal lacks ``perm``."""
    ok = ctx.can(perm)
    for w in widgets:
        if not ok:
            w.setEnabled(False)
            w.setToolTip(f"Requires the '{perm}' permission (signed in as {ctx.username}).")
        w.setProperty("required_permission", perm)
    return ok


def make_viz(ctx: Any, parent: QWidget | None = None) -> QWidget:
    from webcheck_pro.viz.qt import VizView
    return VizView(parent, force_fallback=bool(getattr(ctx, "viz_fallback", False)))


def viz_theme(ctx: Any) -> str:
    return "dark" if getattr(ctx, "theme", "dark") == "dark" else "light"


class Chip(QLabel):
    """Small coloured status pill; text is plain."""

    def __init__(self, text: str, state: str = "", tooltip: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setTextFormat(Qt.PlainText)
        self.state = state
        self.setText(text)
        from ..theme import readable
        color = readable(STATE_COLORS.get(state, "#8b949e"), "bg")
        self.setStyleSheet(f"QLabel {{ border: 1px solid {color}; color: {color}; border-radius: 10px;"
                           f" padding: 2px 9px; font-size: 9pt; font-weight: 600; }}")
        if tooltip:
            self.setToolTip(tooltip)


class FlowLayout(QLayout):
    """Wrapping horizontal layout (for chips)."""

    def __init__(self, parent: QWidget | None = None, spacing: int = 6):
        super().__init__(parent)
        self._items: list[Any] = []
        self.setSpacing(spacing)
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item) -> None:  # noqa: N802
        self._items.append(item)

    def count(self) -> int:
        return len(self._items)

    def itemAt(self, i):  # noqa: N802
        return self._items[i] if 0 <= i < len(self._items) else None

    def takeAt(self, i):  # noqa: N802
        return self._items.pop(i) if 0 <= i < len(self._items) else None

    def hasHeightForWidth(self) -> bool:  # noqa: N802
        return True

    def heightForWidth(self, w: int) -> int:  # noqa: N802
        return self._do(0, 0, w, test=True)

    def setGeometry(self, rect) -> None:  # noqa: N802
        super().setGeometry(rect)
        self._do(rect.x(), rect.y(), rect.width(), test=False)

    def sizeHint(self):  # noqa: N802
        return self.minimumSize()

    def minimumSize(self):  # noqa: N802
        from PySide6.QtCore import QSize
        s = QSize()
        for it in self._items:
            s = s.expandedTo(it.minimumSize())
        return s + QSize(0, 4)

    def _do(self, x0: int, y0: int, w: int, test: bool) -> int:
        x, y, line_h = x0, y0, 0
        sp = self.spacing()
        for it in self._items:
            hint = it.sizeHint()
            if x + hint.width() > x0 + w and line_h > 0:
                x, y, line_h = x0, y + line_h + sp, 0
            if not test:
                from PySide6.QtCore import QRect
                it.setGeometry(QRect(x, y, hint.width(), hint.height()))
            x += hint.width() + sp
            line_h = max(line_h, hint.height())
        return y + line_h - y0

    def clear(self) -> None:
        while self._items:
            it = self._items.pop()
            w = it.widget()
            if w is not None:
                w.setParent(None)
                w.deleteLater()


class Page(QWidget):
    key = ""
    title = ""
    subtitle = ""

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.setObjectName("Page")
        self.root = QVBoxLayout(self)
        self.root.setContentsMargins(18, 14, 18, 14)
        self.root.setSpacing(10)
        head = QHBoxLayout()
        box = QVBoxLayout()
        box.setSpacing(0)
        box.addWidget(plain(self.title, "PageTitle"))
        if self.subtitle:
            box.addWidget(plain(self.subtitle, "Muted", wrap=True))
        head.addLayout(box, 1)
        self.header_actions = QHBoxLayout()
        self.header_actions.setSpacing(6)
        head.addLayout(self.header_actions)
        self.root.addLayout(head)
        self._loaded = False

    def add_header_button(self, text: str, slot, tip: str = "", primary: bool = False) -> QPushButton:
        b = QPushButton(text)
        if primary:
            b.setObjectName("PrimaryButton")
        if tip:
            b.setToolTip(tip)
        b.clicked.connect(slot)
        self.header_actions.addWidget(b)
        return b

    def on_show(self, arg: Any = None) -> None:
        """Called whenever the page becomes visible (``arg`` from navigation)."""
        if not self._loaded:
            self._loaded = True
            self.refresh()

    def refresh(self) -> None:  # pragma: no cover - overridden
        pass


class UnavailablePage(Page):
    """Shown when a subsystem package cannot be imported – real error reporting, not a placeholder."""

    def __init__(self, ctx: Any, key: str, title: str, error: BaseException | str, parent: QWidget | None = None):
        self.key, self.title = key, title
        self.subtitle = "This module is not installed or failed to load."
        super().__init__(ctx, parent)
        self.error_text = str(error)
        box = QTextBrowser()
        box.setPlainText(f"Module not installed / not available.\n\n{self.error_text}\n\n"
                         "Install the full requirements (pip install -r requirements.txt) and check "
                         "'general.disabled_plugins' in Settings.")
        self.root.addWidget(box, 1)


def card(title: str, value: str = "", parent: QWidget | None = None) -> tuple[QFrame, QLabel]:
    f = QFrame(parent)
    f.setObjectName("Card")
    lay = QVBoxLayout(f)
    lay.setContentsMargins(14, 10, 14, 10)
    lay.addWidget(plain(title.upper(), "CardTitle"))
    v = plain(value, "CardValue")
    lay.addWidget(v)
    f.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
    return f, v


def kv_html(pairs: Iterable[tuple[str, Any]]) -> str:
    from ..theme import color
    muted = color("muted")     # theme-aware: #8b949e is below 4.5:1 on the light theme's white
    rows = "".join(f"<tr><td style='padding:2px 12px 2px 0;color:{muted}'>{esc(str(k))}</td>"
                   f"<td style='padding:2px 0'>{esc('' if v is None else str(v))}</td></tr>" for k, v in pairs)
    return f"<table>{rows}</table>"

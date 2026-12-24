"""Accessibility helpers: make sure every interactive widget has a name a screen reader can announce.

Qt derives the accessible name of buttons, check boxes and labelled form fields from their text or buddy label,
but a search box with only placeholder text, an icon button or a bare table is announced as just "edit" or
"table". :func:`ensure_names` fills those gaps from the best text available (an explicit name always wins):
the form-layout label, the placeholder text, the tool tip. :func:`missing_names` is the audit used by tests.
"""

from __future__ import annotations

import re

from PySide6.QtGui import QAccessible
from PySide6.QtWidgets import (QAbstractButton, QAbstractItemView, QAbstractSlider, QAbstractSpinBox, QBoxLayout,
                               QComboBox, QDoubleSpinBox, QFormLayout, QLabel, QLineEdit, QPlainTextEdit,
                               QProgressBar, QSpinBox, QStackedWidget, QTabBar, QTabWidget, QTextBrowser,
                               QTextEdit, QWidget)

INTERACTIVE = (QAbstractButton, QLineEdit, QComboBox, QAbstractSpinBox, QAbstractItemView, QPlainTextEdit,
               QTextEdit, QAbstractSlider, QProgressBar, QTabBar)

_TAG_RE = re.compile(r"<[^>]{0,500}>")


def _plain(text: str) -> str:
    text = _TAG_RE.sub(" ", text or "")
    return " ".join(text.split())[:200]


def accessible_name(w: QWidget) -> str:
    """The name assistive technology would announce for ``w``."""
    if w.accessibleName():
        return w.accessibleName()
    iface = QAccessible.queryAccessibleInterface(w)
    return (iface.text(QAccessible.Name) if iface is not None and iface.isValid() else "") or ""


def _is_internal(w: QWidget) -> bool:
    """Sub-widgets Qt manages itself (the line edit inside a combo/spin box, header views, scroll bars …)."""
    p = w.parentWidget()
    if p is None:
        return False
    if isinstance(p, (QComboBox, QAbstractSpinBox, QLineEdit)):   # incl. the line edit's clear button
        return True
    if p.parentWidget() is not None and isinstance(p.parentWidget(), QComboBox):
        return True       # a combo box's popup list
    name = type(w).__name__
    if name in ("QHeaderView", "QTableCornerButton", "QLineEditIconButton", "QToolBarExtension",
                "QDockWidgetTitleButton", "QScrollBar"):
        return True
    from PySide6.QtWidgets import QHeaderView, QScrollBar, QTabWidget
    if isinstance(w, (QHeaderView, QScrollBar)):
        return True
    if isinstance(w, QAbstractButton) and isinstance(p, QAbstractItemView):
        return True       # the table's corner ("select all") button: older PySide6 exposes it as plain
        #                   QAbstractButton; cell widgets live on the viewport, never directly on the view
    if isinstance(w, QTabBar) and isinstance(p, QTabWidget):
        return True       # tabs are announced by their own titles
    return bool(w.objectName().startswith("qt_"))


def _form_label(w: QWidget) -> str:
    """The QFormLayout label of ``w`` (searching the layouts of up to three ancestors)."""
    p, depth = w.parentWidget(), 0
    while p is not None and depth < 3:
        lay = p.layout()
        if lay is not None:
            forms = ([lay] if isinstance(lay, QFormLayout) else []) + lay.findChildren(QFormLayout)
            for form in forms:
                lab = form.labelForField(w)
                if isinstance(lab, QLabel) and lab.text():
                    return _plain(lab.text()).rstrip(":")
        p, depth = p.parentWidget(), depth + 1
    return ""


def _preceding_label(w: QWidget) -> str:
    """Text of a QLabel placed directly before ``w`` in the same box layout ("Asset [combo]")."""
    p = w.parentWidget()
    lay = p.layout() if p is not None else None
    if lay is None:
        return ""
    for box in [lay, *lay.findChildren(QBoxLayout)]:
        idx = box.indexOf(w)
        if idx > 0:
            prev = box.itemAt(idx - 1).widget()
            if isinstance(prev, QLabel) and prev.text() and len(prev.text()) < 60:
                return _plain(prev.text()).rstrip(":")
    return ""


def _tab_title(w: QWidget) -> str:
    """Title of the tab page that contains ``w``."""
    child, p = w, w.parentWidget()
    while p is not None:
        if isinstance(p, QStackedWidget) and isinstance(p.parentWidget(), QTabWidget):
            tabs = p.parentWidget()
            i = tabs.indexOf(child)
            if i >= 0 and tabs.tabText(i):
                return tabs.tabText(i).replace("&&", "&").replace("&", "")
        child, p = p, p.parentWidget()
    return ""


_GENERIC = ((QProgressBar, "Progress"), (QTextBrowser, "Details"), (QPlainTextEdit, "Text"),
            (QAbstractItemView, "List"))


def _candidate(w: QWidget) -> str:
    texts = [_form_label(w),
             w.placeholderText() if isinstance(w, (QLineEdit, QPlainTextEdit, QTextEdit)) else "",
             _plain(w.toolTip()),
             _plain(w.prefix()).strip(" ≥≤<>=:") if isinstance(w, (QSpinBox, QDoubleSpinBox)) else "",
             _preceding_label(w)]
    for text in texts:
        if text:
            return text
    title = _tab_title(w)
    kind = next((name for cls, name in _GENERIC if isinstance(w, cls)), "")
    if title and kind:
        return f"{title} {kind.lower()}"
    return title or kind


def interactive_widgets(root: QWidget) -> list[QWidget]:
    out = [w for w in root.findChildren(QWidget) if isinstance(w, INTERACTIVE) and not _is_internal(w)]
    if isinstance(root, INTERACTIVE):
        out.insert(0, root)
    return out


def ensure_names(root: QWidget) -> int:
    """Give unnamed interactive descendants of ``root`` an accessible name. Returns how many were named."""
    named = 0
    for w in interactive_widgets(root):
        if accessible_name(w):
            continue
        text = _candidate(w)
        if text:
            w.setAccessibleName(text)
            named += 1
    return named


def missing_names(root: QWidget) -> list[str]:
    """Describe the interactive widgets under ``root`` that a screen reader could not name."""
    out = []
    for w in interactive_widgets(root):
        if isinstance(w, QComboBox) and w.count() and not w.isEditable():
            continue          # announces its current item
        if not accessible_name(w).strip():
            parent = w.parentWidget()
            out.append(f"{type(w).__name__}(objectName={w.objectName()!r}, parent={type(parent).__name__ if parent else None})")
    return out

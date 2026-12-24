"""Shared widget helpers: plain-text labels, status icons, pill painting."""

from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QRect, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import QLabel, QStyle, QStyledItemDelegate, QStyleOptionViewItem

from ..theme import STATUS_COLORS, pill_background


def plain_label(text: str = "", obj_name: str | None = None, wrap: bool = False) -> QLabel:
    """A QLabel that NEVER interprets its text as rich text (safe for untrusted data)."""
    lbl = QLabel()
    lbl.setTextFormat(Qt.PlainText)
    lbl.setText(text)
    lbl.setWordWrap(wrap)
    if obj_name:
        lbl.setObjectName(obj_name)
    return lbl


@lru_cache(maxsize=32)
def dot_icon(hex_color: str, size: int = 12, ring: bool = False) -> QIcon:
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    c = QColor(hex_color)
    if ring:
        pen = p.pen()
        pen.setColor(c)
        pen.setWidthF(2.0)
        p.setPen(pen)
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(QRectF(1.5, 1.5, size - 3, size - 3))
    else:
        p.setPen(Qt.NoPen)
        p.setBrush(c)
        p.drawEllipse(QRectF(1, 1, size - 2, size - 2))
    p.end()
    return QIcon(pm)


def status_icon(status: str) -> QIcon:
    return dot_icon(STATUS_COLORS.get(status, "#6e7781"), 12, ring=(status in ("running", "pending")))


def paint_pill(painter: QPainter, rect: QRect, text: str, bg: str, fg: str = "#ffffff",
               align_left: bool = True, min_width: int = 0) -> None:
    painter.save()
    painter.setRenderHint(QPainter.Antialiasing)
    f = QFont(painter.font())
    f.setPointSizeF(max(7.0, f.pointSizeF() * 0.85))
    f.setBold(True)
    painter.setFont(f)
    fm = painter.fontMetrics()
    w = max(min_width, fm.horizontalAdvance(text) + 16)
    h = min(rect.height() - 6, fm.height() + 6)
    x = rect.x() + 6 if align_left else rect.x() + (rect.width() - w) // 2
    y = rect.y() + (rect.height() - h) // 2
    r = QRectF(x, y, w, h)
    col = QColor(pill_background(bg, fg))   # WCAG AA: white label text needs >= 4.5:1
    painter.setPen(Qt.NoPen)
    painter.setBrush(col)
    painter.drawRoundedRect(r, h / 2, h / 2)
    painter.setPen(QColor(fg))
    painter.drawText(r, Qt.AlignCenter, text)
    painter.restore()


class PillDelegate(QStyledItemDelegate):
    """Paints the cell as a coloured pill. Text = DisplayRole, colour = role ``color_role``."""

    def __init__(self, color_role: int, parent=None, min_width: int = 64):
        super().__init__(parent)
        self.color_role = color_role
        self.min_width = min_width

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        text = opt.text
        opt.text = ""
        style = opt.widget.style() if opt.widget else None
        if style:
            style.drawControl(QStyle.CE_ItemViewItem, opt, painter, opt.widget)
        color = index.data(self.color_role)
        if text and color:
            paint_pill(painter, option.rect, text, str(color), min_width=self.min_width)

    def sizeHint(self, option, index):
        s = super().sizeHint(option, index)
        s.setWidth(max(s.width(), self.min_width + 16))
        return s

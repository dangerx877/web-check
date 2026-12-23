"""Detailed error dialog: message, expandable details (traceback), copy button. Errors are also logged."""

from __future__ import annotations

import logging
import traceback
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton,
                               QStyle, QVBoxLayout, QWidget)

log = logging.getLogger("webcheck_pro.gui")

#: The most recent error dialogs (newest last) – used by tests and the "copy last error" action.
RECENT: list["ErrorDialog"] = []


def describe(error: Any) -> tuple[str, str]:
    """(message, details) for an exception, a :class:`~.tasks.TaskError` or a string."""
    from .tasks import TaskError
    if isinstance(error, TaskError):
        return _friendly(error.exc), error.details
    if isinstance(error, BaseException):
        return _friendly(error), "".join(traceback.format_exception(type(error), error, error.__traceback__))
    return str(error), ""


def _friendly(e: BaseException) -> str:
    msg = str(e) or type(e).__name__
    name = type(e).__name__
    if name == "PermissionDenied":
        return f"Permission denied: {msg}"
    if name in ("ConnectorNotReady",):
        return f"Source not ready: {msg}"
    return msg if name in ("ValueError", "VulnIntelError", "ResearchInputError", "AINotConfigured") else f"{name}: {msg}"


class ErrorDialog(QDialog):
    def __init__(self, title: str, message: str, details: str = "", parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle(title or "Error")
        self.setMinimumWidth(520)
        self.message = message
        self.details_text = details
        lay = QVBoxLayout(self)
        row = QHBoxLayout()
        icon = QLabel()
        icon.setPixmap(self.style().standardIcon(QStyle.SP_MessageBoxCritical).pixmap(40, 40))
        row.addWidget(icon)
        self.msg_label = QLabel()
        self.msg_label.setTextFormat(Qt.PlainText)
        self.msg_label.setText(message)
        self.msg_label.setWordWrap(True)
        row.addWidget(self.msg_label, 1)
        lay.addLayout(row)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setObjectName("Console")
        self.details.setPlainText(details or "(no further details)")
        self.details.setVisible(False)
        self.details.setMinimumHeight(200)
        lay.addWidget(self.details, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        self.toggle = QPushButton("Show details")
        self.toggle.setCheckable(True)
        self.toggle.toggled.connect(self._toggle)
        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setToolTip("Copy message and details to the clipboard")
        self.copy_btn.clicked.connect(self.copy)
        buttons.addButton(self.toggle, QDialogButtonBox.ActionRole)
        buttons.addButton(self.copy_btn, QDialogButtonBox.ActionRole)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        lay.addWidget(buttons)

    def _toggle(self, on: bool) -> None:
        self.details.setVisible(on)
        self.toggle.setText("Hide details" if on else "Show details")
        self.adjustSize()

    def full_text(self) -> str:
        return f"{self.windowTitle()}\n{self.message}\n\n{self.details_text}".strip()

    def copy(self) -> None:
        QGuiApplication.clipboard().setText(self.full_text())


def show_error(parent: QWidget | None, title: str, error: Any, details: str | None = None) -> ErrorDialog:
    """Log the error and show a non-blocking (window-modal) detailed error dialog."""
    message, auto_details = describe(error)
    details = details if details is not None else auto_details
    log.error("%s: %s\n%s", title, message, details)
    dlg = ErrorDialog(title, message, details, parent)
    RECENT.append(dlg)
    del RECENT[:-20]
    dlg.open()
    return dlg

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


def _chain(e: BaseException) -> list[BaseException]:
    out, seen = [], set()
    while e is not None and id(e) not in seen and len(out) < 8:
        out.append(e)
        seen.add(id(e))
        e = e.__cause__ or e.__context__
    return out


def suggest_fix(error: Any) -> str:
    """A short, actionable "how to fix" hint for common failures ("" when there is nothing useful to say).
    Looks at the whole exception chain (``raise X from Y``) by class name so optional packages need not be
    importable here."""
    from .tasks import TaskError
    if isinstance(error, TaskError):
        error = error.exc
    if not isinstance(error, BaseException):
        return ""
    for e in _chain(error):
        name, msg = type(e).__name__, str(e).lower()
        mro = {c.__name__ for c in type(e).__mro__}
        if name == "PermissionDenied":
            return "Ask an administrator to grant your role this permission (Admin › Users and roles)."
        if name == "AINotConfigured":
            return "Configure a model provider in Settings › Configuration › ai (a local model works offline)."
        if name == "ConnectorNotReady":
            return ("Enter the source's credentials and approve it in Settings › Connectors & credentials, "
                    "or disable it.")
        if name == "ServiceUnavailable":
            return ("Install the full requirements (pip install -r requirements.txt) and check "
                    "general.disabled_plugins in Settings › Configuration.")
        if "SSLError" in mro or "SSLCertVerificationError" in mro or "certificate verify failed" in msg:
            return ("The TLS certificate could not be verified. Check the system clock, and if a corporate proxy "
                    "intercepts TLS, add its CA certificate to the system trust store.")
        if name == "HTTPStatusError":
            code = getattr(getattr(e, "response", None), "status_code", 0)
            if code in (401, 403):
                return "The service rejected the request: check the API key / credentials in Settings."
            if code == 429:
                return "The service is rate-limiting requests. Wait a few minutes, then retry."
            if code >= 500:
                return "The remote service has a problem right now. Retry later."
        if "TimeoutException" in mro or isinstance(e, TimeoutError):
            return ("The server did not answer in time. Check the network, retry later, or raise the timeout "
                    "in Settings.")
        if mro & {"ConnectError", "ConnectionError", "gaierror", "ProxyError", "NetworkError"}:
            return ("Could not connect. Check the network connection, the host name and the proxy settings "
                    "(Settings › Configuration › http).")
        if name == "OperationalError" and ("locked" in msg or "busy" in msg):
            return ("The database is busy. Close other WebCheck Pro windows or workers using the same data "
                    "directory, then retry.")
        if isinstance(e, PermissionError):
            where = f" ({e.filename})" if getattr(e, "filename", None) else ""
            return f"The file or folder{where} is not accessible for your user. Choose another location or fix its permissions."
        if isinstance(e, FileNotFoundError):
            where = f" {e.filename}" if getattr(e, "filename", None) else ""
            return f"The file{where} does not exist (moved or deleted?). Choose it again."
        if isinstance(e, IsADirectoryError):
            return "A folder was selected where a file is needed. Choose a file."
        if isinstance(e, OSError) and getattr(e, "errno", None) == 28:
            return "The disk is full. Free some space and retry."
        if isinstance(e, UnicodeDecodeError) or name == "JSONDecodeError":
            return "The file is not valid UTF-8 / JSON. Check that you selected the right file and format."
        if isinstance(e, MemoryError):
            return "Not enough memory for this operation. Narrow it down (fewer rows, smaller file) and retry."
    return ""


def _friendly(e: BaseException) -> str:
    msg = str(e) or type(e).__name__
    name = type(e).__name__
    if name == "PermissionDenied":
        return f"Permission denied: {msg}"
    if name in ("ConnectorNotReady",):
        return f"Source not ready: {msg}"
    return msg if name in ("ValueError", "VulnIntelError", "ResearchInputError", "AINotConfigured") else f"{name}: {msg}"


class ErrorDialog(QDialog):
    def __init__(self, title: str, message: str, details: str = "", parent: QWidget | None = None,
                 fix: str = ""):
        super().__init__(parent)
        self.setWindowTitle(title or "Error")
        self.setMinimumWidth(520)
        self.message = message
        self.details_text = details
        self.fix = fix
        lay = QVBoxLayout(self)
        row = QHBoxLayout()
        icon = QLabel()
        icon.setPixmap(self.style().standardIcon(QStyle.SP_MessageBoxCritical).pixmap(40, 40))
        row.addWidget(icon)
        self.msg_label = QLabel()
        self.msg_label.setTextFormat(Qt.PlainText)
        self.msg_label.setText(message)
        self.msg_label.setWordWrap(True)
        self.msg_label.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
        self.msg_label.setAccessibleName("Error message")
        col = QVBoxLayout()
        col.addWidget(self.msg_label)
        self.fix_label = QLabel()
        self.fix_label.setTextFormat(Qt.PlainText)
        self.fix_label.setWordWrap(True)
        self.fix_label.setObjectName("Banner")
        self.fix_label.setText(f"How to fix: {fix}" if fix else "")
        self.fix_label.setVisible(bool(fix))
        self.fix_label.setAccessibleName("How to fix")
        col.addWidget(self.fix_label)
        row.addLayout(col, 1)
        lay.addLayout(row)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setObjectName("Console")
        self.details.setPlainText(details or "(no further details)")
        self.details.setVisible(False)
        self.details.setMinimumHeight(200)
        self.details.setAccessibleName("Technical details")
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
        fix = f"\nHow to fix: {self.fix}" if self.fix else ""
        return f"{self.windowTitle()}\n{self.message}{fix}\n\n{self.details_text}".strip()

    def copy(self) -> None:
        QGuiApplication.clipboard().setText(self.full_text())


def show_error(parent: QWidget | None, title: str, error: Any, details: str | None = None) -> ErrorDialog:
    """Log the error and show a non-blocking (window-modal) detailed error dialog."""
    message, auto_details = describe(error)
    details = details if details is not None else auto_details
    log.error("%s: %s\n%s", title, message, details)
    dlg = ErrorDialog(title, message, details, parent, fix=suggest_fix(error))
    RECENT.append(dlg)
    del RECENT[:-20]
    dlg.open()
    return dlg

"""Sign-in: multi-user mode (accounts exist) asks for username / password / TOTP; single-user local mode
offers to create an administrator on first run or continue as the local desktop user."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QFormLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout,
                               QWidget)

from .tasks import run_task

REASONS = {"invalid_credentials": "Unknown user or wrong password.", "locked": "Account temporarily locked after "
           "too many failed sign-ins.", "disabled": "This account is disabled.",
           "mfa_required": "Enter the 6-digit code from your authenticator app (or a recovery code).",
           "mfa_invalid": "The authentication code is not valid."}


class LoginDialog(QDialog):
    def __init__(self, platform: Any, parent: QWidget | None = None):
        super().__init__(parent)
        self.platform = platform
        self.principal = None
        self.setWindowTitle("Sign in – WebCheck Pro")
        self.setMinimumWidth(380)
        lay = QVBoxLayout(self)
        title = QLabel("Sign in")
        title.setObjectName("LoginTitle")
        lay.addWidget(title)
        form = QFormLayout()
        self.username = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.totp = QLineEdit()
        self.totp.setPlaceholderText("only if two-factor authentication is enabled")
        self.totp.setMaxLength(32)
        form.addRow("Username", self.username)
        form.addRow("Password", self.password)
        form.addRow("Authenticator code", self.totp)
        lay.addLayout(form)
        self.message = QLabel("")
        self.message.setTextFormat(Qt.PlainText)
        self.message.setWordWrap(True)
        self.message.setObjectName("Banner")
        self.message.hide()
        lay.addWidget(self.message)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.buttons.button(QDialogButtonBox.Ok).setText("Sign in")
        self.buttons.accepted.connect(self.attempt)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)
        self._busy = False

    def show_message(self, text: str) -> None:
        self.message.setText(text)
        self.message.show()

    def attempt(self) -> None:
        if self._busy:
            return
        user, pw, code = self.username.text().strip(), self.password.text(), self.totp.text().strip()
        if not user or not pw:
            self.show_message("Enter username and password.")
            return
        totp = code if code.isdigit() and len(code) <= 8 else None
        recovery = code if code and totp is None else None
        sec = self.platform.security
        self._busy = True
        self.buttons.setEnabled(False)

        def work() -> Any:
            return sec.authenticate(user, pw, totp=totp, recovery_code=recovery, source="desktop")

        def done(principal: Any) -> None:
            self._busy = False
            self.buttons.setEnabled(True)
            self.principal = principal
            self.accept()

        def failed(err: Any) -> None:
            self._busy = False
            self.buttons.setEnabled(True)
            reason = getattr(err.exc, "reason", "")
            self.show_message(REASONS.get(reason, str(err)))
            if reason in ("mfa_required", "mfa_invalid"):
                self.totp.setFocus()
                self.totp.selectAll()
            else:
                self.password.clear()
                self.password.setFocus()

        run_task(self, work, done, failed)


class FirstRunDialog(QDialog):
    """No accounts yet: create an administrator (enables multi-user sign-in) or stay in local mode."""

    def __init__(self, platform: Any, parent: QWidget | None = None):
        super().__init__(parent)
        self.platform = platform
        self.principal = None
        self.setWindowTitle("Welcome to WebCheck Pro")
        self.setMinimumWidth(440)
        lay = QVBoxLayout(self)
        t = QLabel("Welcome")
        t.setObjectName("LoginTitle")
        lay.addWidget(t)
        info = QLabel("Create an administrator account to enable sign-in, roles and two-factor authentication "
                      "(recommended when several people use this installation or the REST API is enabled). "
                      "You can also continue as the local single user.")
        info.setWordWrap(True)
        lay.addWidget(info)
        form = QFormLayout()
        self.username = QLineEdit("admin")
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.password2 = QLineEdit()
        self.password2.setEchoMode(QLineEdit.Password)
        form.addRow("Admin username", self.username)
        form.addRow("Password", self.password)
        form.addRow("Repeat password", self.password2)
        lay.addLayout(form)
        self.message = QLabel("")
        self.message.setTextFormat(Qt.PlainText)
        self.message.setWordWrap(True)
        self.message.setObjectName("Banner")
        self.message.hide()
        lay.addWidget(self.message)
        bb = QDialogButtonBox()
        self.create_btn = QPushButton("Create administrator")
        self.create_btn.setObjectName("PrimaryButton")
        self.local_btn = QPushButton("Continue in single-user mode")
        bb.addButton(self.create_btn, QDialogButtonBox.AcceptRole)
        bb.addButton(self.local_btn, QDialogButtonBox.RejectRole)
        self.create_btn.clicked.connect(self.create_admin)
        self.local_btn.clicked.connect(self.use_local)
        lay.addWidget(bb)

    def create_admin(self) -> None:
        if getattr(self, "_busy", False):
            return
        if not self.username.text().strip():
            self._show("Enter a user name for the administrator.")
            self.username.setFocus()
            return
        if self.password.text() != self.password2.text():
            self._show("Passwords do not match.")
            self.password2.setFocus()
            self.password2.selectAll()
            return
        sec = self.platform.security
        user, pw = self.username.text().strip(), self.password.text()
        self._busy = True
        self.create_btn.setEnabled(False)
        self.local_btn.setEnabled(False)
        self._show("Creating the administrator account…")

        def work() -> Any:      # password hashing is deliberately slow: keep it off the UI thread
            sec.create_user(user, pw, ["admin"], actor="first-run")
            return sec.authenticate(user, pw, source="desktop")

        def done(principal: Any) -> None:
            self._busy = False
            self.principal = principal
            self.accept()

        def failed(err: Any) -> None:  # policy violations are shown to the user
            self._busy = False
            self.create_btn.setEnabled(True)
            self.local_btn.setEnabled(True)
            self._show(str(getattr(err, "exc", err)))
            self.password.setFocus()

        run_task(self, work, done, failed)

    def _show(self, text: str) -> None:
        self.message.setText(text)
        self.message.show()

    def use_local(self) -> None:
        self.principal = self.platform.security.local_principal()
        self.accept()


def sign_in(platform: Any, prefs: Any, parent: QWidget | None = None) -> Any | None:
    """Return the Principal for this session, or ``None`` if the user cancelled the sign-in."""
    sec = platform.security
    if sec.has_users():
        dlg = LoginDialog(platform, parent)
        return dlg.principal if dlg.exec() == QDialog.Accepted else None
    if not prefs.get("first_run_done"):
        dlg = FirstRunDialog(platform, parent)
        dlg.exec()
        prefs.set("first_run_done", True)
        return dlg.principal or sec.local_principal()
    return sec.local_principal()

"""Administration: users / roles / MFA enrolment (QR code), API tokens, audit log viewer + hash-chain
verification, backups (create / verify / restore with confirmation), privacy (retention, consent,
data-subject requests)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QFileDialog, QFormLayout,
                               QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem,
                               QMessageBox, QPushButton, QTabWidget, QVBoxLayout, QWidget)

from ..tables import Column, DataTable
from .base import Page, gate, plain


def qr_pixmap(data: str, box: int = 6) -> QPixmap:
    """Render ``data`` as a QR code: the matrix comes from the ``qrcode`` library and is painted with
    QPainter, so no imaging library (Pillow / PyPNG) is needed on any platform."""
    import qrcode
    from PySide6.QtGui import QColor, QPainter
    qr = qrcode.QRCode(border=2, box_size=box)
    qr.add_data(data)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    n = len(matrix)
    pm = QPixmap(n * box, n * box)
    pm.fill(QColor("white"))
    p = QPainter(pm)
    p.setPen(Qt.NoPen)
    p.setBrush(QColor("black"))
    for y, row in enumerate(matrix):
        for x, on in enumerate(row):
            if on:
                p.drawRect(x * box, y * box, box, box)
    p.end()
    return pm


class MfaDialog(QDialog):
    """Shows the TOTP QR code + secret, asks for a code and confirms the enrolment."""

    def __init__(self, ctx: Any, username: str, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx, self.username = ctx, username
        self.recovery_codes: list[str] = []
        self.setWindowTitle(f"Enable two-factor authentication – {username}")
        enrol = ctx.platform.security.begin_mfa_enrolment(username, actor=ctx.username)
        self.enrolment = enrol
        lay = QVBoxLayout(self)
        lay.addWidget(plain("Scan this QR code with an authenticator app (TOTP), then enter the 6-digit code.",
                            wrap=True))
        self.qr = QLabel()
        self.qr.setAlignment(Qt.AlignCenter)
        self.qr.setPixmap(qr_pixmap(enrol.provisioning_uri))
        self.qr.setStyleSheet("background: white; padding: 8px; border-radius: 6px;")
        lay.addWidget(self.qr)
        secret = QLineEdit(enrol.secret)
        secret.setReadOnly(True)
        secret.setToolTip("Manual entry key")
        lay.addWidget(secret)
        self.code = QLineEdit()
        self.code.setPlaceholderText("123456")
        self.code.setMaxLength(8)
        lay.addWidget(self.code)
        self.result = plain("", wrap=True)
        lay.addWidget(self.result)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.confirm)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def confirm(self) -> None:
        try:
            self.recovery_codes = self.ctx.platform.security.confirm_mfa(self.username, self.code.text().strip(),
                                                                         actor=self.ctx.username)
        except Exception as e:  # noqa: BLE001
            self.result.setText(f"Code not accepted: {e}")
            return
        QMessageBox.information(self, "Recovery codes", "Store these one-time recovery codes safely:\n\n"
                                + "\n".join(self.recovery_codes))
        self.accept()


class UserDialog(QDialog):
    def __init__(self, roles: list[str], parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Add user")
        form = QFormLayout(self)
        self.username = QLineEdit()
        self.display = QLineEdit()
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.roles = QListWidget()
        for r in roles:
            it = QListWidgetItem(r)
            it.setFlags(it.flags() | Qt.ItemIsUserCheckable)
            it.setCheckState(Qt.Checked if r == "viewer" else Qt.Unchecked)
            self.roles.addItem(it)
        self.roles.setMaximumHeight(110)
        form.addRow("Username", self.username)
        form.addRow("Display name", self.display)
        form.addRow("Password", self.password)
        form.addRow("Roles", self.roles)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        form.addRow(bb)

    def checked_roles(self) -> list[str]:
        return [self.roles.item(i).text() for i in range(self.roles.count())
                if self.roles.item(i).checkState() == Qt.Checked]


class AdminPage(Page):
    key = "admin"
    title = "Administration"
    subtitle = "Users, MFA, API tokens, audit log, backups and privacy."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.sec = ctx.platform.security
        self.add_header_button("Refresh", self.refresh)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_users(), "Users && MFA")
        self.tabs.addTab(self._build_tokens(), "API tokens")
        self.tabs.addTab(self._build_audit(), "Audit log")
        self.tabs.addTab(self._build_backups(), "Backups")
        self.tabs.addTab(self._build_privacy(), "Privacy")
        self.root.addWidget(self.tabs, 1)

    # ================================================================== users
    def _build_users(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.add_user_btn = QPushButton("Add user…")
        self.add_user_btn.clicked.connect(self.add_user)
        self.roles_btn = QPushButton("Set roles…")
        self.roles_btn.clicked.connect(self.set_roles)
        self.active_btn = QPushButton("Enable / disable")
        self.active_btn.clicked.connect(self.toggle_active)
        self.unlock_btn = QPushButton("Unlock")
        self.unlock_btn.clicked.connect(lambda: self._user_action(lambda u: self.sec.unlock(u, actor=self.ctx.username)))
        self.passwd_btn = QPushButton("Reset password…")
        self.passwd_btn.clicked.connect(self.reset_password)
        self.mfa_btn = QPushButton("Enrol MFA…")
        self.mfa_btn.clicked.connect(self.enrol_mfa)
        self.mfa_off_btn = QPushButton("Disable MFA")
        self.mfa_off_btn.clicked.connect(lambda: self._user_action(
            lambda u: self.sec.disable_mfa(u, actor=self.ctx.username), confirm="Disable MFA for {u}?"))
        for b in (self.add_user_btn, self.roles_btn, self.active_btn, self.unlock_btn, self.passwd_btn, self.mfa_btn,
                  self.mfa_off_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        gate(self.ctx, "users:manage", self.add_user_btn, self.roles_btn, self.active_btn, self.unlock_btn,
             self.passwd_btn, self.mfa_btn, self.mfa_off_btn)
        lay.addLayout(bar)
        self.users = DataTable([Column("username", "User", width=120), Column("display_name", "Name", width=160),
                                Column("roles", "Roles", width=160), Column("is_active", "Active", width=60),
                                Column("mfa_enabled", "MFA", width=50), Column("failed_logins", "Failed", width=60),
                                Column("locked_until", "Locked until", width=140),
                                Column("last_login_at", "Last login")], title="Users", export_name="users")
        lay.addWidget(self.users, 1)
        lay.addWidget(plain("Roles", "SectionTitle"))
        self.roles_table = DataTable([Column("name", "Role", width=120), Column("description", "Description", width=260),
                                      Column("permissions", "Permissions")], title="Roles", export_name="roles")
        self.roles_table.setMaximumHeight(200)
        lay.addWidget(self.roles_table)
        return w

    def load_users(self) -> None:
        sec = self.sec

        def load() -> tuple:
            users = [{"username": u.username, "display_name": u.display_name, "roles": roles, "is_active": u.is_active,
                      "mfa_enabled": u.mfa_enabled, "failed_logins": u.failed_logins, "locked_until": u.locked_until,
                      "last_login_at": u.last_login_at, "id": u.id} for u, roles in sec.list_users()]
            roles = [{"name": r.name, "description": getattr(r, "description", ""),
                      "permissions": list(getattr(r, "permissions", []) or [])} for r in sec.list_roles()]
            return users, roles

        def done(res: tuple) -> None:
            self.users.set_rows(res[0])
            self.roles_table.set_rows(res[1])

        self.ctx.run(self, load, done, title="Could not load users")

    def _selected_user(self) -> str | None:
        r = self.users.selected_row()
        return r["username"] if r else None

    def _user_action(self, fn, confirm: str = "") -> None:
        u = self._selected_user()
        if not u:
            return
        if confirm and QMessageBox.question(self, "Confirm", confirm.format(u=u)) != QMessageBox.Yes:
            return
        self.ctx.run(self, lambda: fn(u), lambda _: self.load_users(), title="User update failed")

    def add_user(self) -> None:
        dlg = UserDialog([r["name"] for r in self.roles_table.model.rows] or ["admin", "analyst", "auditor", "viewer"],
                         self)
        if dlg.exec() != QDialog.Accepted:
            return
        uname, pw, roles, disp = dlg.username.text(), dlg.password.text(), dlg.checked_roles(), dlg.display.text()
        self.ctx.run(self, lambda: self.sec.create_user(uname, pw, roles, display_name=disp, actor=self.ctx.username),
                     lambda _: self.load_users(), title="Could not create user")

    def set_roles(self) -> None:
        u = self.users.selected_row()
        if not u:
            return
        text, ok = QInputDialog.getText(self, "Set roles", f"Roles for {u['username']} (comma separated):",
                                        text=", ".join(u["roles"]))
        if ok:
            roles = [r.strip() for r in text.split(",") if r.strip()]
            self._user_action(lambda name: self.sec.set_roles(name, roles, actor=self.ctx.username))

    def toggle_active(self) -> None:
        u = self.users.selected_row()
        if u:
            self._user_action(lambda name: self.sec.set_active(name, not u["is_active"], actor=self.ctx.username))

    def reset_password(self) -> None:
        u = self._selected_user()
        if not u:
            return
        pw, ok = QInputDialog.getText(self, "Reset password", f"New password for {u}:", QLineEdit.Password)
        if ok and pw:
            self._user_action(lambda name: self.sec.set_password(name, pw, actor=self.ctx.username))

    def enrol_mfa(self) -> None:
        u = self._selected_user()
        if not u:
            return
        try:
            dlg = MfaDialog(self.ctx, u, self)
        except Exception as e:  # noqa: BLE001
            self.ctx.error(self, "MFA enrolment failed", e)
            return
        dlg.exec()
        self.load_users()

    # ================================================================= tokens
    def _build_tokens(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.new_token_btn = QPushButton("Create token…")
        self.new_token_btn.clicked.connect(self.create_token)
        self.revoke_btn = QPushButton("Revoke")
        self.revoke_btn.clicked.connect(self.revoke_token)
        bar.addWidget(self.new_token_btn)
        bar.addWidget(self.revoke_btn)
        bar.addStretch(1)
        gate(self.ctx, "users:manage", self.new_token_btn, self.revoke_btn)
        lay.addLayout(bar)
        self.token_out = QLineEdit()
        self.token_out.setReadOnly(True)
        self.token_out.setPlaceholderText("A new token is shown here once – copy it now")
        lay.addWidget(self.token_out)
        self.tokens = DataTable([Column("id", "ID", width=50), Column("user", "User", width=100),
                                 Column("name", "Name", width=160), Column("prefix", "Prefix", width=100),
                                 Column("scopes", "Scopes", width=200), Column("expires_at", "Expires", width=140),
                                 Column("last_used_at", "Last used", width=140), Column("revoked_at", "Revoked")],
                                title="API tokens", export_name="api_tokens")
        lay.addWidget(self.tokens, 1)
        return w

    def load_tokens(self) -> None:
        sec = self.sec

        def load() -> list[dict]:
            names = {u.id: u.username for u, _ in sec.list_users()}
            return [{"id": t.id, "user": names.get(t.user_id, t.user_id), "name": t.name, "prefix": t.prefix,
                     "scopes": t.scopes, "expires_at": t.expires_at, "last_used_at": t.last_used_at,
                     "revoked_at": t.revoked_at} for t in sec.list_tokens()]

        self.ctx.run(self, load, self.tokens.set_rows, title="Could not load tokens")

    def create_token(self) -> None:
        users = [r["username"] for r in self.users.model.rows]
        if not users:
            QMessageBox.information(self, "API tokens", "Create a user first.")
            return
        user, ok = QInputDialog.getItem(self, "Create token", "User:", users, 0, False)
        if not ok:
            return
        name, ok = QInputDialog.getText(self, "Create token", "Token name:")
        if not ok:
            return
        days, ok = QInputDialog.getInt(self, "Create token", "Expires after days (0 = never):", 90, 0, 3650)
        if not ok:
            return

        def done(res: tuple) -> None:
            self.token_out.setText(res[0])
            self.load_tokens()

        self.ctx.run(self, lambda: self.sec.create_token(user, name, expires_days=days or None, actor=self.ctx.username),
                     done, title="Could not create token")

    def revoke_token(self) -> None:
        t = self.tokens.selected_row()
        if t and QMessageBox.question(self, "Revoke token", f"Revoke token {t['prefix']}?") == QMessageBox.Yes:
            self.ctx.run(self, lambda: self.sec.revoke_token(t["id"], actor=self.ctx.username),
                         lambda _: self.load_tokens(), title="Could not revoke token")

    # ================================================================== audit
    def _build_audit(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.audit_actor = QLineEdit()
        self.audit_actor.setPlaceholderText("actor")
        self.audit_action = QLineEdit()
        self.audit_action.setPlaceholderText("action (glob, e.g. vuln.*)")
        load = QPushButton("Load")
        load.clicked.connect(self.load_audit)
        self.verify_btn = QPushButton("Verify hash chain")
        self.verify_btn.clicked.connect(self.verify_chain)
        self.audit_export_btn = QPushButton("Export JSONL…")
        self.audit_export_btn.clicked.connect(self.export_audit)
        for wd in (self.audit_actor, self.audit_action, load, self.verify_btn, self.audit_export_btn):
            bar.addWidget(wd)
        gate(self.ctx, "audit:read", load, self.verify_btn, self.audit_export_btn)
        lay.addLayout(bar)
        self.verify_label = plain("", "Muted", wrap=True)
        lay.addWidget(self.verify_label)
        self.audit = DataTable([Column("id", "ID", width=60), Column("ts", "Time", width=150),
                                Column("actor", "Actor", width=100), Column("action", "Action", width=180),
                                Column("target_type", "Target type", width=110), Column("target_id", "Target", width=120),
                                Column("details", "Details")], title="Audit log", export_name="audit_log")
        lay.addWidget(self.audit, 1)
        return w

    def load_audit(self) -> None:
        if not self.ctx.can("audit:read"):
            return
        actor, action, audit = self.audit_actor.text().strip() or None, self.audit_action.text().strip() or None, \
            self.ctx.platform.audit
        self.ctx.run(self, lambda: [{"id": e.id, "ts": e.ts, "actor": e.actor, "action": e.action,
                                     "target_type": e.target_type, "target_id": e.target_id,
                                     "details": e.details_json} for e in audit.query(actor=actor, action=action,
                                                                                     limit=1000)],
                     self.audit.set_rows, title="Could not load audit log")

    def verify_chain(self) -> None:
        def done(v: Any) -> None:
            if v.ok:
                self.verify_label.setText(f"✔ Audit chain intact – {v.checked} entries verified, head #{v.head_id}.")
            else:
                self.verify_label.setText(f"✘ Audit chain BROKEN at entry #{v.first_bad_id}: "
                                          + "; ".join(map(str, v.problems[:5])))
        self.ctx.run(self, self.ctx.platform.audit.verify_chain, done, title="Verification failed")

    def export_audit(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export audit log", "audit.jsonl", "JSON lines (*.jsonl)")
        if path:
            self.ctx.run(self, lambda: self.ctx.platform.audit.export(path, "jsonl"),
                         lambda _: self.ctx.status_message.emit(f"Audit log exported to {path}"), title="Export failed")

    # ================================================================ backups
    def _build_backups(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.backup_btn = QPushButton("Create backup")
        self.backup_btn.clicked.connect(self.create_backup)
        self.verify_backup_btn = QPushButton("Verify")
        self.verify_backup_btn.clicked.connect(self.verify_backup)
        self.restore_btn = QPushButton("Restore…")
        self.restore_btn.setObjectName("DangerButton")
        self.restore_btn.clicked.connect(self.restore_backup)
        for b in (self.backup_btn, self.verify_backup_btn, self.restore_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        gate(self.ctx, "backup:manage", self.backup_btn, self.verify_backup_btn, self.restore_btn)
        lay.addLayout(bar)
        self.backup_label = plain(f"Backup directory: {self.ctx.platform.config.backup_dir}", "Muted", wrap=True)
        lay.addWidget(self.backup_label)
        self.backups = DataTable([Column("name", "File", width=320), Column("size", "Size (bytes)", width=110),
                                  Column("modified", "Modified", width=160), Column("path", "Path")],
                                 title="Backups", export_name="backups")
        lay.addWidget(self.backups, 1)
        return w

    def load_backups(self) -> None:
        import datetime as dt
        bm = self.ctx.platform.backup

        def load() -> list[dict]:
            out = []
            for p in bm.list():
                st = Path(p).stat()
                out.append({"name": Path(p).name, "size": st.st_size, "path": str(p),
                            "modified": dt.datetime.fromtimestamp(st.st_mtime)})
            return out

        self.ctx.run(self, load, self.backups.set_rows, title="Could not list backups")

    def create_backup(self) -> None:
        self.ctx.run(self, lambda: self.ctx.platform.backup.create(label="gui"),
                     lambda info: (self.backup_label.setText(f"Backup created: {info.path} ({info.size} bytes, "
                                                              f"{info.method}{', encrypted' if info.encrypted else ''})"),
                                   self.load_backups()),
                     title="Backup failed", busy="Creating backup")

    def _passphrase_for(self, path: str) -> str | None:
        if not path.endswith((".enc", ".wcpb.enc")) and "enc" not in Path(path).suffixes:
            return None
        pw, ok = QInputDialog.getText(self, "Backup passphrase", "Passphrase (leave empty for the key ring):",
                                      QLineEdit.Password)
        return pw or None if ok else None

    def verify_backup(self) -> None:
        b = self.backups.selected_row()
        if not b:
            return
        pw = self._passphrase_for(b["path"])

        def done(v: Any) -> None:
            if v.ok:
                QMessageBox.information(self, "Backup verified", f"{b['name']} is complete and readable.")
            else:
                QMessageBox.warning(self, "Backup problems", "\n".join(map(str, v.problems)))

        self.ctx.run(self, lambda: self.ctx.platform.backup.verify(b["path"], passphrase=pw), done,
                     title="Verification failed")

    def restore_backup(self) -> None:
        b = self.backups.selected_row()
        if not b:
            return
        if QMessageBox.warning(self, "Restore backup",
                               f"Restore {b['name']}?\n\nThe current database is REPLACED by the backup. Background "
                               "workers are stopped during the restore. This cannot be undone (create a backup "
                               "first).", QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel) != QMessageBox.Yes:
            return
        pw = self._passphrase_for(b["path"])
        p = self.ctx.platform

        def work() -> Any:
            p.stop_background()
            try:
                return p.backup.restore(b["path"], passphrase=pw)
            finally:
                p.start_background()

        self.ctx.run(self, work, lambda _: (QMessageBox.information(self, "Restore", "Restore completed."),
                                            self.ctx.data_changed.emit("all")), title="Restore failed",
                     busy="Restoring backup")

    # ================================================================ privacy
    def _build_privacy(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.dsr_btn = QPushButton("New request…")
        self.dsr_btn.clicked.connect(self.submit_request)
        self.exec_btn = QPushButton("Execute")
        self.exec_btn.clicked.connect(self.execute_request)
        self.reject_btn = QPushButton("Reject…")
        self.reject_btn.clicked.connect(self.reject_request)
        self.purge_btn = QPushButton("Run retention purge")
        self.purge_btn.clicked.connect(self.purge)
        self.consent_btn = QPushButton("Record consent…")
        self.consent_btn.clicked.connect(self.record_consent)
        for b in (self.dsr_btn, self.exec_btn, self.reject_btn, self.consent_btn, self.purge_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        gate(self.ctx, "privacy:manage", self.dsr_btn, self.exec_btn, self.reject_btn, self.purge_btn, self.consent_btn)
        lay.addLayout(bar)
        lay.addWidget(plain("Data-subject requests (access / correction / erasure)", "SectionTitle"))
        self.requests = DataTable([Column("id", "ID", width=50), Column("kind", "Kind", width=90),
                                   Column("subject", "Subject", width=200), Column("status", "Status", color="state",
                                                                                   width=90),
                                   Column("requested_by", "Requested by", width=100),
                                   Column("created_at", "Created", width=140), Column("result", "Result")],
                                  title="Data subject requests", export_name="dsr")
        lay.addWidget(self.requests, 2)
        lay.addWidget(plain("Consent records", "SectionTitle"))
        self.consents = DataTable([Column("id", "ID", width=50), Column("subject", "Subject", width=200),
                                   Column("purpose", "Purpose", width=160), Column("source", "Source", width=100),
                                   Column("granted_at", "Granted", width=140), Column("revoked_at", "Revoked", width=140),
                                   Column("evidence", "Evidence")], title="Consents", export_name="consents")
        lay.addWidget(self.consents, 1)
        self.retention_label = plain("", "Muted", wrap=True)
        lay.addWidget(self.retention_label)
        return w

    def load_privacy(self) -> None:
        pv, cfg = self.ctx.platform.privacy, self.ctx.platform.config

        def load() -> tuple:
            reqs = [{"id": r.id, "kind": r.kind, "subject": r.subject, "status": r.status,
                     "requested_by": r.requested_by, "created_at": r.created_at, "result": r.result}
                    for r in pv.list_requests()]
            cons = [{"id": c.id, "subject": c.subject, "purpose": c.purpose, "source": c.source,
                     "granted_at": c.granted_at, "revoked_at": c.revoked_at, "evidence": c.evidence}
                    for c in pv.list_consents()]
            return reqs, cons, dict(cfg.privacy.retention_days)

        def done(res: tuple) -> None:
            self.requests.set_rows(res[0])
            self.consents.set_rows(res[1])
            ret = res[2]
            self.retention_label.setText("Retention (days, edit in Settings → privacy.retention_days): "
                                         + (", ".join(f"{k}={v}" for k, v in sorted(ret.items())) or "keep forever"))

        self.ctx.run(self, load, done, title="Could not load privacy data")

    def submit_request(self) -> None:
        kind, ok = QInputDialog.getItem(self, "Data-subject request", "Kind:", ["access", "correction", "erasure"], 0,
                                        False)
        if not ok:
            return
        subject, ok = QInputDialog.getText(self, "Data-subject request", "Subject (name / identifier):")
        if not ok or not subject.strip():
            return
        details, _ = QInputDialog.getMultiLineText(self, "Data-subject request",
                                                   "Details (for corrections: field=value lines):")
        pv = self.ctx.platform.privacy
        self.ctx.run(self, lambda: pv.submit_request(kind, subject.strip(), details=details or "",
                                                     requested_by=self.ctx.username), lambda _: self.load_privacy(),
                     title="Could not submit request")

    def execute_request(self) -> None:
        r = self.requests.selected_row()
        if not r:
            return
        if r["kind"] == "erasure" and QMessageBox.warning(
                self, "Execute erasure", f"Permanently erase data about '{r['subject']}'?",
                QMessageBox.Yes | QMessageBox.Cancel) != QMessageBox.Yes:
            return
        pv = self.ctx.platform.privacy
        self.ctx.run(self, lambda: pv.execute_request(r["id"], actor=self.ctx.username), lambda _: self.load_privacy(),
                     title="Request execution failed")

    def reject_request(self) -> None:
        r = self.requests.selected_row()
        if not r:
            return
        reason, ok = QInputDialog.getText(self, "Reject request", "Reason:")
        if ok and reason.strip():
            pv = self.ctx.platform.privacy
            self.ctx.run(self, lambda: pv.reject_request(r["id"], reason.strip(), actor=self.ctx.username),
                         lambda _: self.load_privacy(), title="Could not reject request")

    def record_consent(self) -> None:
        subject, ok = QInputDialog.getText(self, "Record consent", "Subject:")
        if not ok or not subject.strip():
            return
        purpose, ok = QInputDialog.getText(self, "Record consent", "Purpose:")
        if not ok or not purpose.strip():
            return
        evidence, _ = QInputDialog.getText(self, "Record consent", "Evidence (how consent was obtained):")
        pv = self.ctx.platform.privacy
        self.ctx.run(self, lambda: pv.record_consent(subject.strip(), purpose.strip(), evidence=evidence or "",
                                                     actor=self.ctx.username), lambda _: self.load_privacy(),
                     title="Could not record consent")

    def purge(self) -> None:
        pv = self.ctx.platform.privacy
        self.ctx.run(self, lambda: pv.purge_expired(actor=self.ctx.username),
                     lambda res: QMessageBox.information(self, "Retention purge", "Purged: " + (
                         ", ".join(f"{k}={v}" for k, v in res.items()) or "nothing (no retention periods configured)")),
                     title="Retention purge failed")

    def refresh(self) -> None:
        self.load_users()
        self.load_tokens()
        self.load_audit()
        self.load_backups()
        self.load_privacy()

"""Login (password + TOTP), first run, RBAC gating, settings / secrets, table export, error dialog."""

from __future__ import annotations

import json

import pyotp
from gui_helpers import settle, shot, wait_until
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QLineEdit

PW = "Correct-Horse-Battery-9"


def test_login_with_totp(qapp, gplatform):
    from webcheck_pro.gui.login import LoginDialog
    sec = gplatform.security
    sec.create_user("alice", PW, ["analyst"])
    enrol = sec.begin_mfa_enrolment("alice")
    totp = pyotp.TOTP(enrol.secret)
    sec.confirm_mfa("alice", totp.now())

    dlg = LoginDialog(gplatform)
    dlg.show()
    dlg.username.setText("alice")
    dlg.password.setText("wrong-password")
    dlg.attempt()
    wait_until(lambda: dlg.message.isVisible(), 20, "error message")
    assert "wrong password" in dlg.message.text().lower()
    dlg.password.setText(PW)
    dlg.attempt()
    wait_until(lambda: not dlg._busy and "code" in dlg.message.text().lower(), 20, "mfa prompt")
    assert dlg.principal is None
    # next TOTP step avoids the replay protection of the code used for enrolment
    import time
    code = totp.at(time.time() + 30)
    dlg.totp.setText(code)
    dlg.attempt()
    wait_until(lambda: dlg.principal is not None or "not valid" in dlg.message.text(), 20, "sign in")
    assert dlg.principal is not None and dlg.principal.username == "alice"
    assert dlg.result() == QDialog.Accepted
    assert "analyst" in dlg.principal.roles
    shot(dlg, "login")


def test_first_run_offers_admin_creation(qapp, gplatform):
    from webcheck_pro.gui.login import FirstRunDialog
    assert not gplatform.security.has_users()
    dlg = FirstRunDialog(gplatform)
    dlg.username.setText("root-admin")
    dlg.password.setText(PW)
    dlg.password2.setText(PW)
    dlg.create_admin()            # runs off the UI thread (password hashing)
    wait_until(lambda: dlg.principal is not None, msg="admin created")
    assert dlg.principal is not None and dlg.principal.has("users:manage")
    assert gplatform.security.has_users()
    dlg2 = FirstRunDialog(gplatform)
    dlg2.use_local()
    assert dlg2.principal.via == "local"


def test_rbac_disables_elements(make_shell, gplatform):
    sec = gplatform.security
    sec.create_user("vic", PW, ["viewer"])
    viewer = sec.authenticate("vic", PW)
    w = make_shell(viewer)
    nav = {w.nav.item(i).data(Qt.UserRole): w.nav.item(i) for i in range(w.nav.count())}
    assert not (nav["admin"].flags() & Qt.ItemIsEnabled)
    assert "users:manage" in nav["admin"].toolTip()
    assert w.show_page("admin") is None
    assert viewer.has("vuln:read") and not viewer.has("vuln:manage")
    page = w.show_page("vulns")
    settle()
    assert not page.match_btn.isEnabled() and "vuln:manage" in page.match_btn.toolTip()
    assert not page.add_asset_btn.isEnabled() and not page.sync_btn.isEnabled()
    s = w.show_page("settings")
    settle()
    assert not s.save_btn.isEnabled() and "settings:manage" in s.save_btn.toolTip()
    shot(w, "rbac_viewer")


def test_settings_saves_config_and_secret_never_shown(make_shell, gplatform):
    w = make_shell()
    page = w.show_page("settings")
    settle()
    ed = page.editors["http.timeout"]
    ed.setText("42")
    page.save_config()
    settle()
    assert gplatform.config.http.timeout == 42
    text = gplatform.config.path.read_text(encoding="utf-8")
    assert "timeout = 42" in text
    assert any(e.action == "config.update" for e in gplatform.audit.query(action="config.*"))
    # invalid value is rejected and reverted
    ed.setText("not-a-number")
    page.save_config()
    settle()
    assert gplatform.config.http.timeout == 42

    page.tabs.setCurrentIndex(1)
    assert page.conn_table.select_where(lambda r: r["name"] == "companies_house")
    settle()
    fields = page.cred_edits
    assert "api_key" in fields and fields["api_key"].echoMode() == QLineEdit.Password
    fields["api_key"].setText("ch-secret-value-123")
    page.save_credentials()
    settle()
    assert gplatform.secrets.get("connector.companies_house.api_key") == "ch-secret-value-123"
    page.conn_table.select_where(lambda r: r["name"] == "companies_house")
    settle()
    ed2 = page.cred_edits["api_key"]
    assert ed2.text() == "" and "stored" in ed2.placeholderText()
    # the secret value never appears anywhere in the UI
    for le in page.findChildren(QLineEdit):
        assert "ch-secret-value-123" not in le.text()
    assert "ch-secret-value-123" not in page.conn_info.toPlainText()
    page.tabs.setCurrentIndex(2)
    page.load_secrets()
    settle()
    m = page.secret_table.model
    cells = [m.data(m.index(r, c)) for r in range(m.rowCount()) for c in range(m.columnCount())]
    assert "connector.companies_house.api_key" in cells and not any("ch-secret-value" in str(c) for c in cells)
    shot(w, "settings_connectors")


def test_personal_data_connector_approval_warns(make_shell, gplatform, monkeypatch):
    from PySide6.QtWidgets import QMessageBox
    asked = []
    monkeypatch.setattr(QMessageBox, "warning", staticmethod(lambda *a, **k: asked.append(a[2]) or QMessageBox.Yes))
    w = make_shell()
    page = w.show_page("settings")
    settle()
    page.tabs.setCurrentIndex(1)
    assert page.conn_table.select_where(lambda r: r["name"] == "companies_house_people")
    settle()
    page.toggle_approval()
    settle()
    assert asked and "personal data" in asked[0]
    assert "companies_house_people" in gplatform.config.privacy.approved_sources


def test_table_export_of_current_view(qapp, tmp_path):
    from webcheck_pro.gui.tables import Column, DataTable
    t = DataTable([Column("name"), Column("score", "Score"), Column("severity", "Severity", color="severity")],
                  title="Export test")
    t.set_rows([{"name": "alpha", "score": 9.5, "severity": "critical"},
                {"name": "beta", "score": 3, "severity": "low"},
                {"name": "=cmd|' /C calc'!A0", "score": 7, "severity": "high"}])
    t.proxy.set_column_filter(1, ">5")
    t.view.sortByColumn(1, Qt.DescendingOrder)
    assert t.proxy.rowCount() == 2
    t.set_column_visible(2, False)
    t.export(tmp_path / "v.json", "json")
    data = json.loads((tmp_path / "v.json").read_text(encoding="utf-8"))
    rows = data.get("rows") or data.get("data") or data
    names = [r["Name"] for r in rows]
    assert names == ["alpha", "=cmd|' /C calc'!A0"] and "Severity" not in rows[0]
    t.export(tmp_path / "v.csv", "csv")
    csv = (tmp_path / "v.csv").read_text(encoding="utf-8-sig")
    assert "beta" not in csv and "'=cmd" in csv          # formula injection neutralised by exports
    for fmt in ("xlsx", "pdf"):
        p = t.export(tmp_path / f"v.{fmt}", fmt)
        assert p.stat().st_size > 500


def test_error_dialog_details_and_copy(qapp):
    from PySide6.QtGui import QGuiApplication

    from webcheck_pro.gui.errors import RECENT, show_error
    try:
        raise RuntimeError("boom <b>bold</b>")
    except RuntimeError as e:
        dlg = show_error(None, "Operation failed", e)
    assert dlg in RECENT and dlg.msg_label.textFormat() == Qt.PlainText
    assert "Traceback" in dlg.details.toPlainText() and not dlg.details.isVisible()
    dlg.toggle.setChecked(True)
    assert dlg.details.isVisible()
    dlg.copy()
    assert "boom <b>bold</b>" in QGuiApplication.clipboard().text()
    dlg.close()


def test_background_task_error_reported(make_shell):
    from webcheck_pro.gui.errors import RECENT
    w = make_shell()
    n = len(RECENT)
    w.ctx.run(w, lambda: 1 / 0, title="Division test")
    settle()
    assert len(RECENT) == n + 1 and RECENT[-1].windowTitle() == "Division test"
    assert "ZeroDivisionError" in RECENT[-1].details_text
    RECENT[-1].close()


def test_mfa_qr_and_admin_users(make_shell, gplatform):
    from webcheck_pro.gui.pages.admin import MfaDialog, qr_pixmap
    gplatform.security.create_user("bob", PW, ["viewer"])
    pm = qr_pixmap("otpauth://totp/WebCheck:bob?secret=JBSWY3DPEHPK3PXP")
    assert not pm.isNull() and pm.width() > 100
    w = make_shell()
    page = w.show_page("admin")
    settle()
    assert "bob" in [r["username"] for r in page.users.model.rows]
    dlg = MfaDialog(w.ctx, "bob", page)
    code = pyotp.TOTP(dlg.enrolment.secret).now()
    dlg.code.setText(code)
    from PySide6.QtWidgets import QMessageBox
    orig = QMessageBox.information
    QMessageBox.information = staticmethod(lambda *a, **k: QMessageBox.Ok)
    try:
        dlg.confirm()
    finally:
        QMessageBox.information = orig
    assert len(dlg.recovery_codes) == 10
    page.verify_chain()
    settle()
    assert "intact" in page.verify_label.text()
    page.create_backup()
    settle(60)
    page.load_backups()
    settle()
    assert page.backups.model.rowCount() == 1
    shot(w, "admin")

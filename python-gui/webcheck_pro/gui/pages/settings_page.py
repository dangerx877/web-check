"""Centralised configuration: every config section (typed editors, validation, save to config.toml),
connector credentials through the encrypted SecretStore (masked; stored values are never shown back),
connector approval / enablement (with personal-data warnings) and other secrets."""

from __future__ import annotations

import dataclasses
import json
import typing
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QFormLayout, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget,
                               QMessageBox, QPushButton, QScrollArea, QSplitter, QTabWidget, QTextBrowser,
                               QVBoxLayout, QWidget)

from ..tables import Column, DataTable
from .base import Page, esc, gate, kv_html, plain

SENSITIVE_WORDS = ("password", "secret", "token", "api_key")


def _is_sensitive(dotted: str) -> bool:
    return any(w in dotted.lower() for w in SENSITIVE_WORDS) or dotted == "database.url"


def _to_text(v: Any) -> str:
    if isinstance(v, (list, dict)):
        return json.dumps(v, ensure_ascii=False)
    return "" if v is None else str(v)


class SettingsPage(Page):
    key = "settings"
    title = "Settings"
    subtitle = "Configuration, connector credentials and source approval. Changes are audit-logged."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.cfg = ctx.platform.config
        self.editors: dict[str, QWidget] = {}
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_config(), "Configuration")
        self.tabs.addTab(self._build_connectors(), "Connectors && credentials")
        self.tabs.addTab(self._build_secrets(), "Secrets")
        self.root.addWidget(self.tabs, 1)
        self.can_manage = gate(ctx, "settings:manage", self.save_btn, self.save_cred_btn, self.approve_btn,
                               self.enable_btn, self.set_secret_btn, self.delete_secret_btn, self.clear_cred_btn)

    # ========================================================== configuration
    def _build_config(self) -> QWidget:
        from webcheck_pro.platform.config import SECTIONS
        w = QWidget()
        lay = QVBoxLayout(w)
        split = QSplitter(Qt.Horizontal)
        self.section_list = QListWidget()
        self.section_list.setMaximumWidth(180)
        self.section_stack = QTabWidget()
        self.section_stack.tabBar().hide()
        for name in SECTIONS:
            self.section_list.addItem(name)
            self.section_stack.addTab(self._section_form(name), name)
        self.section_list.currentRowChanged.connect(self.section_stack.setCurrentIndex)
        self.section_list.setCurrentRow(0)
        self.section_list.setMinimumWidth(min(180, self.section_list.sizeHintForColumn(0) + 36))
        self.section_list.setAccessibleName("Configuration sections")
        split.addWidget(self.section_list)
        split.addWidget(self.section_stack)
        split.setSizes([170, 900])
        lay.addWidget(split, 1)
        bar = QHBoxLayout()
        self.config_status = plain(f"File: {self.cfg.path or self.cfg.paths.config_file}", "Muted")
        bar.addWidget(self.config_status, 1)
        revert = QPushButton("Revert")
        revert.clicked.connect(self.load_values)
        self.save_btn = QPushButton("Save configuration")
        self.save_btn.setObjectName("PrimaryButton")
        self.save_btn.setShortcut("Ctrl+S")
        self.save_btn.clicked.connect(self.save_config)
        bar.addWidget(revert)
        bar.addWidget(self.save_btn)
        lay.addLayout(bar)
        return w

    def _section_form(self, section: str) -> QWidget:
        obj = getattr(self.cfg, section)
        hints = typing.get_type_hints(type(obj))
        inner = QWidget()
        form = QFormLayout(inner)
        form.setFieldGrowthPolicy(QFormLayout.ExpandingFieldsGrow)
        for f in dataclasses.fields(obj):
            dotted = f"{section}.{f.name}"
            tp = hints.get(f.name, str)
            if tp is bool:
                ed: QWidget = QCheckBox()
            else:
                ed = QLineEdit()
                origin = typing.get_origin(tp)
                if origin in (list, dict):
                    ed.setPlaceholderText("JSON (lists may also be comma separated)")
                if _is_sensitive(dotted):
                    ed.setEchoMode(QLineEdit.PasswordEchoOnEdit)
            ed.setToolTip(f"{dotted} ({getattr(tp, '__name__', str(tp))})"
                          + (f" – overridden by environment variable" if dotted in (self.cfg.env_overrides or {})
                             else ""))
            ed.setProperty("dotted", dotted)
            self.editors[dotted] = ed
            label = QLabel(f.name.replace("_", " ").capitalize())
            label.setToolTip(dotted)
            label.setBuddy(ed)
            ed.setAccessibleName(f"{section} {f.name.replace('_', ' ')}")
            form.addRow(label, ed)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(inner)
        return scroll

    def load_values(self) -> None:
        for dotted, ed in self.editors.items():
            v = self.cfg.get(dotted)
            if isinstance(ed, QCheckBox):
                ed.setChecked(bool(v))
            else:
                ed.setText(_to_text(v))

    def _editor_value(self, ed: QWidget) -> Any:
        return ed.isChecked() if isinstance(ed, QCheckBox) else ed.text()

    def save_config(self) -> None:
        from webcheck_pro.platform.config import ConfigError
        old: dict[str, Any] = {}
        changed: list[str] = []
        try:
            for dotted, ed in self.editors.items():
                cur = self.cfg.get(dotted)
                new = self._editor_value(ed)
                if isinstance(ed, QCheckBox):
                    if bool(cur) == new:
                        continue
                elif _to_text(cur) == new:
                    continue
                old[dotted] = cur
                self.cfg.set(dotted, new)
                changed.append(dotted)
            if not changed:
                self.config_status.setText("No changes.")
                return
            self.cfg.validate()
        except (ConfigError, ValueError) as e:
            for dotted, v in old.items():
                try:
                    self.cfg.set(dotted, v)
                except Exception:  # noqa: BLE001
                    pass
            self.ctx.error(self, "Invalid configuration", e)
            return
        cfg = self.cfg

        def done(path: Any) -> None:
            self.ctx.audit("config.update", "config", "", {"keys": changed})
            self.config_status.setText(f"Saved {len(changed)} setting(s) to {path}")
            self.ctx.data_changed.emit("config")

        self.ctx.run(self, cfg.save, done, title="Could not save configuration")

    # ============================================================ connectors
    def _build_connectors(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        split = QSplitter(Qt.Horizontal)
        self.conn_table = DataTable([Column("label", "Connector", width=200), Column("category", "Category", width=100),
                                     Column("state", "State", color="state", width=110),
                                     Column("personal_data", "Personal data", width=90),
                                     Column("requires_credentials", "Needs key", width=80),
                                     Column("message", "Message")], title="Connectors", export_name="connectors")
        self.conn_table.selection_changed.connect(self.show_connector)
        split.addWidget(self.conn_table)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        self.conn_info = QTextBrowser()
        self.conn_info.setOpenExternalLinks(True)
        rl.addWidget(self.conn_info, 1)
        self.cred_box = QWidget()
        self.cred_form = QFormLayout(self.cred_box)
        rl.addWidget(self.cred_box)
        row = QHBoxLayout()
        self.save_cred_btn = QPushButton("Save credentials")
        self.save_cred_btn.clicked.connect(self.save_credentials)
        self.clear_cred_btn = QPushButton("Clear credentials")
        self.clear_cred_btn.clicked.connect(self.clear_credentials)
        self.test_btn = QPushButton("Test connection")
        self.test_btn.clicked.connect(self.test_connection)
        row.addWidget(self.save_cred_btn)
        row.addWidget(self.clear_cred_btn)
        row.addWidget(self.test_btn)
        rl.addLayout(row)
        row2 = QHBoxLayout()
        self.approve_btn = QPushButton("Approve source")
        self.approve_btn.clicked.connect(self.toggle_approval)
        self.enable_btn = QPushButton("Disable")
        self.enable_btn.clicked.connect(self.toggle_enabled)
        row2.addWidget(self.approve_btn)
        row2.addWidget(self.enable_btn)
        row2.addStretch(1)
        rl.addLayout(row2)
        split.addWidget(right)
        split.setSizes([620, 520])
        lay.addWidget(split, 1)
        self.cred_edits: dict[str, QLineEdit] = {}
        self.current_conn: dict | None = None
        return w

    def load_connectors(self) -> None:
        reg = self.ctx.platform.connectors

        def load() -> list[dict]:
            out = []
            for c in reg.all():
                d = c.describe()
                d["approved"] = reg.is_approved(c.name)
                d["enabled"] = c.name not in self.cfg.privacy.disabled_connectors
                d["stored"] = {f["name"]: self.ctx.platform.secrets.has(c.secret_name(f["name"]))
                               for f in d["credential_fields"]}
                out.append(d)
            return sorted(out, key=lambda d: (d["category"], d["label"]))

        def done(rows: list[dict]) -> None:
            self.conn_table.set_rows(rows)
            if self.current_conn:
                name = self.current_conn["name"]
                if not self.conn_table.select_where(lambda r: r["name"] == name):
                    self.current_conn = None

        self.ctx.run(self, load, done, title="Could not list connectors")

    def show_connector(self, d: Any) -> None:
        self.current_conn = d
        while self.cred_form.rowCount():
            self.cred_form.removeRow(0)
        self.cred_edits = {}
        if not d:
            self.conn_info.clear()
            return
        warn = ("<p style='color:#d29922'><b>Personal data:</b> this source can return information about "
                "individuals (professional roles only). It stays disabled until an administrator approves it."
                "</p>") if d.get("personal_data") else ""
        docs = d.get("docs_url") or ""
        link = f"<p><a href='{esc(docs, quote=True)}'>{esc(docs)}</a></p>" if docs.startswith("https://") else ""
        self.conn_info.setHtml(f"<h3>{esc(d['label'])}</h3><p>{esc(d.get('description') or '')}</p>{warn}"
                               + kv_html([("State", f"{d['state']} – {d.get('message') or ''}"),
                                          ("Approved", "yes" if d["approved"] else "no"),
                                          ("Enabled", "yes" if d["enabled"] else "no"),
                                          ("Data types", ", ".join(d.get("data_types") or [])),
                                          ("Rate limit", f"{d.get('rate_limit')} req/s"),
                                          ("Terms", d.get("terms_note") or "")]) + link)
        for f in d.get("credential_fields") or []:
            ed = QLineEdit()
            if f.get("secret", True):
                ed.setEchoMode(QLineEdit.Password)
            stored = d["stored"].get(f["name"])
            ed.setPlaceholderText("•••••• stored – type a new value to replace" if stored else "not set")
            ed.setToolTip(f.get("help") or "")
            self.cred_edits[f["name"]] = ed
            self.cred_form.addRow(f["label"] + (" *" if f.get("required") else ""), ed)
        has_fields = bool(self.cred_edits)
        if self.can_manage:
            self.save_cred_btn.setEnabled(has_fields)
            self.clear_cred_btn.setEnabled(has_fields and any(d["stored"].values()))
        self.approve_btn.setText("Revoke approval" if d["approved"] and d["name"] in
                                 self.cfg.privacy.approved_sources else "Approve source")
        self.enable_btn.setText("Disable" if d["enabled"] else "Enable")

    def save_credentials(self) -> None:
        d = self.current_conn
        if not d:
            return
        values = {k: e.text() for k, e in self.cred_edits.items() if e.text()}
        if not values:
            return
        conn = self.ctx.platform.connectors.get(d["name"])
        user = self.ctx.username

        def work() -> int:
            for k, v in values.items():
                conn.set_credential(k, v, actor=user)
            return len(values)

        def done(n: int) -> None:
            for e in self.cred_edits.values():
                e.clear()
            self.ctx.status_message.emit(f"Saved {n} credential(s) for {d['label']} (encrypted)")
            self.load_connectors()

        self.ctx.run(self, work, done, title="Could not save credentials")

    def clear_credentials(self) -> None:
        d = self.current_conn
        if not d or QMessageBox.question(self, "Clear credentials", f"Delete stored credentials of {d['label']}?") \
                != QMessageBox.Yes:
            return
        conn, sec, user = self.ctx.platform.connectors.get(d["name"]), self.ctx.platform.secrets, self.ctx.username
        self.ctx.run(self, lambda: [sec.delete(conn.secret_name(f["name"]), actor=user)
                                    for f in d["credential_fields"]], lambda _: self.load_connectors(),
                     title="Could not delete credentials")

    def toggle_approval(self) -> None:
        d = self.current_conn
        if not d:
            return
        reg, user = self.ctx.platform.connectors, self.ctx.username
        if d["name"] in self.cfg.privacy.approved_sources:
            fn = lambda: reg.revoke(d["name"], actor=user)  # noqa: E731
        else:
            if d.get("personal_data"):
                msg = (f"{d['label']} returns personal data (individuals in professional roles).\n\n"
                       "Approve only if your organisation has a lawful basis for processing it. The approval is "
                       "recorded in the audit log.")
                if QMessageBox.warning(self, "Approve personal-data source", msg,
                                       QMessageBox.Yes | QMessageBox.Cancel) != QMessageBox.Yes:
                    return
            fn = lambda: reg.approve(d["name"], actor=user)  # noqa: E731
        self.ctx.run(self, fn, lambda _: self.load_connectors(), title="Could not change approval")

    def toggle_enabled(self) -> None:
        d = self.current_conn
        if not d:
            return
        reg, user = self.ctx.platform.connectors, self.ctx.username
        self.ctx.run(self, lambda: reg.set_enabled(d["name"], not d["enabled"], actor=user),
                     lambda _: self.load_connectors(), title="Could not change connector")

    def test_connection(self) -> None:
        d = self.current_conn
        if not d:
            return
        conn = self.ctx.platform.connectors.get(d["name"])
        self.ctx.run(self, conn.test_connection, lambda res: QMessageBox.information(
            self, "Test connection", f"{d['label']}: {'OK' if res[0] else 'failed'} – {res[1]}"),
            title="Connection test failed", busy=f"Testing {d['label']}")

    # =============================================================== secrets
    def _build_secrets(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(plain("Encrypted secrets (AES-256-GCM). Values are write-only here: they are never displayed. "
                            "Examples: ai.anthropic_api_key, ai.openai_api_key, notifications.smtp_password, "
                            "api.jwt_secret.", "Muted", wrap=True))
        bar = QHBoxLayout()
        self.set_secret_btn = QPushButton("Set secret…")
        self.set_secret_btn.clicked.connect(self.set_secret)
        self.delete_secret_btn = QPushButton("Delete secret")
        self.delete_secret_btn.clicked.connect(self.delete_secret)
        bar.addWidget(self.set_secret_btn)
        bar.addWidget(self.delete_secret_btn)
        bar.addStretch(1)
        lay.addLayout(bar)
        self.secret_table = DataTable([Column("name", "Name", width=260), Column("source", "Source", width=70),
                                       Column("updated_by", "Updated by", width=100),
                                       Column("updated_at", "Updated", width=150), Column("description", "Description")],
                                      title="Secrets", export_name="secrets")
        lay.addWidget(self.secret_table, 1)
        return w

    def load_secrets(self) -> None:
        sec = self.ctx.platform.secrets
        self.ctx.run(self, lambda: [dataclasses.asdict(i) for i in sec.list()], self.secret_table.set_rows,
                     title="Could not list secrets")

    def set_secret(self, name: str | None = None) -> None:
        sel = self.secret_table.selected_row()
        name, ok = QInputDialog.getText(self, "Set secret", "Secret name:", text=(sel or {}).get("name", ""))
        if not ok or not name.strip():
            return
        value, ok = QInputDialog.getText(self, "Set secret", f"Value for {name.strip()}:", QLineEdit.Password)
        if not ok or not value:
            return
        sec, user = self.ctx.platform.secrets, self.ctx.username
        self.ctx.run(self, lambda: sec.set(name.strip(), value, actor=user), lambda _: self.load_secrets(),
                     title="Could not store secret")

    def delete_secret(self) -> None:
        sel = self.secret_table.selected_row()
        if not sel or QMessageBox.question(self, "Delete secret", f"Delete secret {sel['name']}?") != QMessageBox.Yes:
            return
        sec, user = self.ctx.platform.secrets, self.ctx.username
        self.ctx.run(self, lambda: sec.delete(sel["name"], actor=user), lambda _: self.load_secrets(),
                     title="Could not delete secret")

    def on_show(self, arg: Any = None) -> None:
        super().on_show(arg)
        if isinstance(arg, dict) and arg.get("section"):
            items = self.section_list.findItems(arg["section"], Qt.MatchExactly)
            if items:
                self.tabs.setCurrentIndex(0)
                self.section_list.setCurrentItem(items[0])

    def refresh(self) -> None:
        self.load_values()
        self.load_connectors()
        self.load_secrets()

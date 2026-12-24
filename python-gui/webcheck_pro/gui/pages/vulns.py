"""Vulnerabilities: risk overview, matches (filters, status workflow, remediation), vulnerability search +
detail (CVSS / EPSS / KEV / history / remediation), assets + components, SBOM import/export, source sync
status with "Sync now", trends (heatmap / timeline / line chart)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDialog, QDialogButtonBox, QDoubleSpinBox, QFileDialog,
                               QFormLayout, QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPlainTextEdit, QPushButton,
                               QSplitter, QTabWidget, QTextBrowser, QVBoxLayout, QWidget)

from ..tables import Column, DataTable, fmt_value
from ..theme import color as _theme_color
from .base import Page, card, esc, gate, kv_html, make_viz, plain, viz_theme


def _muted() -> str:
    return _theme_color("muted")

SEVERITIES = ["any", "critical", "high", "medium", "low"]
MATCH_STATUSES = ["open", "accepted_risk", "false_positive", "remediated"]


class AssetDialog(QDialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Add asset")
        form = QFormLayout(self)
        self.name = QLineEdit()
        self.auth = QPlainTextEdit()
        self.auth.setPlaceholderText("Why you may assess this asset (ownership / written authorisation) – required")
        self.auth.setFixedHeight(70)
        self.owner = QLineEdit()
        self.criticality = QComboBox()
        self.criticality.addItems(["low", "medium", "high", "critical"])
        self.criticality.setCurrentText("medium")
        self.environment = QComboBox()
        self.environment.setEditable(True)
        self.environment.addItems(["production", "staging", "development", "test"])
        self.exposure = QComboBox()
        self.exposure.addItems(["internal", "internet", "isolated"])
        self.tags = QLineEdit()
        self.tags.setPlaceholderText("comma separated")
        form.addRow("Name", self.name)
        form.addRow("Authorisation", self.auth)
        form.addRow("Owner (team)", self.owner)
        form.addRow("Criticality", self.criticality)
        form.addRow("Environment", self.environment)
        form.addRow("Exposure", self.exposure)
        form.addRow("Tags", self.tags)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        form.addRow(bb)

    def values(self) -> dict[str, Any]:
        return {"name": self.name.text().strip(), "authorization_note": self.auth.toPlainText().strip(),
                "owner": self.owner.text().strip(), "criticality": self.criticality.currentText(),
                "environment": self.environment.currentText(), "exposure": self.exposure.currentText(),
                "tags": [t.strip() for t in self.tags.text().split(",") if t.strip()]}


def vuln_detail_html(v: dict[str, Any], history: list[dict] | None = None) -> str:
    """Escaped HTML for a vulnerability record (all values from data are html.escape'd)."""
    sev = (v.get("severity") or "unknown").lower()
    out = [f"<h2>{esc(v.get('vuln_id', ''))} <span style='font-size:10pt'>[{esc(sev)}]</span></h2>",
           f"<p><b>{esc(v.get('title') or '')}</b></p>",
           f"<p>{esc(v.get('description') or '')}</p>",
           "<h3>Scores</h3>",
           kv_html([("CVSS", f"{fmt_value(v.get('cvss_score'))} (v{v.get('cvss_version') or '?'})"),
                    ("Vector", v.get("cvss_vector") or ""),
                    ("EPSS", f"{fmt_value(v.get('epss'))} (percentile {fmt_value(v.get('epss_percentile'))},"
                             f" {v.get('epss_date') or 'n/a'})"),
                    ("CISA KEV", "yes" if v.get("kev") else "no"),
                    ("Published", fmt_value(v.get("published"))), ("Modified", fmt_value(v.get("modified"))),
                    ("Aliases", ", ".join(v.get("aliases") or [])),
                    ("Sources", ", ".join(v.get("sources") or []))])]
    kev = v.get("kev_details")
    if kev:
        out += ["<h3>Known exploited (CISA KEV)</h3>", kv_html([
            ("Added", kev.get("date_added")), ("Due", kev.get("due_date")),
            ("Ransomware use", kev.get("known_ransomware_campaign_use")),
            ("Required action", kev.get("required_action"))])]
    if v.get("cwes"):
        out += ["<h3>Weaknesses</h3><ul>"] + [f"<li>{esc(c['cwe_id'])} {esc(c.get('name') or '')}</li>"
                                              for c in v["cwes"]] + ["</ul>"]
    rem = v.get("remediation") or {}
    if rem:
        out.append("<h3>Remediation</h3>")
        out.append(_remediation_html(rem))
    refs = v.get("references") or []
    if refs:
        out.append("<h3>References</h3><ul>")
        for r in refs[:40]:
            url = r.get("url", "") if isinstance(r, dict) else str(r)
            tags = ", ".join(r.get("tags") or []) if isinstance(r, dict) else ""
            if url.startswith(("https://", "http://")):
                out.append(f"<li><a href='{esc(url, quote=True)}'>{esc(url)}</a> {esc(tags)}</li>")
            else:
                out.append(f"<li>{esc(url)} {esc(tags)}</li>")
        out.append("</ul>")
    if v.get("matches"):
        out.append("<h3>Matches on your assets</h3><ul>")
        for m in v["matches"]:
            out.append(f"<li>{esc(str(m.get('asset', '')))}: {esc(str(m.get('component', '')))} – "
                       f"{esc(str(m.get('status', '')))}</li>")
        out.append("</ul>")
    if history is not None:
        out.append(f"<h3>History ({len(history)} versions)</h3><ul>")
        for h in history[-30:]:
            out.append(f"<li>v{esc(str(h.get('version')))} {esc(fmt_value(h.get('changed_at')))} "
                       f"{esc(str(h.get('source') or ''))} {esc(str(h.get('change_type') or ''))}: "
                       f"{esc(fmt_value(h.get('changes'))[:300])}</li>")
        out.append("</ul>")
    return "".join(out)


def _link(url: str, text: str | None = None) -> str:
    if url.startswith(("https://", "http://")):
        return f"<a href='{esc(url, quote=True)}'>{esc(text or url)}</a>"
    return esc(text or url)


def _remediation_html(rem: dict[str, Any]) -> str:
    parts = []
    if rem.get("summary"):
        parts.append(f"<p>{esc(str(rem['summary']))}</p>")
    for k, val in rem.items():
        if k == "summary" or val in (None, "", [], {}):
            continue
        label = esc(k.replace("_", " ").capitalize())
        if isinstance(val, list):
            items = []
            for x in val[:20]:
                if isinstance(x, dict) and x.get("url"):
                    tags = ", ".join(x.get("tags") or [])
                    items.append(f"<li>{_link(str(x['url']))} {esc(tags)}</li>")
                else:
                    items.append(f"<li>{esc(fmt_value(x))}</li>")
            parts.append(f"<p><b>{label}</b></p><ul>{''.join(items)}</ul>")
        else:
            parts.append(f"<p><b>{label}:</b> {esc(fmt_value(val))}</p>")
    return "".join(parts) or "<p>No fix or patch information is known.</p>"


def explain_items(items: Any) -> str:
    out = []
    for x in items or []:
        if isinstance(x, dict):
            out.append(f"<li>{esc(str(x.get('detail') or fmt_value(x)))}"
                       + (f" <span style='color:{_muted()}'>(+{esc(fmt_value(x['points']))})</span>"
                          if x.get("points") not in (None, 0) else "") + "</li>")
        else:
            out.append(f"<li>{esc(fmt_value(x))}</li>")
    return "".join(out)


class VulnsPage(Page):
    key = "vulns"
    title = "Vulnerabilities"
    subtitle = "Defensive vulnerability management for owned or authorised assets."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.svc = ctx.service("vulnintel")
        self.assets: list[dict] = []
        self.add_header_button("Refresh", self.refresh)
        cards = QHBoxLayout()
        self.card_vals = {}
        for key, label in (("open_matches", "Open matches"), ("kev_open", "KEV open"), ("assets", "Assets"),
                           ("components", "Components"), ("db", "Vulns in DB")):
            f, v = card(label, "–")
            self.card_vals[key] = v
            cards.addWidget(f)
        self.root.addLayout(cards)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_matches(), "Matches")
        self.tabs.addTab(self._build_search(), "Search")
        self.tabs.addTab(self._build_assets(), "Assets && SBOM")
        self.tabs.addTab(self._build_sync(), "Sources && sync")
        self.tabs.addTab(self._build_trends(), "Trends")
        self.tabs.currentChanged.connect(lambda i: self._tab_changed(i))
        self.root.addWidget(self.tabs, 1)

    # ================================================================ matches
    def _build_matches(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.m_asset = QComboBox()
        self.m_asset.addItem("All assets", None)
        self.m_status = QComboBox()
        self.m_status.addItems(["open", "any"] + MATCH_STATUSES[1:])
        self.m_kev = QCheckBox("KEV only")
        self.m_minp = QDoubleSpinBox()
        self.m_minp.setRange(0, 100)
        self.m_minp.setPrefix("priority ≥ ")
        for wd in (QLabel("Asset"), self.m_asset, QLabel("Status"), self.m_status, self.m_kev, self.m_minp):
            bar.addWidget(wd)
        bar.addStretch(1)
        apply_btn = QPushButton("Apply")
        apply_btn.clicked.connect(self.load_matches)
        self.match_btn = QPushButton("Run matching")
        self.match_btn.setToolTip("Re-evaluate every inventoried component against the local vulnerability database")
        self.match_btn.clicked.connect(self.run_matching)
        bar.addWidget(apply_btn)
        bar.addWidget(self.match_btn)
        lay.addLayout(bar)
        split = QSplitter(Qt.Horizontal)
        self.matches = DataTable([
            Column("priority_label", "Pri", width=44), Column("priority_score", "Score", width=60),
            Column("vuln_id", "Vulnerability", width=150), Column("severity", "Severity", color="severity", width=80),
            Column("cvss_score", "CVSS", width=55), Column("epss", "EPSS", width=60), Column("kev", "KEV", width=50),
            Column("asset", "Asset", width=130), Column("component", "Component", width=170),
            Column("status", "Status", color="state", width=100), Column("confidence", "Conf.", width=55),
            Column("method", "Method", hidden=True), Column("title", "Title")], title="Vulnerability matches",
            export_name="vuln_matches")
        self.matches.selection_changed.connect(self._show_match)
        split.addWidget(self.matches)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        self.match_detail = QTextBrowser()
        self.match_detail.setOpenExternalLinks(True)
        rl.addWidget(self.match_detail, 1)
        row = QHBoxLayout()
        self.m_set_status = QComboBox()
        self.m_set_status.addItems(MATCH_STATUSES)
        self.m_notes = QLineEdit()
        self.m_notes.setPlaceholderText("Notes")
        self.m_update = QPushButton("Update status")
        self.m_update.clicked.connect(self.update_match)
        row.addWidget(self.m_set_status)
        row.addWidget(self.m_notes, 1)
        row.addWidget(self.m_update)
        rl.addLayout(row)
        split.addWidget(right)
        split.setSizes([800, 380])
        lay.addWidget(split, 1)
        gate(self.ctx, "vuln:manage", self.match_btn, self.m_update)
        return w

    def load_matches(self) -> None:
        aid = self.m_asset.currentData()
        st = self.m_status.currentText()
        kev = True if self.m_kev.isChecked() else None
        minp = self.m_minp.value() or None
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.list_matches(asset_id=aid, status=None if st == "any" else st, kev=kev,
                                                    min_priority=minp, limit=1000, principal=pr),
                     lambda res: self.matches.set_rows(res["items"]), title="Could not load matches")

    def _show_match(self, m: Any) -> None:
        if not m:
            self.match_detail.clear()
            return
        svc, pr = self.svc, self.ctx.principal

        def done(rem: dict) -> None:
            expl = explain_items(m.get("risk_explanation"))
            self.match_detail.setHtml(
                f"<h3>{esc(m.get('vuln_id', ''))} on {esc(str(m.get('component', '')))}</h3>"
                f"<p>{esc(m.get('title') or '')}</p>"
                + kv_html([("Asset", m.get("asset")), ("Priority", f"{m.get('priority_label')} "
                                                                   f"({fmt_value(m.get('priority_score'))})"),
                           ("Reason", m.get("reason")), ("Method", m.get("method")),
                           ("Confidence", fmt_value(m.get("confidence"))),
                           ("Fixed versions", ", ".join(m.get("fixed_versions") or [])),
                           ("Status", m.get("status")), ("Notes", m.get("notes"))])
                + f"<h4>Why this priority</h4><ul>{expl}</ul><h4>Remediation</h4>{_remediation_html(rem)}")
            self.m_set_status.setCurrentText(m.get("status") or "open")
            self.m_notes.setText(m.get("notes") or "")

        self.ctx.run(self, lambda: svc.remediation(m["id"], principal=pr), done, title="Remediation lookup failed")

    def update_match(self) -> None:
        m = self.matches.selected_row()
        if not m:
            return
        st, notes = self.m_set_status.currentText(), self.m_notes.text()
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.update_match(m["id"], status=st, notes=notes, principal=pr),
                     lambda _: self.refresh(), title="Could not update match")

    def run_matching(self) -> None:
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.run_matching(principal=pr), lambda _: self.refresh(),
                     title="Matching failed", busy="Matching components")

    # ================================================================= search
    def _build_search(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.s_query = QLineEdit()
        self.s_query.setPlaceholderText("Search CVE / GHSA id, product or text – e.g. log4j*  or  CVE-2021-44228")
        self.s_query.returnPressed.connect(self.search)
        self.s_sev = QComboBox()
        self.s_sev.addItems(SEVERITIES)
        self.s_kev = QCheckBox("KEV")
        self.s_epss = QDoubleSpinBox()
        self.s_epss.setRange(0, 1)
        self.s_epss.setSingleStep(0.05)
        self.s_epss.setPrefix("EPSS ≥ ")
        go = QPushButton("Search")
        go.setObjectName("PrimaryButton")
        go.clicked.connect(self.search)
        for wd in (self.s_query, self.s_sev, self.s_kev, self.s_epss, go):
            bar.addWidget(wd, 1 if wd is self.s_query else 0)
        lay.addLayout(bar)
        split = QSplitter(Qt.Horizontal)
        self.results = DataTable([Column("vuln_id", "ID", width=150), Column("severity", "Severity", color="severity",
                                                                             width=80),
                                  Column("cvss_score", "CVSS", width=55), Column("epss", "EPSS", width=60),
                                  Column("kev", "KEV", width=50), Column("published", "Published", width=140),
                                  Column("title", "Title")], title="Vulnerability search", export_name="vulns")
        self.results.selection_changed.connect(self.show_vuln)
        split.addWidget(self.results)
        self.vuln_detail = QTextBrowser()
        self.vuln_detail.setOpenExternalLinks(True)
        split.addWidget(self.vuln_detail)
        split.setSizes([600, 520])
        lay.addWidget(split, 1)
        return w

    def search(self) -> None:
        q = self.s_query.text().strip()
        sev = self.s_sev.currentText()
        kev = True if self.s_kev.isChecked() else None
        epss = self.s_epss.value() or None
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.search(q, severity=None if sev == "any" else sev, kev=kev, epss_min=epss,
                                              limit=500, principal=pr),
                     lambda res: self.results.set_rows(res["items"]), title="Vulnerability search failed")

    def show_vuln(self, row: Any) -> None:
        if not row:
            return
        vid = row["vuln_id"]
        svc, pr = self.svc, self.ctx.principal

        def load() -> tuple:
            return svc.get_vuln(vid, principal=pr), svc.history(vid, principal=pr)

        def done(res: tuple) -> None:
            v, hist = res
            self.vuln_detail.setHtml(vuln_detail_html(v, hist) if v else f"<p>{esc(vid)} not found</p>")

        self.ctx.run(self, load, done, title="Could not load vulnerability")

    # ================================================================= assets
    def _build_assets(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.add_asset_btn = QPushButton("Add asset…")
        self.add_asset_btn.clicked.connect(self.add_asset)
        self.del_asset_btn = QPushButton("Delete asset")
        self.del_asset_btn.clicked.connect(self.delete_asset)
        self.import_btn = QPushButton("Import SBOM…")
        self.import_btn.setToolTip("CycloneDX (JSON/XML) or SPDX (JSON/tag-value) for the selected asset")
        self.import_btn.clicked.connect(self.import_sbom_dialog)
        self.export_btn = QPushButton("Export SBOM…")
        self.export_btn.setToolTip("CycloneDX 1.5 with VEX analysis for the selected asset")
        self.export_btn.clicked.connect(self.export_sbom_dialog)
        for b in (self.add_asset_btn, self.del_asset_btn, self.import_btn, self.export_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        lay.addLayout(bar)
        gate(self.ctx, "vuln:manage", self.add_asset_btn, self.del_asset_btn, self.import_btn)
        split = QSplitter(Qt.Vertical)
        self.asset_table = DataTable([Column("id", "ID", width=50), Column("name", "Asset", width=180),
                                      Column("criticality", "Criticality", width=90),
                                      Column("environment", "Environment", width=100),
                                      Column("exposure", "Exposure", width=90), Column("owner", "Owner", width=120),
                                      Column("tags", "Tags", width=120),
                                      Column("authorization_note", "Authorisation")], title="Assets",
                                     export_name="assets")
        self.asset_table.selection_changed.connect(self._asset_selected)
        split.addWidget(self.asset_table)
        self.comp_table = DataTable([Column("id", "ID", width=50), Column("product", "Product", width=180),
                                     Column("version", "Version", width=90), Column("vendor", "Vendor", width=110),
                                     Column("ecosystem", "Ecosystem", width=90), Column("purl", "purl", width=260),
                                     Column("cpe", "CPE", width=220), Column("detection", "Detection", width=80),
                                     Column("licenses", "Licences")], title="Components", export_name="components")
        split.addWidget(self.comp_table)
        lay.addWidget(split, 1)
        return w

    def _selected_asset(self) -> dict | None:
        return self.asset_table.selected_row()

    def _asset_selected(self, a: Any) -> None:
        if not a:
            self.comp_table.set_rows([])
            return
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.list_components(a["id"], principal=pr), self.comp_table.set_rows,
                     title="Could not load components")

    def add_asset(self) -> None:
        dlg = AssetDialog(self)
        if dlg.exec() != QDialog.Accepted:
            return
        vals = dlg.values()
        svc, pr = self.svc, self.ctx.principal
        name = vals.pop("name")
        self.ctx.run(self, lambda: svc.add_asset(name, principal=pr, **vals), lambda _: self.refresh(),
                     title="Could not add asset")

    def delete_asset(self) -> None:
        a = self._selected_asset()
        if not a:
            return
        if QMessageBox.question(self, "Delete asset", f"Delete asset '{a['name']}' and its components and matches?"
                                ) != QMessageBox.Yes:
            return
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.delete_asset(a["id"], principal=pr), lambda _: self.refresh(),
                     title="Could not delete asset")

    def import_sbom_dialog(self) -> None:
        a = self._selected_asset()
        if not a:
            QMessageBox.information(self, "Import SBOM", "Select (or add) the asset the SBOM describes first.")
            return
        path, _ = QFileDialog.getOpenFileName(self, "Import SBOM", "", "SBOM files (*.json *.xml *.spdx *.cdx);;All (*)")
        if path:
            self.import_sbom(a["id"], path)

    def import_sbom(self, asset_id: int, path: str, on_done=None) -> None:
        svc, pr = self.svc, self.ctx.principal

        def done(res: dict) -> None:
            m = res.get("matching") or {}
            self.ctx.status_message.emit(f"Imported {res.get('format')} SBOM: {res.get('added_or_updated')} "
                                         f"components, {m.get('new', 0)} new matches")
            self.refresh()
            if on_done:
                on_done(res)

        self.ctx.run(self, lambda: svc.import_sbom(asset_id, Path(path), principal=pr), done,
                     title="SBOM import failed", busy="Importing SBOM")

    def export_sbom_dialog(self) -> None:
        a = self._selected_asset()
        if not a:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export SBOM", f"{a['name']}.cdx.json", "CycloneDX JSON (*.json)")
        if not path:
            return
        svc, pr = self.svc, self.ctx.principal

        def work() -> str:
            bom = svc.export_sbom(a["id"], principal=pr)
            Path(path).write_text(json.dumps(bom, indent=2, ensure_ascii=False), encoding="utf-8")
            return path

        self.ctx.run(self, work, lambda p: self.ctx.status_message.emit(f"SBOM written to {p}"),
                     title="SBOM export failed")

    # =================================================================== sync
    def _build_sync(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.sync_btn = QPushButton("Sync selected now")
        self.sync_btn.clicked.connect(lambda: self.sync_now(selected=True))
        self.sync_all_btn = QPushButton("Sync all ready sources")
        self.sync_all_btn.clicked.connect(lambda: self.sync_now(selected=False))
        bar.addWidget(plain("Syncs run as background jobs – follow them on the Jobs page.", "Muted"))
        bar.addStretch(1)
        bar.addWidget(self.sync_btn)
        bar.addWidget(self.sync_all_btn)
        gate(self.ctx, "vuln:manage", self.sync_btn, self.sync_all_btn)
        lay.addLayout(bar)
        self.sync_table = DataTable([Column("label", "Source", width=200), Column("state", "State", color="state",
                                                                                 width=110),
                                     Column("last_success", "Last success", width=150),
                                     Column("last_attempt", "Last attempt", width=150),
                                     Column("last_error", "Last error", width=220),
                                     Column("last_stats", "Last stats", width=220), Column("message", "Message")],
                                    title="Vulnerability sources", export_name="vuln_sources")
        lay.addWidget(self.sync_table, 1)
        return w

    def load_sync(self) -> None:
        self.ctx.run(self, self.svc.sync_status, self.sync_table.set_rows, title="Could not load sync status")

    def sync_now(self, selected: bool = True) -> None:
        src = "all"
        if selected:
            row = self.sync_table.selected_row()
            if not row:
                QMessageBox.information(self, "Sync", "Select a source first.")
                return
            src = row["source"].split(":")[0]
        svc, pr = self.svc, self.ctx.principal

        def done(res: dict) -> None:
            jobs = res.get("jobs", {})
            self.ctx.status_message.emit(f"Queued sync jobs: {', '.join(f'{k}=#{v}' for k, v in jobs.items())}"
                                         if jobs else "No ready sources to sync")
            self.ctx.data_changed.emit("jobs")
            self.load_sync()

        self.ctx.run(self, lambda: svc.sync(src, background=True, principal=pr), done, title="Could not start sync")

    # ================================================================= trends
    def _build_trends(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.t_kind = QComboBox()
        self.t_kind.addItems(["Heatmap (asset × severity)", "Timeline", "Open matches over time"])
        self.t_kind.currentIndexChanged.connect(self.load_trends)
        snap = QPushButton("Take snapshot")
        snap.setToolTip("Record today's per-asset counts (also done automatically after each sync)")
        snap.clicked.connect(lambda: self.ctx.run(self, self.svc.snapshot, lambda _: self.load_trends(),
                                                  title="Snapshot failed"))
        gate(self.ctx, "vuln:manage", snap)
        bar.addWidget(self.t_kind)
        bar.addStretch(1)
        bar.addWidget(snap)
        lay.addLayout(bar)
        self.trend_viz = make_viz(self.ctx)
        lay.addWidget(self.trend_viz, 1)
        self.trend_note = plain("", "Muted")
        lay.addWidget(self.trend_note)
        return w

    def load_trends(self) -> None:
        kind = self.t_kind.currentIndex()
        svc, pr, theme = self.svc, self.ctx.principal, viz_theme(self.ctx)

        def work() -> tuple[str, str]:
            from webcheck_pro import viz
            t = svc.trends(90, principal=pr)
            if kind == 0:
                recs = t["heatmap"]
                note = "" if recs else "No open matches yet – inventory components and sync sources."
                return viz.build_heatmap_html(records=recs, x_field="severity", y_field="asset", value_field="count",
                                              agg="sum", title="Open matches by asset and severity", theme=theme,
                                              inline=False), note
            if kind == 1:
                ev = t["timeline"]
                return viz.build_timeline_html(ev, title="Vulnerability timeline", theme=theme, inline=False), \
                    ("" if ev else "No events yet.")
            s = t["series"]
            data = {k: s[k] for k in ("open", "critical", "high", "kev")}
            return viz.build_line_chart_html(s["dates"], data, title="Open matches (daily snapshots)", theme=theme,
                                             inline=False), ("" if s["dates"] else "No snapshots yet.")

        def done(res: tuple) -> None:
            self.trend_viz.show_html(res[0])
            self.trend_note.setText(res[1])

        self.ctx.run(self, work, done, title="Could not build trend chart")

    # ================================================================ refresh
    def _tab_changed(self, i: int) -> None:
        if i == 3:
            self.load_sync()
        elif i == 4:
            self.load_trends()

    def refresh(self) -> None:
        svc, pr = self.svc, self.ctx.principal

        def load() -> tuple:
            return svc.risk_summary(principal=pr), svc.list_assets(principal=pr)

        def done(res: tuple) -> None:
            summ, assets = res
            self.card_vals["open_matches"].setText(str(summ["open_matches"]))
            self.card_vals["kev_open"].setText(str(summ["kev_open"]))
            self.card_vals["assets"].setText(str(summ["assets"]))
            self.card_vals["components"].setText(str(summ["components"]))
            self.card_vals["db"].setText(str(summ["database"]["vulnerabilities"]))
            self.assets = assets
            cur = self.m_asset.currentData()
            self.m_asset.blockSignals(True)
            self.m_asset.clear()
            self.m_asset.addItem("All assets", None)
            for a in assets:
                self.m_asset.addItem(a["name"], a["id"])
            idx = self.m_asset.findData(cur)
            self.m_asset.setCurrentIndex(max(0, idx))
            self.m_asset.blockSignals(False)
            self.asset_table.set_rows(assets)
            self.load_matches()
            if self.tabs.currentIndex() == 3:
                self.load_sync()

        self.ctx.run(self, load, done, title="Could not load vulnerability data")

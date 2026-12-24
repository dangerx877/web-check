"""Research: organisation search across approved sources (per-source status chips), saved organisations
with facts grouped by field (provenance / verification / conflicts), relationship graph, ownership tree,
map and timeline, investigation workspaces + saved searches, approved directories."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QHBoxLayout, QInputDialog, QLineEdit, QMessageBox, QPushButton,
                               QSplitter, QTabWidget, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget)

from ..tables import Column, DataTable, STATE_COLORS, fmt_value
from .base import Chip, FlowLayout, Page, gate, make_viz, plain, viz_theme

STATE_LABELS = {"ok": "ok", "empty": "no results", "not_configured": "not configured", "not_approved": "not approved",
                "disabled": "disabled", "error": "error", "unsupported": "unsupported", "ready": "ready"}


def chip_state(state: str) -> str:
    return {"empty": "ok", "ready": "ok"}.get(state, state)


class ResearchPage(Page):
    key = "research"
    title = "Research"
    subtitle = "Organisation-centric business research from official, approved sources – with provenance."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.svc = ctx.service("research")
        self.outcome = None
        self.current_org: int | None = None
        self.add_header_button("Refresh", self.refresh)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_search(), "Search sources")
        self.tabs.addTab(self._build_orgs(), "Organisations")
        self.tabs.addTab(self._build_workspaces(), "Workspaces")
        self.tabs.addTab(self._build_directories(), "Approved directories")
        self.root.addWidget(self.tabs, 1)

    # ================================================================ search
    def _build_search(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.q = QLineEdit()
        self.q.setPlaceholderText("Organisation name – e.g. Acme Holdings")
        self.q.returnPressed.connect(self.search)
        self.country = QLineEdit()
        self.country.setPlaceholderText("Country (ISO-2)")
        self.country.setMaximumWidth(120)
        self.state = QLineEdit()
        self.state.setPlaceholderText("State / region")
        self.state.setMaximumWidth(130)
        self.city = QLineEdit()
        self.city.setPlaceholderText("City")
        self.city.setMaximumWidth(130)
        self.search_btn = QPushButton("Search")
        self.search_btn.setObjectName("PrimaryButton")
        self.search_btn.clicked.connect(self.search)
        self.save_search_btn = QPushButton("Save search…")
        self.save_search_btn.clicked.connect(self.save_search)
        for wd in (self.q, self.country, self.state, self.city, self.search_btn, self.save_search_btn):
            bar.addWidget(wd, 1 if wd is self.q else 0)
        lay.addLayout(bar)
        gate(self.ctx, "research:run", self.search_btn, self.save_search_btn)
        lay.addWidget(plain("Sources", "SectionTitle"))
        self.chip_host = QWidget()
        self.chips = FlowLayout(self.chip_host)
        lay.addWidget(self.chip_host)
        self.source_note = plain("Individuals appear only in published professional roles; LinkedIn/Facebook are "
                                 "not supported (their terms prohibit scraping).", "Muted", wrap=True)
        lay.addWidget(self.source_note)
        self.search_results = DataTable([Column("source", "Source", width=120), Column("name", "Name", width=260),
                                         Column("jurisdiction", "Jurisdiction", width=90),
                                         Column("status", "Status", width=90),
                                         Column("identifiers", "Identifiers", width=260),
                                         Column("verification", "Verification", color="state", width=100),
                                         Column("source_id", "Source id", hidden=True)],
                                        title="Organisation search", export_name="org_search")
        self.search_results.row_activated.connect(lambda _: self.save_selected())
        lay.addWidget(self.search_results, 1)
        row = QHBoxLayout()
        row.addStretch(1)
        self.save_org_btn = QPushButton("Save selected to database")
        self.save_org_btn.setToolTip("Stores the organisation with full provenance (and adds it to the current "
                                     "workspace, if one is selected)")
        self.save_org_btn.clicked.connect(self.save_selected)
        gate(self.ctx, "research:run", self.save_org_btn)
        row.addWidget(self.save_org_btn)
        lay.addLayout(row)
        return w

    def show_source_states(self, states: list[dict]) -> None:
        self.chips.clear()
        for s in states:
            st = s.get("state", "")
            n = s.get("count")
            text = f"{s.get('label') or s.get('source')}: {STATE_LABELS.get(st, st)}" + (f" ({n})" if n else "")
            tip = s.get("message") or ""
            self.chips.addWidget(Chip(text, chip_state(st), tip))
        self.chip_host.updateGeometry()

    def load_sources(self) -> None:
        def done(srcs: list[dict]) -> None:
            self.show_source_states([{"source": d["name"], "label": d["label"], "state": d["state"],
                                      "message": d.get("message", "")} for d in srcs
                                     if "search_organisations" in d.get("capabilities", ["search_organisations"])])
        self.ctx.run(self, lambda: self.svc.sources("search_organisations"), done, title="Could not list sources")

    def search(self) -> None:
        q = self.q.text().strip()
        if not q:
            return
        kw = {k: v for k, v in (("country", self.country.text().strip()), ("state", self.state.text().strip()),
                                ("city", self.city.text().strip())) if v}
        svc, pr = self.svc, self.ctx.principal

        def done(outcome: Any) -> None:
            self.outcome = outcome
            self.show_source_states([{"source": r.source, "label": r.label, "state": r.state, "message": r.message,
                                      "count": len(r.records)} for r in outcome.results.values()])
            rows = []
            for r in outcome.records:
                rows.append({"source": r.source, "source_id": r.source_id, "name": r.name,
                             "jurisdiction": r.jurisdiction or r.country, "status": r.status,
                             "identifiers": r.identifiers, "verification": r.verification, "_record": r})
            self.search_results.set_rows(rows)

        self.ctx.run(self, lambda: svc.search_organisations(q, principal=pr, **kw), done,
                     title="Organisation search failed", busy=f"Searching sources for {q!r}")

    def save_selected(self) -> None:
        row = self.search_results.selected_row()
        if not row:
            return
        rec = row["_record"]
        ws = self.ws_table.selected_row() if hasattr(self, "ws_table") else None
        svc, pr = self.svc, self.ctx.principal

        def work() -> int | None:
            from webcheck_pro.research.records import OrgBundle
            try:
                bundle = svc.fetch_organisation(rec.source, rec.source_id, principal=pr)
            except Exception:  # noqa: BLE001 - source without detail fetch: store the search record itself
                bundle = OrgBundle(rec)
            return svc.save_bundle(bundle, workspace_id=ws["id"] if ws else None, principal=pr)

        def done(org_id: Any) -> None:
            self.ctx.status_message.emit(f"Saved organisation #{org_id}")
            self.load_orgs()
            self.ctx.data_changed.emit("research")

        self.ctx.run(self, work, done, title="Could not save organisation", busy="Fetching organisation details")

    def save_search(self) -> None:
        q = self.q.text().strip()
        if not q:
            return
        name, ok = QInputDialog.getText(self, "Save search", "Name:", text=q)
        if not ok or not name.strip():
            return
        ws = self.ws_table.selected_row()
        params = {k: v for k, v in (("country", self.country.text().strip()), ("state", self.state.text().strip()),
                                    ("city", self.city.text().strip())) if v}
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.save_search(name.strip(), q, params, workspace_id=ws["id"] if ws else None,
                                                   principal=pr), lambda _: self.load_workspaces(),
                     title="Could not save search")

    # ========================================================= organisations
    def _build_orgs(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        split = QSplitter(Qt.Horizontal)
        self.org_table = DataTable([Column("id", "ID", width=50), Column("name", "Name", width=240),
                                    Column("country", "Country", width=70), Column("status", "Status", width=80),
                                    Column("verification", "Verification", color="state", width=100),
                                    Column("identifiers", "Identifiers")], title="Organisations",
                                   export_name="organisations")
        self.org_table.selection_changed.connect(self._org_selected)
        split.addWidget(self.org_table)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        self.org_title = plain("Select an organisation", "SectionTitle")
        rl.addWidget(self.org_title)
        self.detail_tabs = QTabWidget()
        self.facts = QTreeWidget()
        self.facts.setHeaderLabels(["Field / value", "Source", "Reliability", "Verification", "Retrieved"])
        self.facts.setColumnWidth(0, 300)
        self.facts.itemDoubleClicked.connect(self._open_fact_source)
        self.detail_tabs.addTab(self.facts, "Facts")
        self.rel_table = DataTable([Column("kind", "Relationship", width=110), Column("direction", "Dir", width=70),
                                    Column("other_name", "Organisation", width=200),
                                    Column("percentage", "%", width=50), Column("source", "Source", width=100),
                                    Column("verification", "Verification", color="state", width=90),
                                    Column("start", "Start", width=90)], title="Relationships",
                                   export_name="relationships")
        self.detail_tabs.addTab(self.rel_table, "Relationships")
        self.viz = {}
        for key, label in (("graph", "Graph"), ("tree", "Ownership"), ("map", "Map"), ("timeline", "Timeline")):
            v = make_viz(self.ctx)
            self.viz[key] = v
            self.detail_tabs.addTab(v, label)
        self.detail_tabs.currentChanged.connect(lambda _: self._load_viz())
        rl.addWidget(self.detail_tabs, 1)
        row = QHBoxLayout()
        self.geocode_btn = QPushButton("Geocode addresses")
        self.geocode_btn.setToolTip("Look up coordinates for the organisation's addresses (Nominatim; requires "
                                    "http.contact)")
        self.geocode_btn.clicked.connect(self.geocode)
        self.add_ws_btn = QPushButton("Add to workspace…")
        self.add_ws_btn.clicked.connect(self.add_to_workspace)
        self.delete_org_btn = QPushButton("Delete")
        self.delete_org_btn.clicked.connect(self.delete_org)
        gate(self.ctx, "research:run", self.geocode_btn, self.add_ws_btn)
        gate(self.ctx, "data:delete", self.delete_org_btn)
        row.addWidget(self.geocode_btn)
        row.addWidget(self.add_ws_btn)
        row.addStretch(1)
        row.addWidget(self.delete_org_btn)
        rl.addLayout(row)
        split.addWidget(right)
        split.setSizes([460, 700])
        lay.addWidget(split, 1)
        return w

    def load_orgs(self) -> None:
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.list_organisations(limit=1000, principal=pr), self.org_table.set_rows,
                     title="Could not load organisations")

    def _org_selected(self, row: Any) -> None:
        if row:
            self.show_org(int(row["id"]))

    def show_org(self, org_id: int) -> None:
        self.current_org = org_id
        svc, pr = self.svc, self.ctx.principal

        def done(org: dict) -> None:
            self.org_title.setText(f"{org['name']}  ·  {org.get('country') or ''}  ·  {org.get('verification')}")
            self.fill_facts(org)
            self.rel_table.set_rows(org.get("relationships", []))
            self._load_viz()

        self.ctx.run(self, lambda: svc.get_organisation(org_id, principal=pr), done,
                     title="Could not load organisation")

    def fill_facts(self, org: dict) -> None:
        self.facts.clear()
        conflicts = {c["field"] for c in org.get("conflicts", [])}
        for field, values in sorted(org.get("facts", {}).items()):
            label = field + ("   ⚠ conflicting values" if field in conflicts else "")
            top = QTreeWidgetItem([label, f"{len(values)} value(s)", "", "", ""])
            if field in conflicts:
                from PySide6.QtGui import QColor as _QColor

                from ..theme import readable as _readable
                top.setForeground(0, _QColor(_readable("#d29922")))
                top.setToolTip(0, "Sources disagree on this single-valued field – both values are kept.")
            for v in values:
                it = QTreeWidgetItem([fmt_value(v.get("value")), str(v.get("source") or ""),
                                      fmt_value(v.get("reliability")), str(v.get("verification") or ""),
                                      fmt_value(v.get("retrieved_at"))])
                it.setData(0, Qt.UserRole, v.get("source_url") or "")
                it.setToolTip(0, f"Source URL: {v.get('source_url') or 'n/a'} (double-click to open)")
                from PySide6.QtGui import QColor
                c = STATE_COLORS.get(str(v.get("verification")))
                if c:
                    from ..theme import readable
                    it.setForeground(3, QColor(readable(c)))
                top.addChild(it)
            self.facts.addTopLevelItem(top)
            top.setExpanded(field in conflicts or len(values) <= 3)

    def _open_fact_source(self, item: QTreeWidgetItem, _col: int) -> None:
        url = item.data(0, Qt.UserRole)
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            from PySide6.QtCore import QUrl
            from PySide6.QtGui import QDesktopServices
            QDesktopServices.openUrl(QUrl(url))

    def _load_viz(self) -> None:
        if self.current_org is None:
            return
        idx = self.detail_tabs.currentIndex()
        key = {2: "graph", 3: "tree", 4: "map", 5: "timeline"}.get(idx)
        if not key:
            return
        org_id, svc, pr, theme = self.current_org, self.svc, self.ctx.principal, viz_theme(self.ctx)

        def work() -> str:
            from webcheck_pro import viz
            if key == "graph":
                d = svc.relationship_graph(org_id, principal=pr)
                return viz.build_graph_html(d["nodes"], d["edges"], groups=d.get("groups"), arrows=True,
                                            title="Organisation relationships", theme=theme, inline=False)
            if key == "tree":
                return viz.build_ownership_tree_html(svc.ownership_tree(org_id, principal=pr), theme=theme,
                                                     inline=False)
            if key == "map":
                return viz.build_map_html(svc.locations([org_id], principal=pr), title="Locations", theme=theme,
                                          inline=False)
            return viz.build_timeline_html(svc.timeline(org_id, principal=pr), title="Timeline", theme=theme,
                                           inline=False)

        self.ctx.run(self, work, self.viz[key].show_html, title="Could not build visualisation")

    def geocode(self) -> None:
        if self.current_org is None:
            return
        oid, svc, pr = self.current_org, self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.geocode_organisation(oid, principal=pr),
                     lambda n: (self.ctx.status_message.emit(f"Geocoded {n} address(es)"), self.show_org(oid)),
                     title="Geocoding failed")

    def add_to_workspace(self) -> None:
        if self.current_org is None:
            return
        names = [f"{w['id']}: {w['name']}" for w in self.ws_table.model.rows]
        if not names:
            QMessageBox.information(self, "Workspaces", "Create a workspace first (Workspaces tab).")
            return
        choice, ok = QInputDialog.getItem(self, "Add to workspace", "Workspace:", names, 0, False)
        if not ok:
            return
        ws_id = int(choice.split(":")[0])
        oid, svc, pr = self.current_org, self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.add_to_workspace(ws_id, "organisation", str(oid), principal=pr),
                     lambda _: self.load_workspaces(), title="Could not add to workspace")

    def delete_org(self) -> None:
        if self.current_org is None:
            return
        if QMessageBox.question(self, "Delete organisation", "Delete this organisation and all its facts?") \
                != QMessageBox.Yes:
            return
        oid, svc, pr = self.current_org, self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.delete_organisation(oid, principal=pr), lambda _: self.load_orgs(),
                     title="Could not delete organisation")

    # ============================================================ workspaces
    def _build_workspaces(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.new_ws_btn = QPushButton("New workspace…")
        self.new_ws_btn.clicked.connect(self.new_workspace)
        self.run_ss_btn = QPushButton("Run saved search")
        self.run_ss_btn.clicked.connect(self.run_saved_search)
        gate(self.ctx, "research:run", self.new_ws_btn, self.run_ss_btn)
        bar.addWidget(self.new_ws_btn)
        bar.addWidget(self.run_ss_btn)
        bar.addStretch(1)
        lay.addLayout(bar)
        split = QSplitter(Qt.Horizontal)
        self.ws_table = DataTable([Column("id", "ID", width=50), Column("name", "Workspace", width=200),
                                   Column("owner", "Owner", width=90), Column("access", "Access", width=70),
                                   Column("items", "Items", width=60), Column("description", "Description")],
                                  title="Workspaces", export_name="workspaces")
        self.ws_table.selection_changed.connect(self._ws_selected)
        split.addWidget(self.ws_table)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        rl.addWidget(plain("Items", "SectionTitle"))
        self.ws_items = DataTable([Column("type", "Type", width=100), Column("ref", "Reference", width=120),
                                   Column("note", "Note", width=200), Column("added_by", "Added by", width=90),
                                   Column("created_at", "Added")], title="Workspace items", export_name="ws_items")
        self.ws_items.row_activated.connect(self._open_ws_item)
        rl.addWidget(self.ws_items, 2)
        rl.addWidget(plain("Saved searches", "SectionTitle"))
        self.ss_table = DataTable([Column("id", "ID", width=50), Column("name", "Name", width=160),
                                   Column("query", "Query", width=200), Column("params", "Filters")],
                                  title="Saved searches", export_name="saved_searches")
        rl.addWidget(self.ss_table, 1)
        split.addWidget(right)
        lay.addWidget(split, 1)
        return w

    def load_workspaces(self) -> None:
        svc, pr = self.svc, self.ctx.principal

        def load() -> tuple:
            return svc.list_workspaces(principal=pr), svc.list_saved_searches(principal=pr)

        def done(res: tuple) -> None:
            self.ws_table.set_rows(res[0])
            if not self.ws_table.selected_row():
                self.ss_table.set_rows(res[1])

        self.ctx.run(self, load, done, title="Could not load workspaces")

    def _ws_selected(self, ws: Any) -> None:
        if not ws:
            return
        svc, pr = self.svc, self.ctx.principal

        def done(d: dict) -> None:
            self.ws_items.set_rows(d["items"])
            self.ss_table.set_rows(d["saved_searches"])

        self.ctx.run(self, lambda: svc.get_workspace(ws["id"], principal=pr), done, title="Could not open workspace")

    def open_workspace(self, ws_id: int) -> None:
        self.tabs.setCurrentIndex(2)
        if not self.ws_table.select_where(lambda r: r["id"] == ws_id):
            self.load_workspaces()

    def _open_ws_item(self, item: Any) -> None:
        if item.get("type") == "organisation" and str(item.get("ref", "")).isdigit():
            self.tabs.setCurrentIndex(1)
            oid = int(item["ref"])
            if not self.org_table.select_where(lambda r: r["id"] == oid):
                self.show_org(oid)

    def new_workspace(self) -> None:
        name, ok = QInputDialog.getText(self, "New workspace", "Name:")
        if not ok or not name.strip():
            return
        purpose, _ = QInputDialog.getText(self, "New workspace", "Purpose of this authorised research:")
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.create_workspace(name.strip(), purpose=purpose or "", principal=pr),
                     lambda _: (self.load_workspaces(), self.ctx.data_changed.emit("workspaces")),
                     title="Could not create workspace")

    def run_saved_search(self) -> None:
        ss = self.ss_table.selected_row()
        if not ss:
            return
        svc, pr = self.svc, self.ctx.principal
        self.tabs.setCurrentIndex(0)
        self.q.setText(ss["query"])

        def done(outcome: Any) -> None:
            self.outcome = outcome
            self.show_source_states([{"source": r.source, "label": r.label, "state": r.state, "message": r.message,
                                      "count": len(r.records)} for r in outcome.results.values()])
            self.search_results.set_rows([{"source": r.source, "source_id": r.source_id, "name": r.name,
                                           "jurisdiction": r.jurisdiction or r.country, "status": r.status,
                                           "identifiers": r.identifiers, "verification": r.verification,
                                           "_record": r} for r in outcome.records])

        self.ctx.run(self, lambda: svc.run_saved_search(ss["id"], principal=pr), done, title="Saved search failed")

    # =========================================================== directories
    def _build_directories(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.addWidget(plain("Professional associations, licensing boards and faculty directories registered by an "
                            "administrator (CLI: research-directory add). Only explicitly requested pages under the "
                            "allowed paths are fetched; robots.txt is honoured.", "Muted", wrap=True))
        bar = QHBoxLayout()
        self.dir_fetch_btn = QPushButton("Fetch page…")
        self.dir_fetch_btn.clicked.connect(self.fetch_directory_page)
        self.dir_remove_btn = QPushButton("Remove directory")
        self.dir_remove_btn.clicked.connect(self.remove_directory)
        gate(self.ctx, "research:run", self.dir_fetch_btn)
        gate(self.ctx, "settings:manage", self.dir_remove_btn)
        bar.addWidget(self.dir_fetch_btn)
        bar.addStretch(1)
        bar.addWidget(self.dir_remove_btn)
        lay.addLayout(bar)
        self.dir_table = DataTable([Column("name", "Name", width=120), Column("label", "Label", width=180),
                                    Column("base_url", "Base URL", width=200),
                                    Column("allowed_paths", "Allowed paths", width=160),
                                    Column("personal_data", "Personal data", width=90),
                                    Column("enabled", "Enabled", width=60), Column("reliability", "Reliability", width=70),
                                    Column("terms_acknowledged_by", "Terms acknowledged by")],
                                   title="Approved directories", export_name="directories")
        lay.addWidget(self.dir_table, 1)
        return w

    def load_directories(self) -> None:
        self.ctx.run(self, self.svc.list_directories, self.dir_table.set_rows, title="Could not list directories")

    def fetch_directory_page(self) -> None:
        d = self.dir_table.selected_row()
        if not d:
            return
        url, ok = QInputDialog.getText(self, "Fetch directory page", f"URL under {d['base_url']}:", text=d["base_url"])
        if not ok or not url.strip():
            return
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.fetch_directory_page(d["name"], url.strip(), principal=pr),
                     lambda res: (self.ctx.status_message.emit("Directory page fetched"), self.load_orgs()),
                     title="Directory fetch failed")

    def remove_directory(self) -> None:
        d = self.dir_table.selected_row()
        if not d or QMessageBox.question(self, "Remove directory", f"Remove directory '{d['name']}'?") \
                != QMessageBox.Yes:
            return
        svc, pr = self.svc, self.ctx.principal
        self.ctx.run(self, lambda: svc.remove_directory(d["name"], principal=pr), lambda _: self.load_directories(),
                     title="Could not remove directory")

    # ================================================================ refresh
    def on_show(self, arg: Any = None) -> None:
        super().on_show(arg)
        if isinstance(arg, dict) and arg.get("workspace"):
            self.open_workspace(int(arg["workspace"]))

    def refresh(self) -> None:
        if self.outcome is None:
            self.load_sources()
        self.load_orgs()
        self.load_workspaces()
        self.load_directories()

"""Search & Analysis: advanced query language over all record types with confidence + explanations,
entity-resolution review queue (human verification: confirm / reject), conflicting-information list."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QInputDialog, QLineEdit, QPushButton, QSplitter,
                               QTabWidget, QTextBrowser, QVBoxLayout, QWidget)

from ..tables import Column, DataTable, fmt_value
from .base import Page, esc, gate, kv_html, plain

SYNTAX_HELP = """<h3>Query syntax</h3>
<ul>
<li><code>acme AND (energy OR solar)</code> – boolean operators (upper case); adjacent terms are AND</li>
<li><code>-term</code> / <code>NOT term</code> – exclude</li>
<li><code>"exact phrase"</code>, <code>prefix*</code></li>
<li><code>acme~1</code> – fuzzy match (edit distance), alternative spellings and aliases are expanded</li>
<li><code>country:GB</code>, <code>source:gleif</code>, <code>verified:true</code> – field filters</li>
<li><code>confidence:&gt;0.7</code> – numeric comparisons</li>
<li><code>near:51.5,-0.12,25km</code> – geographic radius filter (records with coordinates)</li>
<li><code>sort:confidence</code>, <code>sort:-updated</code></li>
</ul>
<p>Results show a confidence score with an explanation of how it was computed and the source of every
fact. Unconfirmed information is kept separate from verified facts.</p>"""


class AnalysisPage(Page):
    key = "analysis"
    title = "Search & Analysis"
    subtitle = "Cross-source search with confidence scoring, entity resolution with human review, conflicts."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.svc = ctx.service("analysis")
        self.add_header_button("Refresh", self.refresh)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_search(), "Search")
        self.tabs.addTab(self._build_review(), "Review queue")
        self.tabs.addTab(self._build_conflicts(), "Conflicts")
        self.root.addWidget(self.tabs, 1)

    # ================================================================ search
    def _build_search(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.query = QLineEdit()
        self.query.setPlaceholderText('Query – e.g. "acme holdings"~1 country:GB  (F1 for syntax help)')
        self.query.returnPressed.connect(self.search)
        self.types = QComboBox()
        self.types.addItem("All record types", None)
        go = QPushButton("Search")
        go.setObjectName("PrimaryButton")
        go.clicked.connect(self.search)
        help_btn = QPushButton("Syntax help")
        help_btn.setShortcut("F1")
        help_btn.clicked.connect(lambda: self.detail.setHtml(SYNTAX_HELP))
        bar.addWidget(self.query, 1)
        bar.addWidget(self.types)
        bar.addWidget(go)
        bar.addWidget(help_btn)
        lay.addLayout(bar)
        self.search_info = plain("", "Muted")
        lay.addWidget(self.search_info)
        split = QSplitter(Qt.Horizontal)
        self.results = DataTable([Column("title", "Title", width=260), Column("namespace", "Type", width=110),
                                  Column("confidence", "Confidence", width=80), Column("verified", "Verified", width=70),
                                  Column("score", "Score", width=60), Column("entity", "Entity", hidden=True),
                                  Column("sources", "Sources", getter=lambda r: [p.get("source") for p in
                                                                                  (r.get("provenance") or [])
                                                                                  if isinstance(p, dict)]),
                                  Column("updated_at", "Updated", width=140)], title="Search results",
                                 export_name="search_results")
        self.results.selection_changed.connect(self.show_result)
        split.addWidget(self.results)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(True)
        self.detail.setHtml(SYNTAX_HELP)
        split.addWidget(self.detail)
        split.setSizes([640, 480])
        lay.addWidget(split, 1)
        return w

    def search(self) -> None:
        q = self.query.text().strip()
        rt = self.types.currentData()
        svc, user = self.svc, self.ctx.username

        def done(res: dict) -> None:
            warn = "; ".join(res.get("warnings") or [])
            self.search_info.setText(f"{res['total']}{'+' if res.get('total_is_estimate') else ''} results in "
                                     f"{res.get('took_ms', 0):.0f} ms – expanded: {res.get('expanded', '')}"
                                     + (f" – {warn}" if warn else ""))
            self.results.set_rows(res["results"])

        self.ctx.run(self, lambda: svc.search(q, [rt] if rt else None, page_size=200, actor=user), done,
                     title="Search failed")

    def show_result(self, r: Any) -> None:
        if not r:
            return
        expl = r.get("explanation") or {}
        expl_html = kv_html(expl.items()) if isinstance(expl, dict) else f"<p>{esc(fmt_value(expl))}</p>"
        prov = "".join(f"<li>{esc(str(p.get('source', '')))} – {esc(str(p.get('url', '') or ''))} "
                       f"(reliability {esc(fmt_value(p.get('reliability')))}, {esc(fmt_value(p.get('retrieved_at')))})"
                       f"</li>" for p in (r.get("provenance") or []) if isinstance(p, dict))
        facts = r.get("facts") or {}
        fact_rows = []
        if isinstance(facts, dict):
            for group in ("verified", "unconfirmed"):
                vals = facts.get(group) if isinstance(facts.get(group), dict) else None
                if vals:
                    fact_rows.append(f"<h4>{group.capitalize()} facts</h4>")
                    fact_rows.append(kv_html((k, fmt_value([x.get("value") if isinstance(x, dict) else x
                                                            for x in (v if isinstance(v, list) else [v])]))
                                             for k, v in vals.items()))
            if not fact_rows:
                fact_rows.append(kv_html((k, fmt_value(v)) for k, v in facts.items()))
        self.detail.setHtml(f"<h3>{esc(str(r.get('title') or ''))}</h3>"
                            f"<p>{r.get('snippet_html') or ''}</p>"
                            f"<h4>Confidence {esc(fmt_value(r.get('confidence')))}</h4>{expl_html}"
                            f"<h4>Sources</h4><ul>{prov}</ul>" + "".join(fact_rows))

    # ================================================================ review
    def _build_review(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.cand_status = QComboBox()
        self.cand_status.addItems(["pending", "confirmed", "rejected", "all"])
        self.cand_status.currentIndexChanged.connect(self.load_candidates)
        self.resolve_btn = QPushButton("Find duplicates")
        self.resolve_btn.setToolTip("Run entity resolution: strong identifiers link automatically, everything "
                                    "else is queued here for human review")
        self.resolve_btn.clicked.connect(self.run_resolution)
        self.confirm_btn = QPushButton("Confirm match")
        self.confirm_btn.setObjectName("PrimaryButton")
        self.confirm_btn.clicked.connect(lambda: self.decide(True))
        self.reject_btn = QPushButton("Reject")
        self.reject_btn.clicked.connect(lambda: self.decide(False))
        for b in (self.cand_status, self.resolve_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        bar.addWidget(self.confirm_btn)
        bar.addWidget(self.reject_btn)
        gate(self.ctx, "data:read", self.resolve_btn)
        gate(self.ctx, "research:run", self.confirm_btn, self.reject_btn)
        lay.addLayout(bar)
        split = QSplitter(Qt.Horizontal)
        self.cands = DataTable([Column("id", "ID", width=50), Column("score", "Score", width=60),
                                Column("a", "Record A", getter=lambda r: (r.get("record_a") or {}).get("title"),
                                       width=220),
                                Column("a_src", "Source A", getter=lambda r: (r.get("record_a") or {}).get("source"),
                                       width=100),
                                Column("b", "Record B", getter=lambda r: (r.get("record_b") or {}).get("title"),
                                       width=220),
                                Column("b_src", "Source B", getter=lambda r: (r.get("record_b") or {}).get("source"),
                                       width=100),
                                Column("status", "Status", color="state", width=90),
                                Column("reviewer", "Reviewer")], title="Entity resolution candidates",
                               export_name="er_candidates")
        self.cands.selection_changed.connect(self.show_candidate)
        split.addWidget(self.cands)
        self.cand_detail = QTextBrowser()
        split.addWidget(self.cand_detail)
        split.setSizes([700, 420])
        lay.addWidget(split, 1)
        return w

    def load_candidates(self) -> None:
        st = self.cand_status.currentText()
        self.ctx.run(self, lambda: self.svc.list_candidates(None if st == "all" else st, limit=500),
                     self.cands.set_rows, title="Could not load review queue")

    def show_candidate(self, c: Any) -> None:
        if not c:
            self.cand_detail.clear()
            return
        def rec(r: dict | None) -> str:
            if not r:
                return "<p>(record removed)</p>"
            return (f"<h4>{esc(str(r.get('title') or ''))}</h4>" +
                    kv_html([("Source", r.get("source")), ("Country", r.get("country")),
                             ("Identifiers", fmt_value(r.get("identifiers"))), ("Confidence",
                                                                                fmt_value(r.get("confidence")))]))
        expl = c.get("explanation")
        expl_html = kv_html(expl.items()) if isinstance(expl, dict) else \
            "<ul>" + "".join(f"<li>{esc(fmt_value(x))}</li>" for x in (expl or [])) + "</ul>"
        self.cand_detail.setHtml(f"<h3>Candidate #{c['id']} – score {esc(fmt_value(c.get('score')))}</h3>"
                                 f"{rec(c.get('record_a'))}{rec(c.get('record_b'))}<h4>Why</h4>{expl_html}"
                                 f"<p><i>Confirming links both records to one entity. Nothing is merged without "
                                 f"your decision.</i></p>")

    def decide(self, confirm: bool) -> None:
        c = self.cands.selected_row()
        if not c:
            return
        note, ok = QInputDialog.getText(self, "Confirm match" if confirm else "Reject match", "Note (optional):")
        if not ok:
            return
        svc, user = self.svc, self.ctx.username
        fn = svc.confirm_candidate if confirm else svc.reject_candidate
        self.ctx.run(self, lambda: fn(c["id"], actor=user, note=note), lambda _: self.load_candidates(),
                     title="Review decision failed")

    def run_resolution(self) -> None:
        svc, user = self.svc, self.ctx.username
        self.ctx.run(self, lambda: svc.resolve_now("organisation", actor=user),
                     lambda res: (self.ctx.status_message.emit(f"Entity resolution: {res}"), self.load_candidates()),
                     title="Entity resolution failed", busy="Resolving entities")

    # ============================================================= conflicts
    def _build_conflicts(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.detect_btn = QPushButton("Detect conflicts")
        self.detect_btn.clicked.connect(self.detect_conflicts)
        self.pick_btn = QPushButton("Pick correct value…")
        self.pick_btn.clicked.connect(lambda: self.resolve_conflict("pick"))
        self.valid_btn = QPushButton("All values valid")
        self.valid_btn.clicked.connect(lambda: self.resolve_conflict("all_valid"))
        self.dismiss_btn = QPushButton("Dismiss")
        self.dismiss_btn.clicked.connect(lambda: self.resolve_conflict("dismiss"))
        bar.addWidget(self.detect_btn)
        bar.addStretch(1)
        for b in (self.pick_btn, self.valid_btn, self.dismiss_btn):
            bar.addWidget(b)
        gate(self.ctx, "research:run", self.pick_btn, self.valid_btn, self.dismiss_btn)
        lay.addLayout(bar)
        self.conflicts = DataTable([Column("id", "ID", width=50), Column("severity", "Severity", color="severity",
                                                                         width=80),
                                    Column("entity", "Entity", width=200), Column("field", "Field", width=110),
                                    Column("values", "Conflicting values", getter=lambda r: [
                                        f"{v.get('value')} ({v.get('source')})" if isinstance(v, dict) else v
                                        for v in (r.get("values") or [])], width=360),
                                    Column("status", "Status", color="state", width=80),
                                    Column("resolution", "Resolution")], title="Conflicts", export_name="conflicts")
        lay.addWidget(self.conflicts, 1)
        return w

    def load_conflicts(self) -> None:
        self.ctx.run(self, lambda: self.svc.list_conflicts(None, limit=500), self.conflicts.set_rows,
                     title="Could not load conflicts")

    def detect_conflicts(self) -> None:
        svc, user = self.svc, self.ctx.username
        self.ctx.run(self, lambda: svc.detect_conflicts(actor=user), lambda _: self.load_conflicts(),
                     title="Conflict detection failed")

    def resolve_conflict(self, action: str) -> None:
        c = self.conflicts.selected_row()
        if not c:
            return
        value = None
        if action == "pick":
            vals = [str(v.get("value")) if isinstance(v, dict) else str(v) for v in c.get("values") or []]
            if not vals:
                return
            value, ok = QInputDialog.getItem(self, "Pick value", f"Correct value for {c['field']}:", vals, 0, False)
            if not ok:
                return
        svc, user = self.svc, self.ctx.username
        self.ctx.run(self, lambda: svc.resolve_conflict(c["id"], action, actor=user, value=value),
                     lambda _: self.load_conflicts(), title="Could not resolve conflict")

    def refresh(self) -> None:
        def types_done(names: list[str]) -> None:
            cur = self.types.currentData()
            self.types.clear()
            self.types.addItem("All record types", None)
            for n in names:
                self.types.addItem(n, n)
            self.types.setCurrentIndex(max(0, self.types.findData(cur)))
        self.ctx.run(self, lambda: sorted(getattr(self.svc, "_namespaces", {}).keys()), types_done)
        self.load_candidates()
        self.load_conflicts()

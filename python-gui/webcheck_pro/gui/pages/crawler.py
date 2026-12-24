"""Crawler: start authorised crawls (depth / scope / rate / robots), live progress, crawl reports (pages,
broken links, redirects, duplicates, SEO issues, sitemaps, structured data), change detection between
crawls and full-text search over crawled pages."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDoubleSpinBox, QFormLayout, QGroupBox, QHBoxLayout, QLineEdit,
                               QMessageBox, QProgressBar, QPushButton, QSpinBox, QSplitter, QTabWidget, QTextBrowser,
                               QVBoxLayout, QWidget)

from ..tables import Column, DataTable, fmt_value
from .base import Page, card, esc, gate, plain

REPORT_TABS = [("pages", "Pages"), ("broken_links", "Broken links"), ("redirects", "Redirects"),
               ("duplicates", "Duplicates"), ("issues", "SEO issues"), ("sitemap", "Sitemap"),
               ("structured_data", "Structured data")]


def _columns_for(rows: list[dict]) -> list[Column]:
    keys: list[str] = []
    for r in rows[:50]:
        for k in r:
            if k not in keys:
                keys.append(k)
    return [Column(k, color="severity" if k == "severity" else ("state" if k == "status_text" else None),
                   width=320 if k in ("url", "final_url", "source") else None) for k in keys] or [Column("url")]


class CrawlerPage(Page):
    key = "crawler"
    title = "Crawler"
    subtitle = "Authorised, polite website crawling: robots.txt, sitemaps, broken links, duplicates, changes."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.svc = ctx.service("crawler")
        self.current_crawl: int | None = None
        self.add_header_button("Refresh", self.refresh)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_crawls(), "Crawls")
        self.tabs.addTab(self._build_report(), "Report")
        self.tabs.addTab(self._build_changes(), "Changes")
        self.tabs.addTab(self._build_search(), "Search pages")
        self.root.addWidget(self.tabs, 1)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self._poll)

    # ================================================================ crawls
    def _build_crawls(self) -> QWidget:
        w = QWidget()
        lay = QHBoxLayout(w)
        form_box = QGroupBox("New crawl")
        form_box.setMaximumWidth(380)
        form = QFormLayout(form_box)
        cfg = self.ctx.platform.config.crawler
        self.seed = QLineEdit()
        self.seed.setPlaceholderText("https://www.example.com/")
        self.depth = QSpinBox()
        self.depth.setRange(0, 50)
        self.depth.setValue(int(getattr(cfg, "max_depth", 3) or 3))
        self.max_pages = QSpinBox()
        self.max_pages.setRange(1, 1_000_000)
        self.max_pages.setValue(int(getattr(cfg, "max_pages", 500) or 500))
        self.rate = QDoubleSpinBox()
        self.rate.setRange(0.05, 50)
        self.rate.setSingleStep(0.5)
        self.rate.setValue(float(getattr(cfg, "rate", 1.0) or 1.0))
        self.rate.setSuffix(" req/s")
        self.conc = QSpinBox()
        self.conc.setRange(1, 32)
        self.conc.setValue(int(getattr(cfg, "concurrency", 4) or 4))
        self.allowed = QLineEdit()
        self.allowed.setPlaceholderText("extra in-scope hosts, comma separated")
        self.exclude = QLineEdit()
        self.exclude.setPlaceholderText("exclude URL regexes, comma separated")
        self.subdomains = QCheckBox("Include subdomains")
        self.external = QCheckBox("Check external links")
        self.robots = QCheckBox("Respect robots.txt")
        self.robots.setChecked(True)
        self.owner = QCheckBox("I own this site (required to ignore robots.txt)")
        self.owner.setObjectName("AuthCheck")
        self.authorised = QCheckBox("I am authorised to crawl this site")
        self.authorised.setObjectName("AuthCheck")
        self.private = QCheckBox("Allow private/internal addresses (I own or am authorised to test this network)")
        self.private.setObjectName("AuthCheck")
        self.private.setToolTip("Needed to crawl localhost / intranet sites. Only available after confirming that "
                                "you own the site.")
        self.private.setEnabled(False)
        self.owner.toggled.connect(self._owner_toggled)
        form.addRow("Seed URL", self.seed)
        form.addRow("Max depth", self.depth)
        form.addRow("Max pages", self.max_pages)
        form.addRow("Rate limit", self.rate)
        form.addRow("Concurrency", self.conc)
        form.addRow("Allowed hosts", self.allowed)
        form.addRow("Exclude", self.exclude)
        form.addRow(self.subdomains)
        form.addRow(self.external)
        form.addRow(self.robots)
        form.addRow(self.owner)
        form.addRow(self.authorised)
        form.addRow(self.private)
        self.start_btn = QPushButton("Start crawl")
        self.start_btn.setObjectName("PrimaryButton")
        self.start_btn.clicked.connect(self.start_crawl)
        form.addRow(self.start_btn)
        gate(self.ctx, "crawl:run", self.start_btn)
        lay.addWidget(form_box)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        bar = QHBoxLayout()
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.cancel_crawl)
        self.resume_btn = QPushButton("Resume")
        self.resume_btn.clicked.connect(self.resume_crawl)
        self.delete_btn = QPushButton("Delete")
        self.delete_btn.clicked.connect(self.delete_crawl)
        self.report_btn = QPushButton("Open report")
        self.report_btn.clicked.connect(lambda: self.open_report())
        for b in (self.report_btn, self.cancel_btn, self.resume_btn, self.delete_btn):
            bar.addWidget(b)
        bar.addStretch(1)
        gate(self.ctx, "crawl:run", self.cancel_btn, self.resume_btn)
        gate(self.ctx, "data:delete", self.delete_btn)
        rl.addLayout(bar)
        self.crawls = DataTable([Column("id", "ID", width=50), Column("site", "Site", width=180),
                                 Column("status", "Status", color="state", width=90),
                                 Column("pages", "Pages", width=60), Column("started_by", "By", width=80),
                                 Column("started_at", "Started", width=140),
                                 Column("duration_s", "Duration (s)", width=90), Column("error", "Error")],
                                title="Crawls", export_name="crawls")
        self.crawls.row_activated.connect(lambda r: self.open_report(r["id"]))
        self.crawls.selection_changed.connect(self._crawl_selected)
        rl.addWidget(self.crawls, 1)
        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        rl.addWidget(self.progress)
        self.progress_label = plain("", "Muted")
        rl.addWidget(self.progress_label)
        lay.addWidget(right, 1)
        return w

    def _owner_toggled(self, on: bool) -> None:
        self.private.setEnabled(on)
        if not on:
            self.private.setChecked(False)

    @staticmethod
    def _supports_private_seeds() -> bool:
        try:
            import dataclasses

            from webcheck_pro.crawler.config import CrawlConfig
            return any(f.name == "allow_private_seeds" for f in dataclasses.fields(CrawlConfig))
        except Exception:  # noqa: BLE001 - older crawler without the option
            return False

    def build_config(self) -> dict[str, Any]:
        split = lambda s: [x.strip() for x in s.split(",") if x.strip()]  # noqa: E731
        return {"max_depth": self.depth.value(), "max_pages": self.max_pages.value(), "rate": self.rate.value(),
                "concurrency": self.conc.value(), "allowed_domains": split(self.allowed.text()),
                "exclude_patterns": split(self.exclude.text()), "include_subdomains": self.subdomains.isChecked(),
                "check_external": self.external.isChecked(), "respect_robots": self.robots.isChecked(),
                "authorized_owner": self.owner.isChecked(),
                **({"allow_private_seeds": self.private.isChecked() and self.owner.isChecked()}
                   if self._supports_private_seeds() else {})}

    def start_crawl(self) -> None:
        seed = self.seed.text().strip()
        if not seed:
            return
        if not self.authorised.isChecked():
            QMessageBox.warning(self, "Authorisation required",
                                "Confirm that you are authorised to crawl this site before starting.")
            return
        if not self.robots.isChecked() and not self.owner.isChecked():
            QMessageBox.warning(self, "robots.txt", "Ignoring robots.txt is only allowed for sites you own.")
            return
        kw = self.build_config()
        svc, pr = self.svc, self.ctx.principal

        def work() -> tuple[int, int]:
            return svc.start_crawl_ex(svc.make_config(seed, **kw), pr)

        def done(res: tuple) -> None:
            cid, jid = res
            self.current_crawl = cid
            self.ctx.status_message.emit(f"Crawl #{cid} queued (job #{jid})")
            self.ctx.data_changed.emit("jobs")
            self.refresh()
            self.timer.start()

        self.ctx.run(self, work, done, title="Could not start crawl")

    def _crawl_selected(self, r: Any) -> None:
        if r:
            self.current_crawl = int(r["id"])
            self._poll()

    def _poll(self) -> None:
        cid = self.current_crawl
        if cid is None:
            return
        svc, jobs = self.svc, self.ctx.platform.jobs

        def load() -> tuple:
            c = svc.get_crawl(cid)
            j = jobs.get(c["job_id"]) if c.get("job_id") else None
            return c, j

        def done(res: tuple) -> None:
            c, j = res
            if j is not None:
                self.progress.setValue(int((j.progress or 0) * 1000))
                self.progress_label.setText(f"Crawl #{c['id']} {c['status']}: {j.progress_message or ''}")
            else:
                self.progress_label.setText(f"Crawl #{c['id']} {c['status']}")
            if c["status"] in ("completed", "failed", "cancelled"):
                if self.timer.isActive():
                    self.timer.stop()
                    self.refresh()
                if c["status"] == "completed":
                    self.progress.setValue(1000)

        self.ctx.run(self, load, done, on_error=lambda e: self.timer.stop())

    def _selected_id(self) -> int | None:
        r = self.crawls.selected_row()
        return int(r["id"]) if r else self.current_crawl

    def cancel_crawl(self) -> None:
        cid = self._selected_id()
        if cid is not None:
            self.ctx.run(self, lambda: self.svc.cancel_crawl(cid, self.ctx.principal), lambda _: self.refresh(),
                         title="Cancel failed")

    def resume_crawl(self) -> None:
        cid = self._selected_id()
        if cid is not None:
            self.ctx.run(self, lambda: self.svc.resume_crawl(cid, self.ctx.principal),
                         lambda _: (self.refresh(), self.timer.start()), title="Resume failed")

    def delete_crawl(self) -> None:
        cid = self._selected_id()
        if cid is None or QMessageBox.question(self, "Delete crawl", f"Delete crawl #{cid} and its pages?") \
                != QMessageBox.Yes:
            return
        self.ctx.run(self, lambda: self.svc.delete_crawl(cid, self.ctx.principal), lambda _: self.refresh(),
                     title="Delete failed")

    # ================================================================ report
    def _build_report(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.report_title = plain("Open a crawl to see its report", "SectionTitle")
        lay.addWidget(self.report_title)
        cards = QHBoxLayout()
        self.cards = {}
        for k, label in (("pages", "Pages"), ("broken_links", "Broken links"), ("redirects", "Redirects"),
                         ("exact_duplicate_groups", "Duplicate groups"), ("issues", "Issues"),
                         ("sitemap_orphans", "Sitemap orphans")):
            f, v = card(label, "–")
            self.cards[k] = v
            cards.addWidget(f)
        lay.addLayout(cards)
        self.report_tabs = QTabWidget()
        self.report_tables: dict[str, DataTable] = {}
        for kind, label in REPORT_TABS:
            t = DataTable([Column("url")], title=label, export_name=f"crawl_{kind}")
            self.report_tables[kind] = t
            self.report_tabs.addTab(t, label)
        self.robots_view = QTextBrowser()
        self.report_tabs.addTab(self.robots_view, "robots.txt")
        lay.addWidget(self.report_tabs, 1)
        return w

    def open_report(self, crawl_id: int | None = None) -> None:
        cid = crawl_id or self._selected_id()
        if cid is None:
            return
        self.current_crawl = cid
        self.tabs.setCurrentIndex(1)
        svc = self.svc

        def load() -> tuple:
            rep = svc.get_crawl_report(cid)
            rows = {k: svc.export_rows(cid, k) for k, _ in REPORT_TABS}
            return rep, rows

        def done(res: tuple) -> None:
            rep, rows = res
            c = rep.get("crawl") or {}
            s = rep.get("summary") or {}
            self.report_title.setText(f"Crawl #{cid} – {c.get('site', '')} – {c.get('status', '')}")
            for k, v in self.cards.items():
                v.setText(fmt_value(s.get(k, 0)))
            for k, t in self.report_tables.items():
                t.set_columns(_columns_for(rows[k]))
                t.set_rows(rows[k])
            rb = rep.get("robots") or {}
            self.robots_view.setHtml("<pre>" + esc(fmt_value(rb) if not isinstance(rb, dict) else
                                                   "\n".join(f"{k}: {fmt_value(v)}" for k, v in rb.items())) + "</pre>")

        self.ctx.run(self, load, done, title="Could not load crawl report", busy=f"Loading crawl #{cid}")

    # =============================================================== changes
    def _build_changes(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.diff_a = QComboBox()
        self.diff_b = QComboBox()
        go = QPushButton("Compare")
        go.clicked.connect(self.compare)
        bar.addWidget(plain("Older crawl"))
        bar.addWidget(self.diff_a, 1)
        bar.addWidget(plain("Newer crawl"))
        bar.addWidget(self.diff_b, 1)
        bar.addWidget(go)
        lay.addLayout(bar)
        self.diff_summary = plain("", "Muted")
        lay.addWidget(self.diff_summary)
        split = QSplitter(Qt.Vertical)
        self.diff_table = DataTable([Column("change", "Change", color="state", width=90),
                                     Column("url", "URL", width=380), Column("changed", "Fields changed", width=200),
                                     Column("title_b", "Title")], title="Changes", export_name="crawl_changes")
        self.diff_table.selection_changed.connect(
            lambda r: self.diff_text.setPlainText((r or {}).get("diff") or ""))
        split.addWidget(self.diff_table)
        self.diff_text = QTextBrowser()
        self.diff_text.setObjectName("RawJson")
        split.addWidget(self.diff_text)
        lay.addWidget(split, 1)
        return w

    def compare(self) -> None:
        a, b = self.diff_a.currentData(), self.diff_b.currentData()
        if a is None or b is None:
            return
        svc = self.svc

        def done(d: dict) -> None:
            rows = [{"change": "added", "url": u if isinstance(u, str) else u.get("url")} for u in d["added"]]
            rows += [{"change": "removed", "url": u if isinstance(u, str) else u.get("url")} for u in d["removed"]]
            rows += [{"change": "changed", **c} for c in d["changed"]]
            self.diff_table.set_rows(rows)
            self.diff_summary.setText(", ".join(f"{k}: {v}" for k, v in d["summary"].items()))

        self.ctx.run(self, lambda: svc.diff_crawls(a, b), done, title="Comparison failed")

    # ================================================================ search
    def _build_search(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.sq = QLineEdit()
        self.sq.setPlaceholderText('Full-text search over crawled pages – e.g. pricing AND "free trial"')
        self.sq.returnPressed.connect(self.search)
        go = QPushButton("Search")
        go.clicked.connect(self.search)
        bar.addWidget(self.sq, 1)
        bar.addWidget(go)
        lay.addLayout(bar)
        split = QSplitter(Qt.Horizontal)
        self.sresults = DataTable([Column("title", "Title", width=240), Column("url", "URL", width=320),
                                   Column("site", "Site", width=140), Column("score", "Score", width=60),
                                   Column("updated_at", "Updated")], title="Page search", export_name="page_search")
        self.sresults.selection_changed.connect(
            lambda r: self.snippet.setHtml(f"<h4>{esc(str((r or {}).get('title') or ''))}</h4>"
                                           f"<p>{(r or {}).get('snippet_html') or ''}</p>"))
        split.addWidget(self.sresults)
        self.snippet = QTextBrowser()
        split.addWidget(self.snippet)
        lay.addWidget(split, 1)
        return w

    def search(self) -> None:
        q = self.sq.text().strip()
        if q:
            self.ctx.run(self, lambda: self.svc.search(q, limit=200), lambda res: self.sresults.set_rows(res["items"]),
                         title="Search failed")

    def refresh(self) -> None:
        def done(rows: list[dict]) -> None:
            self.crawls.set_rows(rows)
            for combo in (self.diff_a, self.diff_b):
                cur = combo.currentData()
                combo.clear()
                for r in rows:
                    if r["status"] == "completed":
                        combo.addItem(f"#{r['id']} {r['site']} ({fmt_value(r.get('started_at'))})", r["id"])
                combo.setCurrentIndex(max(0, combo.findData(cur)))
            if self.diff_b.count() > 1 and self.diff_a.currentIndex() == self.diff_b.currentIndex():
                self.diff_a.setCurrentIndex(1)
            if any(r["status"] in ("queued", "running") for r in rows) and not self.timer.isActive():
                self.current_crawl = self.current_crawl or rows[0]["id"]
                self.timer.start()

        self.ctx.run(self, lambda: self.svc.list_crawls(limit=500), done, title="Could not load crawls")

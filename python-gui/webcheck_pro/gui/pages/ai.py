"""AI Assistant: citation-backed Q&A with streaming, clickable citations, explainable confidence, plus
summarise / fact-check / report tabs. Without a configured model the page says "no model configured"
and links to Settings – nothing is simulated."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QComboBox, QFileDialog, QHBoxLayout, QLineEdit, QListWidget, QListWidgetItem,
                               QPlainTextEdit, QPushButton, QSplitter, QTabWidget, QTextBrowser, QVBoxLayout, QWidget)

from ..tables import Column, DataTable, fmt_value
from ..theme import color as _theme_color
from .base import Page, esc, gate, kv_html, plain


def _muted() -> str:
    return _theme_color("muted")


def _html(text: str) -> str:
    try:
        from webcheck_pro.ai.safety import to_html
        return to_html(text)
    except Exception:  # noqa: BLE001
        return esc(text).replace("\n", "<br>")


def confidence_rows(conf: dict | None) -> list[dict]:
    if not conf:
        return []
    rows = [{"signal": "overall", "value": conf.get("score"), "detail": conf.get("level", "")}]
    bd = conf.get("breakdown") or {}
    if isinstance(bd, dict):
        for k, v in bd.items():
            if isinstance(v, dict):
                rows.append({"signal": k, "value": v.get("score", v.get("value")),
                             "detail": ", ".join(f"{a}={fmt_value(b)}" for a, b in v.items()
                                                 if a not in ("score", "value"))})
            else:
                rows.append({"signal": k, "value": v, "detail": ""})
    for p in conf.get("penalties") or []:
        rows.append({"signal": "penalty", "value": p.get("value") if isinstance(p, dict) else None,
                     "detail": fmt_value(p)})
    return rows


class AIPage(Page):
    key = "ai"
    title = "AI Assistant"
    subtitle = "Local-first, citation-backed answers over your indexed documents."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self.svc = ctx.service("ai")
        self.configured = False
        self.cancel_event: threading.Event | None = None
        self.last_result: dict | None = None
        self.last_report: dict | None = None
        status_row = QHBoxLayout()
        self.status_label = plain("Checking model configuration…", "Banner", wrap=True)
        status_row.addWidget(self.status_label, 1)
        self.settings_link = QPushButton("Open AI settings")
        self.settings_link.setObjectName("LinkButton")
        self.settings_link.clicked.connect(lambda: ctx.navigate.emit("settings", {"section": "ai"}))
        status_row.addWidget(self.settings_link)
        recheck = QPushButton("Re-check")
        recheck.clicked.connect(self.refresh)
        status_row.addWidget(recheck)
        self.root.addLayout(status_row)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_ask(), "Ask")
        self.tabs.addTab(self._build_summarize(), "Summarise")
        self.tabs.addTab(self._build_factcheck(), "Fact-check")
        self.tabs.addTab(self._build_report(), "Report")
        self.root.addWidget(self.tabs, 1)
        self.llm_buttons = [self.ask_btn, self.sum_btn, self.fc_btn, self.rep_btn]
        for b in self.llm_buttons:
            gate(ctx, "ai:use", b)

    # =================================================================== ask
    def _build_ask(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        split = QSplitter(Qt.Horizontal)
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        self.transcript = QTextBrowser()
        self.transcript.setOpenLinks(False)
        self.transcript.anchorClicked.connect(self._anchor)
        ll.addWidget(self.transcript, 1)
        row = QHBoxLayout()
        self.scope = QComboBox()
        self.scope.addItem("All sources", None)
        for ns, label in (("crawl", "Crawled pages"), ("vuln", "Vulnerabilities"), ("research", "Research"),
                          ("scan", "Scan reports")):
            self.scope.addItem(label, ns)
        self.question = QLineEdit()
        self.question.setPlaceholderText("Ask a question about your data – answers cite their sources [n]")
        self.question.returnPressed.connect(self.ask)
        self.ask_btn = QPushButton("Ask")
        self.ask_btn.setObjectName("PrimaryButton")
        self.ask_btn.setShortcut("Ctrl+Return")
        self.ask_btn.clicked.connect(self.ask)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop)
        row.addWidget(self.scope)
        row.addWidget(self.question, 1)
        row.addWidget(self.ask_btn)
        row.addWidget(self.stop_btn)
        ll.addLayout(row)
        split.addWidget(left)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        rl.addWidget(plain("Citations", "SectionTitle"))
        self.citations = QListWidget()
        self.citations.itemActivated.connect(self._open_citation)
        self.citations.itemClicked.connect(self._show_citation)
        rl.addWidget(self.citations, 2)
        self.quote = QTextBrowser()
        self.quote.setOpenExternalLinks(False)
        rl.addWidget(self.quote, 1)
        rl.addWidget(plain("Confidence", "SectionTitle"))
        self.conf_table = DataTable([Column("signal", "Signal", width=130), Column("value", "Value", width=70),
                                     Column("detail", "Detail")], title="Confidence", export_name="ai_confidence")
        rl.addWidget(self.conf_table, 1)
        split.addWidget(right)
        split.setSizes([700, 420])
        lay.addWidget(split, 1)
        self._history_html: list[str] = []
        self._stream_buf = ""
        return w

    def _render_transcript(self, streaming: str = "") -> None:
        parts = list(self._history_html)
        if streaming:
            parts.append(f"<p style='color:{_muted()}'>{_html(streaming)}</p>")
        self.transcript.setHtml("".join(parts))
        sb = self.transcript.verticalScrollBar()
        sb.setValue(sb.maximum())

    def ask(self) -> None:
        q = self.question.text().strip()
        if not q or not self.configured:
            return
        self.question.clear()
        ns = self.scope.currentData()
        scope = {"namespaces": [ns]} if ns else None
        self._history_html.append(f"<p><b>You:</b> {esc(q)}</p>")
        self._stream_buf = ""
        self._render_transcript("…")
        self.cancel_event = threading.Event()
        cancel = self.cancel_event
        self.ask_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        svc, user = self.svc, self.ctx.username

        def work(emit) -> dict:
            return svc.ask(q, scope, stream=True, on_delta=emit, cancel=cancel, actor=user)

        def delta(text: Any) -> None:
            self._stream_buf += str(text)
            self._render_transcript(self._stream_buf)

        def done(res: dict) -> None:
            self._finish()
            self.show_answer(res)

        def failed(err: Any) -> None:
            self._finish()
            self._history_html.append(f"<p style='color:#da3633'><b>Error:</b> {esc(str(err))}</p>")
            self._render_transcript()
            self.ctx.error(self, "AI request failed", err)

        self.ctx.run(self, work, done, on_error=failed, on_progress=delta, title="AI request failed")

    def _finish(self) -> None:
        self.ask_btn.setEnabled(self.configured and self.ctx.can("ai:use"))
        self.stop_btn.setEnabled(False)

    def stop(self) -> None:
        if self.cancel_event is not None:
            self.cancel_event.set()

    def show_answer(self, res: dict) -> None:
        self.last_result = res
        conf = res.get("confidence") or {}
        ans = _html(res.get("answer") or "")
        # make [n] citation markers clickable (ids validated by the service)
        for c in res.get("citations") or []:
            i = int(c["id"])
            ans = ans.replace(f"[{i}]", f"<a href='cite:{i}'>[{i}]</a>")
        note = ""
        if res.get("unsupported_sentences"):
            note = f"<p style='color:#d29922'>{len(res['unsupported_sentences'])} unsupported sentence(s) removed.</p>"
        self._history_html.append(f"<p><b>Assistant</b> <span style='color:{_muted()}'>(confidence "
                                  f"{esc(fmt_value(conf.get('score')))} {esc(str(conf.get('level', '')))}, "
                                  f"{esc(str(res.get('provider', '')))}:{esc(str(res.get('model', '')))})</span><br>"
                                  f"{ans}</p>{note}")
        self._render_transcript()
        self.citations.clear()
        for c in res.get("citations") or []:
            it = QListWidgetItem(f"[{c['id']}] {c.get('title') or c.get('doc_id')}  ({c.get('namespace')})")
            it.setData(Qt.UserRole, c)
            it.setToolTip(str(c.get("url") or ""))
            self.citations.addItem(it)
        self.conf_table.set_rows(confidence_rows(conf))

    def _anchor(self, url: QUrl) -> None:
        s = url.toString()
        if s.startswith("cite:"):
            i = int(s[5:] or 0)
            for row in range(self.citations.count()):
                it = self.citations.item(row)
                if it.data(Qt.UserRole).get("id") == i:
                    self.citations.setCurrentItem(it)
                    self._show_citation(it)
                    return

    def _show_citation(self, item: QListWidgetItem) -> None:
        c = item.data(Qt.UserRole) or {}
        url = str(c.get("url") or "")
        link = f"<p><a href='{esc(url, quote=True)}'>{esc(url)}</a></p>" if url.startswith(("http://", "https://")) \
            else ""
        self.quote.setHtml(f"<h4>[{c.get('id')}] {esc(str(c.get('title') or ''))}</h4>{link}"
                           f"<blockquote>{esc(str(c.get('quote') or ''))}</blockquote>"
                           + kv_html([("Namespace", c.get("namespace")), ("Document", c.get("doc_id")),
                                      ("Retrieved", fmt_value(c.get("retrieved_at"))),
                                      ("Reliability", fmt_value(c.get("reliability")))]))

    def _open_citation(self, item: QListWidgetItem) -> None:
        c = item.data(Qt.UserRole) or {}
        url = str(c.get("url") or "")
        if url.startswith(("http://", "https://")):
            QDesktopServices.openUrl(QUrl(url))

    # ======================================================= other features
    def _build_summarize(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.sum_input = QPlainTextEdit()
        self.sum_input.setPlaceholderText("Paste text to summarise, or enter document ids (namespace:id, one per "
                                          "line) of indexed documents")
        lay.addWidget(self.sum_input, 1)
        self.sum_btn = QPushButton("Summarise")
        self.sum_btn.clicked.connect(self.summarize)
        lay.addWidget(self.sum_btn, 0, Qt.AlignRight)
        self.sum_out = QTextBrowser()
        lay.addWidget(self.sum_out, 1)
        return w

    def summarize(self) -> None:
        text = self.sum_input.toPlainText().strip()
        if not text:
            return
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        is_ids = all(":" in ln and " " not in ln for ln in lines) and len(lines) <= 50
        svc, user = self.svc, self.ctx.username
        fn = (lambda: svc.summarize(doc_ids=lines, actor=user)) if is_ids else (lambda: svc.summarize(text=text,
                                                                                                      actor=user))
        self.ctx.run(self, fn, lambda r: self.sum_out.setHtml(
            f"<p>{_html(r.get('summary') or '')}</p><p style='color:{_muted()}'>method: {esc(str(r.get('method')))}"
            f", confidence {esc(fmt_value((r.get('confidence') or {}).get('score')))}</p>"),
            title="Summarisation failed", busy="Summarising")

    def _build_factcheck(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.claim = QLineEdit()
        self.claim.setPlaceholderText("Claim to check against your sources")
        self.fc_btn = QPushButton("Check")
        self.fc_btn.clicked.connect(self.fact_check)
        row.addWidget(self.claim, 1)
        row.addWidget(self.fc_btn)
        lay.addLayout(row)
        self.fc_verdict = plain("", "SectionTitle")
        lay.addWidget(self.fc_verdict)
        self.fc_table = DataTable([Column("verdict", "Verdict", width=100), Column("title", "Source", width=200),
                                   Column("reliability", "Reliability", width=80), Column("quote", "Quote"),
                                   Column("flags", "Flags", width=120)], title="Fact check", export_name="fact_check")
        lay.addWidget(self.fc_table, 1)
        return w

    def fact_check(self) -> None:
        claim = self.claim.text().strip()
        if not claim:
            return
        svc, user = self.svc, self.ctx.username

        def done(r: dict) -> None:
            conf = r.get("confidence") or {}
            self.fc_verdict.setText(f"Verdict: {r.get('verdict')} (confidence {fmt_value(conf.get('score'))})")
            self.fc_table.set_rows(r.get("assessments") or [])

        self.ctx.run(self, lambda: svc.fact_check(claim, actor=user), done, title="Fact check failed",
                     busy="Checking claim")

    def _build_report(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        row = QHBoxLayout()
        self.topic = QLineEdit()
        self.topic.setPlaceholderText("Report topic (uses indexed documents; every section cites sources)")
        self.rep_btn = QPushButton("Generate report")
        self.rep_btn.clicked.connect(self.report)
        self.rep_export = QPushButton("Export…")
        self.rep_export.setEnabled(False)
        self.rep_export.clicked.connect(self.export_report)
        row.addWidget(self.topic, 1)
        row.addWidget(self.rep_btn)
        row.addWidget(self.rep_export)
        lay.addLayout(row)
        self.rep_out = QTextBrowser()
        lay.addWidget(self.rep_out, 1)
        return w

    def report(self) -> None:
        topic = self.topic.text().strip()
        if not topic:
            return
        svc, user = self.svc, self.ctx.username

        def done(r: dict) -> None:
            self.last_report = r
            self.rep_out.setPlainText(r.get("markdown") or "")
            self.rep_export.setEnabled(True)

        self.ctx.run(self, lambda: svc.generate_report(topic, actor=user), done, title="Report generation failed",
                     busy="Generating report")

    def export_report(self) -> None:
        if not self.last_report:
            return
        path, filt = QFileDialog.getSaveFileName(self, "Export report", "report.pdf",
                                                 "PDF (*.pdf);;Markdown (*.md);;JSON (*.json);;Excel (*.xlsx)")
        if not path:
            return
        fmt = Path(path).suffix.lstrip(".").lower() or "pdf"
        rep, svc = self.last_report, self.svc
        self.ctx.run(self, lambda: svc.export_report(rep, fmt, path),
                     lambda _: self.ctx.status_message.emit(f"Report written to {path}"), title="Export failed")

    # ================================================================ status
    def refresh(self) -> None:
        def done(st: dict) -> None:
            self.configured = bool(st.get("configured"))
            if self.configured:
                where = "local" if st.get("local") else "cloud"
                health = st.get("health") or {}
                ok = health.get("ok", True)
                self.status_label.setText(f"Model: {st.get('provider')} / {st.get('model')} ({where})"
                                          + ("" if ok else f" – not reachable: {st.get('message')}"))
            else:
                self.status_label.setText(f"No model configured – {st.get('message') or 'no model configured'}. "
                                          "Set ai.provider and ai.model in Settings (Ollama recommended). "
                                          "Rule-based entity extraction and anomaly detection still work.")
            for b in self.llm_buttons:
                b.setEnabled(self.configured and self.ctx.can("ai:use"))
                if not self.configured:
                    b.setToolTip("No model configured – see Settings → ai")

        self.ctx.run(self, self.svc.status, done, title="Could not read AI status")

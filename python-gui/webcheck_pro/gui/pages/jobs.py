"""Jobs monitor: live job list + per-job progress events (``jobs.events_since`` polling), cancel / retry."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QPlainTextEdit, QProgressBar, QPushButton, QSplitter,
                               QVBoxLayout, QWidget)

from ..tables import Column, DataTable
from .base import Page, gate, plain

STATUSES = ["all", "queued", "running", "succeeded", "failed", "cancelled"]


def job_dict(j: Any) -> dict[str, Any]:
    return {"id": j.id, "kind": j.kind, "status": j.status, "progress": round((j.progress or 0) * 100),
            "message": j.progress_message or (((j.error or "").strip().splitlines()) or [""])[-1],
            "created_by": j.created_by, "created_at": j.created_at, "started_at": j.started_at,
            "finished_at": j.finished_at, "attempts": f"{j.attempts}/{j.max_attempts}", "error": j.error or "",
            "result": j.result}


class JobsPage(Page):
    key = "jobs"
    title = "Jobs"
    subtitle = "Background work of all subsystems – live progress from the job queue."

    def __init__(self, ctx: Any, parent: QWidget | None = None):
        super().__init__(ctx, parent)
        self._busy = False
        self._ev_busy = False
        self.current_job: int | None = None
        self.last_event_id = 0
        self.events: list[Any] = []
        bar = QHBoxLayout()
        bar.addWidget(QLabel("Status"))
        self.status_combo = QComboBox()
        self.status_combo.addItems(STATUSES)
        self.status_combo.currentIndexChanged.connect(self.refresh)
        bar.addWidget(self.status_combo)
        bar.addStretch(1)
        self.cancel_btn = QPushButton("Cancel job")
        self.cancel_btn.clicked.connect(self.cancel_selected)
        self.retry_btn = QPushButton("Retry job")
        self.retry_btn.clicked.connect(self.retry_selected)
        refresh = QPushButton("Refresh")
        refresh.setShortcut("F5")
        refresh.clicked.connect(self.refresh)
        bar.addWidget(self.cancel_btn)
        bar.addWidget(self.retry_btn)
        bar.addWidget(refresh)
        gate(ctx, "jobs:manage", self.cancel_btn, self.retry_btn)
        self.root.addLayout(bar)

        split = QSplitter(Qt.Vertical)
        self.table = DataTable([Column("id", "ID", width=60), Column("kind", "Kind", width=200),
                                Column("status", "Status", color="state", width=90),
                                Column("progress", "Progress %", width=90), Column("message", "Message", width=280),
                                Column("attempts", "Attempts", width=70), Column("created_by", "By", width=90),
                                Column("created_at", "Created", width=150), Column("finished_at", "Finished", width=150)],
                               title="Jobs", export_name="jobs")
        self.table.selection_changed.connect(self._on_select)
        split.addWidget(self.table)
        detail = QWidget()
        dl = QVBoxLayout(detail)
        dl.setContentsMargins(0, 6, 0, 0)
        self.detail_title = plain("Select a job to follow its progress", "SectionTitle")
        dl.addWidget(self.detail_title)
        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        dl.addWidget(self.progress)
        self.progress_label = plain("", "Muted")
        dl.addWidget(self.progress_label)
        self.event_log = QPlainTextEdit()
        self.event_log.setReadOnly(True)
        self.event_log.setObjectName("Console")
        self.event_log.setMaximumBlockCount(5000)
        dl.addWidget(self.event_log, 1)
        split.addWidget(detail)
        split.setSizes([420, 260])
        self.root.addWidget(split, 1)

        self.list_timer = QTimer(self)
        self.list_timer.setInterval(2000)
        self.list_timer.timeout.connect(self.refresh)
        self.event_timer = QTimer(self)
        self.event_timer.setInterval(600)
        self.event_timer.timeout.connect(self.poll_events)

    def showEvent(self, ev) -> None:  # noqa: N802
        super().showEvent(ev)
        self.list_timer.start()
        self.event_timer.start()

    def hideEvent(self, ev) -> None:  # noqa: N802
        super().hideEvent(ev)
        self.list_timer.stop()
        self.event_timer.stop()

    def on_show(self, arg: Any = None) -> None:
        super().on_show(arg)
        if isinstance(arg, int):
            self.follow(arg)

    def refresh(self) -> None:
        if self._busy:
            return
        self._busy = True
        st = self.status_combo.currentText()
        jobs = self.ctx.platform.jobs

        def load() -> list[dict]:
            return [job_dict(j) for j in jobs.list(status=None if st == "all" else st, limit=300)]

        def done(rows: list[dict]) -> None:
            self._busy = False
            self.table.set_rows(rows)
            if self.current_job is not None:
                self.table.select_where(lambda r: r["id"] == self.current_job)

        def err(e: Any) -> None:
            self._busy = False
            self.ctx.status_message.emit(f"Could not load jobs: {e}")

        self.ctx.run(self, load, done, on_error=err)

    def follow(self, job_id: int) -> None:
        if job_id != self.current_job:
            self.current_job = job_id
            self.last_event_id = 0
            self.events = []
            self.event_log.clear()
            self.progress.setValue(0)
            self.detail_title.setText(f"Job #{job_id}")
        self.poll_events()

    def _on_select(self, row: Any) -> None:
        if row:
            self.follow(int(row["id"]))
            self.cancel_btn.setEnabled(self.ctx.can("jobs:manage") and row["status"] in ("queued", "running"))
            self.retry_btn.setEnabled(self.ctx.can("jobs:manage") and row["status"] in ("failed", "cancelled"))

    def poll_events(self) -> None:
        if self.current_job is None or self._ev_busy:
            return
        self._ev_busy = True
        jid, last = self.current_job, self.last_event_id
        jobs = self.ctx.platform.jobs

        def load() -> tuple:
            return jid, jobs.events_since(jid, last), jobs.get(jid)

        def done(res: tuple) -> None:
            self._ev_busy = False
            jid2, evs, job = res
            if jid2 != self.current_job:
                return
            self.apply_events(evs, job)

        def err(e: Any) -> None:
            self._ev_busy = False

        self.ctx.run(self, load, done, on_error=err)

    def apply_events(self, evs: list, job: Any) -> None:
        for e in evs:
            self.last_event_id = max(self.last_event_id, e.id)
            self.events.append(e)
            ts = e.ts.strftime("%H:%M:%S") if getattr(e, "ts", None) else ""
            prog = f" {e.progress * 100:.0f}%" if e.progress is not None else ""
            self.event_log.appendPlainText(f"{ts} [{e.kind}/{e.level}]{prog} {e.message or ''}")
        if job is not None:
            self.progress.setValue(int((job.progress or 0) * 1000))
            self.detail_title.setText(f"Job #{job.id} – {job.kind} – {job.status}")
            self.progress_label.setText(job.progress_message or (job.error or "")[:300])

    def _selected_id(self) -> int | None:
        row = self.table.selected_row()
        return int(row["id"]) if row else None

    def cancel_selected(self) -> None:
        jid = self._selected_id()
        if jid is None:
            return
        self.ctx.run(self, lambda: self.ctx.platform.jobs.cancel(jid, actor=self.ctx.username),
                     lambda _: self.refresh(), title="Cancel failed")

    def retry_selected(self) -> None:
        jid = self._selected_id()
        if jid is None:
            return
        self.ctx.run(self, lambda: self.ctx.platform.jobs.retry(jid, actor=self.ctx.username),
                     lambda _: self.refresh(), title="Retry failed")

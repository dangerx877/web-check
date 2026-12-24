"""Dashboard tab: grade badge, score, severity cards, target summary, module status, top findings."""

from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (QAbstractItemView, QFrame, QGridLayout, QHBoxLayout, QHeaderView,
                               QScrollArea, QSizePolicy, QTableWidget, QTableWidgetItem, QVBoxLayout,
                               QWidget)

from ...core.models import ModuleResult, ScanReport, Severity
from ..adapter import find_ip, result_status
from .. import theme
from ..theme import GRADE_COLORS, STATUS_COLORS, color, readable
from .common import PillDelegate, plain_label, status_icon

COLOR_ROLE = Qt.UserRole + 10
FINDING_ROLE = Qt.UserRole + 11


class GradeBadge(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.grade = "–"
        self.score: int | None = None
        self.setFixedSize(QSize(132, 132))

    def set_grade(self, grade: str, score: int | None) -> None:
        self.grade, self.score = grade, score
        self.setAccessibleDescription(f"Grade {grade}, score {score} of 100" if score is not None else "No grade yet")
        self.update()

    def paintEvent(self, _ev):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r = QRectF(8, 8, self.width() - 16, self.height() - 16)
        track = QColor(color("border"))
        col = QColor(readable(GRADE_COLORS.get(self.grade, color("muted")), "surface2", 3.0))
        p.setPen(QPen(track, 10, Qt.SolidLine, Qt.RoundCap))
        p.drawEllipse(r)
        if self.score is not None:
            p.setPen(QPen(col, 10, Qt.SolidLine, Qt.RoundCap))
            p.drawArc(r, 90 * 16, -int(360 * 16 * max(0, min(100, self.score)) / 100))
        f = QFont(self.font())
        f.setPointSize(38)
        f.setBold(True)
        p.setFont(f)
        p.setPen(col if self.score is not None else QColor(color("muted")))
        p.drawText(r, Qt.AlignCenter, self.grade)
        p.end()


class SeverityCard(QFrame):
    def __init__(self, sev: Severity, parent=None):
        super().__init__(parent)
        self.setObjectName("Card")
        self.sev = sev
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 10, 14, 10)
        lay.setSpacing(0)
        self.value = plain_label("0", "CardValue")
        self.refresh_theme()
        theme.notifier().changed.connect(self.refresh_theme)
        t = plain_label(sev.label.upper(), "CardTitle")
        lay.addWidget(self.value)
        lay.addWidget(t)
        self.setMinimumWidth(110)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def refresh_theme(self, *_: object) -> None:
        # large bold numbers: WCAG AA needs 3:1 against the card background in both themes
        self.setStyleSheet(f"#Card {{ border-left: 4px solid {self.sev.color}; }}")
        self.value.setStyleSheet(f"color: {readable(self.sev.color, 'surface2', 3.0)};")

    def set_count(self, n: int) -> None:
        self.value.setText(str(n))
        self.setAccessibleName(f"{self.sev.label} findings: {n}")


def _section(title: str) -> QWidget:
    return plain_label(title, "SectionTitle")


class Dashboard(QWidget):
    finding_activated = Signal(object)    # Finding
    module_activated = Signal(str)        # module name (Enter / double-click in "Module status")

    def __init__(self, parent=None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(scroll)
        body = QWidget()
        body.setObjectName("DashBody")
        scroll.setWidget(body)
        lay = QVBoxLayout(body)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(14)

        # --- top row: grade + score + summary -----------------------------------
        top = QHBoxLayout()
        top.setSpacing(14)
        grade_card = QFrame()
        grade_card.setObjectName("Card")
        gl = QHBoxLayout(grade_card)
        gl.setContentsMargins(16, 12, 20, 12)
        gl.setSpacing(16)
        self.badge = GradeBadge()
        self.badge.setAccessibleName("Security grade")
        gl.addWidget(self.badge)
        sc = QVBoxLayout()
        sc.setSpacing(2)
        sc.addStretch(1)
        sc.addWidget(plain_label("SECURITY SCORE", "CardTitle"))
        self.score_label = plain_label("–", "ScoreValue")
        sc.addWidget(self.score_label)
        self.score_hint = plain_label("Run a scan to get a grade", "Muted")
        sc.addWidget(self.score_hint)
        sc.addStretch(1)
        gl.addLayout(sc)
        top.addWidget(grade_card, 0)

        summary_card = QFrame()
        summary_card.setObjectName("Card")
        sl = QGridLayout(summary_card)
        sl.setContentsMargins(18, 14, 18, 14)
        sl.setHorizontalSpacing(18)
        sl.setVerticalSpacing(6)
        sl.addWidget(plain_label("TARGET", "CardTitle"), 0, 0, 1, 4)
        self.summary: dict[str, object] = {}
        keys = [("target", "URL"), ("host", "Host"), ("ip", "IP address"), ("profile", "Profile"),
                ("duration", "Duration"), ("requests", "Requests"), ("started", "Started"),
                ("modules", "Modules")]
        for i, (k, title) in enumerate(keys):
            r, c = 1 + i // 2, (i % 2) * 2
            sl.addWidget(plain_label(title, "SummaryKey"), r, c)
            v = plain_label("–", "SummaryValue")
            v.setTextInteractionFlags(Qt.TextSelectableByMouse)
            v.setMinimumWidth(60)
            v.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            sl.addWidget(v, r, c + 1)
            self.summary[k] = v
        sl.setColumnStretch(1, 1)
        sl.setColumnStretch(3, 1)
        top.addWidget(summary_card, 1)
        lay.addLayout(top)

        # --- severity cards -----------------------------------------------------
        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.cards: dict[Severity, SeverityCard] = {}
        for s in sorted(Severity, reverse=True):
            card = SeverityCard(s)
            self.cards[s] = card
            cards.addWidget(card)
        lay.addLayout(cards)

        # --- module status + top findings ---------------------------------------
        bottom = QHBoxLayout()
        bottom.setSpacing(14)
        left = QVBoxLayout()
        left.addWidget(_section("Module status"))
        self.status_table = QTableWidget(0, 4)
        self.status_table.setHorizontalHeaderLabels(["Module", "Status", "Duration", "Findings"])
        self._setup_table(self.status_table)
        h = self.status_table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.Stretch)
        for c, w in ((1, 96), (2, 84), (3, 78)):
            h.setSectionResizeMode(c, QHeaderView.Fixed)
            h.resizeSection(c, w)
        left.addWidget(self.status_table, 1)
        bottom.addLayout(left, 1)

        right = QVBoxLayout()
        right.addWidget(_section("Top findings"))
        self.top_table = QTableWidget(0, 3)
        self.top_table.setHorizontalHeaderLabels(["Severity", "Finding", "Module"])
        self._setup_table(self.top_table)
        self.top_table.setItemDelegateForColumn(0, PillDelegate(COLOR_ROLE, self.top_table, min_width=70))
        h = self.top_table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.Fixed)
        h.resizeSection(0, 96)
        h.setSectionResizeMode(1, QHeaderView.Stretch)
        h.setSectionResizeMode(2, QHeaderView.Interactive)
        h.resizeSection(2, 130)
        self.top_table.cellActivated.connect(self._on_top_activated)     # double-click or Enter
        self.top_table.setAccessibleName("Top findings")
        self.status_table.setAccessibleName("Module status")
        self.status_table.cellActivated.connect(self._on_status_activated)
        right.addWidget(self.top_table, 1)
        bottom.addLayout(right, 1)
        lay.addLayout(bottom, 1)

        self._rows: dict[str, int] = {}
        for t in (self.status_table, self.top_table):
            t.setMinimumHeight(300)

    @staticmethod
    def _setup_table(t: QTableWidget) -> None:
        t.verticalHeader().setVisible(False)
        t.verticalHeader().setDefaultSectionSize(28)
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setSelectionMode(QAbstractItemView.SingleSelection)
        t.setShowGrid(False)
        t.setAlternatingRowColors(True)
        t.setWordWrap(False)
        t.horizontalHeader().setHighlightSections(False)

    # ----------------------------------------------------------------- api --
    def clear(self) -> None:
        self.badge.set_grade("–", None)
        self.score_label.setText("–")
        self.score_hint.setText("Run a scan to get a grade")
        for c in self.cards.values():
            c.set_count(0)
        for v in self.summary.values():
            v.setText("–")
        self.status_table.setRowCount(0)
        self.top_table.setRowCount(0)
        self._rows.clear()

    def set_target(self, target: str, host: str, profile: str, n_modules: int, started: str = "") -> None:
        self.summary["target"].setText(target)
        self.summary["host"].setText(host)
        self.summary["profile"].setText(profile.title())
        self.summary["modules"].setText(str(n_modules))
        self.summary["started"].setText(started.replace("T", " ") or "–")

    def set_modules_pending(self, modules: list[tuple[str, str]]) -> None:
        """modules: (name, label). Adds rows in 'pending' state."""
        self.status_table.setRowCount(0)
        self._rows.clear()
        for name, label in modules:
            self._ensure_row(name, label)
            self._set_status(name, "pending")

    def module_started(self, name: str, label: str) -> None:
        row = self._ensure_row(name, label)
        if self.status_table.item(row, 1).text() in ("pending", "–"):
            self._set_status(name, "running")

    def module_result(self, r: ModuleResult) -> None:
        row = self._ensure_row(r.module, r.label)
        st = result_status(r)
        self._set_status(r.module, st)
        if r.error:
            self.status_table.item(row, 1).setToolTip("")  # never put raw data in rich-text tooltips
        dur = QTableWidgetItem(f"{r.duration:.2f}s" if r.duration >= 0.005 or (r.ok and r.duration) else "–")
        dur.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.status_table.setItem(row, 2, dur)
        cnt = QTableWidgetItem(str(len(r.findings)))
        cnt.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.status_table.setItem(row, 3, cnt)

    def update_report(self, report: ScanReport, request_count: int | None = None, final: bool = False,
                      duration: float | None = None) -> None:
        counts = report.severity_counts()
        for s, card in self.cards.items():
            card.set_count(counts.get(s.name, 0))
        score, grade = report.score(), report.grade()
        self.badge.set_grade(grade, score)
        self.score_label.setText(f"{score} / 100")
        n = len(report.findings)
        self.score_hint.setText(f"{n} finding{'s' if n != 1 else ''}" + ("" if final else " so far…"))
        ip = find_ip(report)
        self.summary["ip"].setText(ip or "–")
        if request_count is not None:
            self.summary["requests"].setText(str(request_count))
        if duration is not None:
            self.summary["duration"].setText(f"{duration:.1f}s")
        self._fill_top(report)

    def load_report(self, report: ScanReport, request_count: int | None = None) -> None:
        self.clear()
        self.set_target(report.target, report.host, report.profile or "?", len(report.results),
                        report.started_at)
        for r in report.results:
            self.module_result(r)
        dur = None
        try:
            import datetime as dt
            if report.started_at and report.finished_at:
                dur = (dt.datetime.fromisoformat(report.finished_at)
                       - dt.datetime.fromisoformat(report.started_at)).total_seconds()
        except ValueError:
            pass
        self.update_report(report, request_count, final=True, duration=dur)

    # ------------------------------------------------------------- internals --
    def _ensure_row(self, name: str, label: str) -> int:
        if name in self._rows:
            return self._rows[name]
        row = self.status_table.rowCount()
        self.status_table.insertRow(row)
        it = QTableWidgetItem(label or name)
        it.setData(Qt.UserRole, name)
        self.status_table.setItem(row, 0, it)
        for c in (1, 2, 3):
            self.status_table.setItem(row, c, QTableWidgetItem("–"))
        self._rows[name] = row
        return row

    def _set_status(self, name: str, status: str) -> None:
        row = self._rows[name]
        it = QTableWidgetItem(status_icon(status), status)
        it.setForeground(QColor(readable(STATUS_COLORS.get(status, color("muted")))))
        self.status_table.setItem(row, 1, it)

    def _fill_top(self, report: ScanReport) -> None:
        labels = {r.module: r.label for r in report.results}
        top = report.findings[:10]
        self.top_table.setRowCount(len(top))
        for i, f in enumerate(top):
            sev = QTableWidgetItem(f.severity.label)
            sev.setData(COLOR_ROLE, f.severity.color)
            sev.setData(FINDING_ROLE, f)
            self.top_table.setItem(i, 0, sev)
            self.top_table.setItem(i, 1, QTableWidgetItem(f.title))
            self.top_table.setItem(i, 2, QTableWidgetItem(labels.get(f.module, f.module)))

    def _on_status_activated(self, row: int, _col: int) -> None:
        it = self.status_table.item(row, 0)
        if it is not None and it.data(Qt.UserRole):
            self.module_activated.emit(str(it.data(Qt.UserRole)))

    def _on_top_activated(self, row: int, _col: int) -> None:
        it = self.top_table.item(row, 0)
        if it is not None:
            self.finding_activated.emit(it.data(FINDING_ROLE))

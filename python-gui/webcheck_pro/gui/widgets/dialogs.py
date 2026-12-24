"""Settings and history dialogs, about / responsible-use texts."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QDialog, QDialogButtonBox, QDoubleSpinBox,
                               QFormLayout, QHBoxLayout, QHeaderView, QLineEdit, QMessageBox,
                               QPushButton, QSpinBox, QTableWidget, QTableWidgetItem, QVBoxLayout)

from ...core.context import USER_AGENT
from ..settings import ScanSettings, delete_history, list_history
from .common import plain_label

ABOUT_HTML = """
<h2>WebCheck Pro</h2>
<p>Version {version}</p>
<p>Desktop OSINT &amp; web security assessment tool. Python / PySide6 rewrite inspired by
<a href="https://github.com/lissy93/web-check">Lissy93/web-check</a>.</p>
<p>Profiles: <b>Passive</b> (page load, DNS, third-party data), <b>Standard</b> (adds a few benign probes),
<b>Active</b> (port scans and heavier probing &ndash; requires authorisation).</p>
"""

RESPONSIBLE_USE_HTML = """
<h3>Responsible use</h3>
<p>Only scan systems you <b>own</b> or have <b>explicit written permission</b> to test.
Unauthorised security testing may be illegal in your jurisdiction (e.g. the Computer Misuse Act,
the CFAA) and can disrupt services.</p>
<ul>
<li><b>Passive</b> profile behaves like a normal visitor plus public data sources.</li>
<li><b>Standard</b> sends a small number of extra, non-destructive requests (GET/HEAD/OPTIONS).</li>
<li><b>Active</b> performs port scans and many requests. It requires you to confirm authorisation
before every scan.</li>
</ul>
<p>WebCheck Pro never sends destructive requests, never brute-forces credentials and never exploits
vulnerabilities. Some modules query third-party services (they are labelled); you can disable them in
Settings.</p>
"""


class SettingsDialog(QDialog):
    def __init__(self, settings: ScanSettings, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Settings")
        self.setMinimumWidth(520)
        lay = QVBoxLayout(self)
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignRight)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(10)

        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(1, 120)
        self.timeout.setSuffix(" s")
        self.timeout.setValue(settings.timeout)
        self.workers = QSpinBox()
        self.workers.setRange(1, 32)
        self.workers.setValue(settings.workers)
        self.module_timeout = QDoubleSpinBox()
        self.module_timeout.setRange(2, 1800)
        self.module_timeout.setSuffix(" s")
        self.module_timeout.setValue(settings.module_timeout)
        self.delay = QDoubleSpinBox()
        self.delay.setRange(0, 10)
        self.delay.setDecimals(2)
        self.delay.setSingleStep(0.1)
        self.delay.setSuffix(" s")
        self.delay.setValue(settings.request_delay)
        self.verify = QCheckBox("Verify TLS certificates")
        self.verify.setChecked(settings.verify_tls)
        self.third = QCheckBox("Allow modules that query third-party services")
        self.third.setChecked(settings.use_third_party)
        self.ua = QLineEdit(settings.user_agent)
        self.ua.setMaxLength(300)
        reset_ua = QPushButton("Default")
        reset_ua.clicked.connect(lambda: self.ua.setText(USER_AGENT))
        ua_row = QHBoxLayout()
        ua_row.addWidget(self.ua, 1)
        ua_row.addWidget(reset_ua)

        form.addRow("HTTP request timeout", self.timeout)
        form.addRow("Parallel modules (workers)", self.workers)
        form.addRow("Module timeout", self.module_timeout)
        form.addRow("Delay between requests", self.delay)
        form.addRow("", self.verify)
        form.addRow("", self.third)
        form.addRow("User agent", ua_row)
        lay.addLayout(form)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel | QDialogButtonBox.RestoreDefaults)
        bb.accepted.connect(self.accept)
        bb.rejected.connect(self.reject)
        bb.button(QDialogButtonBox.RestoreDefaults).clicked.connect(self._defaults)
        lay.addWidget(bb)

    def _defaults(self):
        d = ScanSettings()
        self.timeout.setValue(d.timeout)
        self.workers.setValue(d.workers)
        self.module_timeout.setValue(d.module_timeout)
        self.delay.setValue(d.request_delay)
        self.verify.setChecked(d.verify_tls)
        self.third.setChecked(d.use_third_party)
        self.ua.setText(d.user_agent)

    def values(self) -> ScanSettings:
        ua = "".join(ch for ch in self.ua.text() if ch.isprintable()).strip() or USER_AGENT
        return ScanSettings(timeout=self.timeout.value(), workers=self.workers.value(),
                            module_timeout=self.module_timeout.value(), request_delay=self.delay.value(),
                            verify_tls=self.verify.isChecked(), use_third_party=self.third.isChecked(),
                            user_agent=ua)


class HistoryDialog(QDialog):
    open_requested = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Scan history")
        self.resize(640, 420)
        lay = QVBoxLayout(self)
        self.info = plain_label("", "Muted")
        lay.addWidget(self.info)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Host", "Date", "Size"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.cellDoubleClicked.connect(lambda *_: self._open())
        lay.addWidget(self.table, 1)
        bar = QHBoxLayout()
        self.btn_delete = QPushButton("Delete")
        self.btn_delete.setObjectName("DangerButton")
        self.btn_delete.clicked.connect(self._delete)
        bar.addWidget(self.btn_delete)
        bar.addStretch(1)
        self.btn_open = QPushButton("Open")
        self.btn_open.setObjectName("PrimaryButton")
        self.btn_open.clicked.connect(self._open)
        close = QPushButton("Close")
        close.clicked.connect(self.reject)
        bar.addWidget(close)
        bar.addWidget(self.btn_open)
        lay.addLayout(bar)
        self.refresh()

    def refresh(self) -> None:
        entries = list_history()
        self.table.setRowCount(len(entries))
        for i, e in enumerate(entries):
            h = QTableWidgetItem(e.host)
            h.setData(Qt.UserRole, str(e.path))
            self.table.setItem(i, 0, h)
            self.table.setItem(i, 1, QTableWidgetItem(e.when))
            self.table.setItem(i, 2, QTableWidgetItem(f"{e.size / 1024:.1f} KB"))
        self.info.setText(f"{len(entries)} saved scan(s)")
        if entries:
            self.table.selectRow(0)

    def _selected_path(self) -> str | None:
        row = self.table.currentRow()
        it = self.table.item(row, 0) if row >= 0 else None
        return it.data(Qt.UserRole) if it else None

    def _open(self) -> None:
        p = self._selected_path()
        if p:
            self.open_requested.emit(p)
            self.accept()

    def _delete(self) -> None:
        p = self._selected_path()
        if not p:
            return
        if QMessageBox.question(self, "Delete scan", "Delete the selected saved scan?") != QMessageBox.Yes:
            return
        if not delete_history(Path(p)):
            QMessageBox.warning(self, "Delete scan", "Could not delete that file.")
        self.refresh()


class ShortcutsDialog(QDialog):
    """Read-only list of keyboard shortcuts (Help > Keyboard shortcuts, F1 in the platform shell)."""

    def __init__(self, shortcuts: list[tuple[str, str]], parent=None, title: str = "Keyboard shortcuts"):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumSize(520, 420)
        lay = QVBoxLayout(self)
        self.table = QTableWidget(len(shortcuts), 2)
        self.table.setHorizontalHeaderLabels(["Keys", "Action"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setAccessibleName("Keyboard shortcuts")
        for i, (keys, action) in enumerate(shortcuts):
            self.table.setItem(i, 0, QTableWidgetItem(_native_keys(keys)))
            self.table.setItem(i, 1, QTableWidgetItem(action))
        h = self.table.horizontalHeader()
        h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(1, QHeaderView.Stretch)
        lay.addWidget(self.table, 1)
        bb = QDialogButtonBox(QDialogButtonBox.Close)
        bb.rejected.connect(self.reject)
        bb.accepted.connect(self.accept)
        lay.addWidget(bb)


def _native_keys(keys: str) -> str:
    """Show shortcuts the way the platform does (Ctrl -> ⌘ on macOS) where Qt can translate them."""
    from PySide6.QtGui import QKeySequence
    seq = QKeySequence(keys)
    if seq.isEmpty() or seq.toString() != keys:      # free text such as "Ctrl+1 … Ctrl+4" or "Enter (in …)"
        return keys
    return seq.toString(QKeySequence.NativeText)

"""Log tab: timestamped plain-text console."""

from __future__ import annotations

import datetime as dt

from PySide6.QtWidgets import QHBoxLayout, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget


class LogView(QWidget):
    MAX_BLOCKS = 5000

    def __init__(self, parent=None):
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 12, 12, 12)
        self.console = QPlainTextEdit()
        self.console.setObjectName("Console")
        self.console.setReadOnly(True)
        self.console.setMaximumBlockCount(self.MAX_BLOCKS)
        self.console.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        self.console.setAccessibleName("Scan log")
        lay.addWidget(self.console, 1)
        bar = QHBoxLayout()
        bar.addStretch(1)
        clear = QPushButton("Clear log")
        clear.clicked.connect(self.console.clear)
        bar.addWidget(clear)
        lay.addLayout(bar)

    def append(self, msg: str) -> None:
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        # strip control chars that could garble the console (keep tabs/newlines)
        clean = "".join(ch if ch.isprintable() or ch in "\t\n" else "\uFFFD" for ch in str(msg)[:20000])
        self.console.appendPlainText(f"{stamp}  {clean}")

    def text(self) -> str:
        return self.console.toPlainText()

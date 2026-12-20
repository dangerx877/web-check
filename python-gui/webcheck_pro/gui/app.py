"""GUI entry point."""

from __future__ import annotations

import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QGuiApplication
from PySide6.QtWidgets import QApplication


def create_app(argv: list[str] | None = None) -> QApplication:
    app = QApplication.instance()
    if app is None:
        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
        app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("WebCheck Pro")
    app.setOrganizationName("WebCheckPro")
    app.setApplicationDisplayName("WebCheck Pro")
    font = QFont("Inter")
    if not font.exactMatch():
        font = QFont(app.font())
    font.setPointSize(10)
    app.setFont(font)
    return app


def main(argv: list[str] | None = None) -> int:
    from . import theme
    from .main_window import MainWindow
    from .settings import AppSettings

    app = create_app(argv)
    settings = AppSettings()
    theme.apply_theme(app, settings.theme())
    win = MainWindow(settings)
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

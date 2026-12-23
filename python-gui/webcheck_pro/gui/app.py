"""GUI entry point: opens the platform, signs the user in and shows the WebCheck Pro 3 shell.
``--classic`` (or a platform that cannot be opened) shows the stand-alone website scanner window."""

from __future__ import annotations

import logging
import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication
from PySide6.QtWidgets import QApplication

log = logging.getLogger("webcheck_pro.gui")

FONT_CANDIDATES = ("Inter", "Segoe UI", "SF Pro Text", ".AppleSystemUIFont", "Helvetica Neue", "Noto Sans",
                   "Cantarell", "Ubuntu", "DejaVu Sans", "Arial")


def pick_font_family(available: list[str] | None = None) -> str | None:
    fams = set(available if available is not None else QFontDatabase.families())
    return next((f for f in FONT_CANDIDATES if f in fams), None)


def create_app(argv: list[str] | None = None) -> QApplication:
    app = QApplication.instance()
    if app is None:
        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
        app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("WebCheck Pro")
    app.setOrganizationName("WebCheckPro")
    app.setApplicationDisplayName("WebCheck Pro")
    fam = pick_font_family()
    font = QFont(fam) if fam else QFont(app.font())
    font.setPointSize(10)
    app.setFont(font)
    return app


def _classic(settings) -> int:
    from .main_window import MainWindow
    win = MainWindow(settings)
    win.show()
    return QApplication.instance().exec()


def main(argv: list[str] | None = None) -> int:
    from . import theme
    from .settings import AppSettings

    argv = list(argv if argv is not None else sys.argv)
    classic = "--classic" in argv
    argv = [a for a in argv if a != "--classic"]
    app = create_app(argv)
    settings = AppSettings()
    theme.apply_theme(app, settings.theme())
    if classic:
        return _classic(settings)
    try:
        from webcheck_pro.platform import Platform
        platform = Platform.open()
    except Exception as e:  # noqa: BLE001 - keep the scanner usable even if the platform is broken
        log.exception("platform could not be opened")
        from .errors import ErrorDialog, describe
        msg, details = describe(e)
        ErrorDialog("Platform unavailable", "The WebCheck Pro platform (database / configuration) could not be "
                    f"opened, so only the website scanner is available.\n\n{msg}", details).exec()
        return _classic(settings)
    try:
        from pathlib import Path

        from .context import Prefs
        from .login import sign_in
        from .shell import PlatformWindow
        principal = sign_in(platform, Prefs(Path(platform.paths.config_dir) / "gui_prefs.json"))
        if principal is None:
            return 0
        win = PlatformWindow(platform, principal, settings)
        win.show()
        return app.exec()
    finally:
        platform.close()


if __name__ == "__main__":
    sys.exit(main())

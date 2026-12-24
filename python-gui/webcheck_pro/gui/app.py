"""GUI entry point: opens the platform, signs the user in and shows the WebCheck Pro 3 shell.
``--classic`` (or a platform that cannot be opened) shows the stand-alone website scanner window."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QFontDatabase, QGuiApplication, QIcon
from PySide6.QtWidgets import QApplication

log = logging.getLogger("webcheck_pro.gui")

FONT_CANDIDATES = ("Inter", "Segoe UI", "SF Pro Text", ".AppleSystemUIFont", "Helvetica Neue", "Noto Sans",
                   "Cantarell", "Ubuntu", "DejaVu Sans", "Arial")


def pick_font_family(available: list[str] | None = None) -> str | None:
    fams = set(available if available is not None else QFontDatabase.families())
    return next((f for f in FONT_CANDIDATES if f in fams), None)


def find_window_icon() -> Path | None:
    """The application icon shipped in deploy/pyinstaller (source tree) or next to a frozen build."""
    here = Path(__file__).resolve()
    roots = [here.parents[2] / "deploy" / "pyinstaller"]
    frozen = getattr(sys, "_MEIPASS", None)
    if frozen:
        roots.insert(0, Path(frozen))
    for root in roots:
        for name in ("webcheck_pro.png", "webcheck_pro.ico"):
            if (root / name).is_file():
                return root / name
    return None


def create_app(argv: list[str] | None = None) -> QApplication:
    app = QApplication.instance()
    if app is None:
        QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
        app = QApplication(argv if argv is not None else sys.argv)
    app.setApplicationName("WebCheck Pro")
    app.setOrganizationName("WebCheckPro")
    app.setApplicationDisplayName("WebCheck Pro")
    # Linux: matches webcheck-pro.desktop written by the installer (taskbar grouping / icon on Wayland).
    QGuiApplication.setDesktopFileName("webcheck-pro")
    icon = find_window_icon()
    if icon is not None and app.windowIcon().isNull():
        app.setWindowIcon(QIcon(str(icon)))
    if app.property("wcp_base_pt") is None:
        # Respect the platform's default UI text size (13pt on macOS, 11pt on GNOME, larger when the user
        # enlarged it for accessibility) instead of forcing 10pt everywhere.
        system_pt = QFontDatabase.systemFont(QFontDatabase.SystemFont.GeneralFont).pointSizeF()
        app.setProperty("wcp_base_pt", max(10.0, min(32.0, system_pt if system_pt > 0 else 10.0)))
    fam = pick_font_family()
    font = QFont(fam) if fam else QFont(app.font())
    font.setPointSizeF(float(app.property("wcp_base_pt")))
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
        from .errors import ErrorDialog, describe, suggest_fix
        msg, details = describe(e)
        ErrorDialog("Platform unavailable", "The WebCheck Pro platform (database / configuration) could not be "
                    f"opened, so only the website scanner is available.\n\n{msg}", details,
                    fix=suggest_fix(e) or "Run the installer's Repair option, or check the data directory "
                    "(WCP_HOME) and config.toml for errors.").exec()
        return _classic(settings)
    try:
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

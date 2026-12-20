"""PySide6 desktop GUI for WebCheck Pro. Entry point: webcheck_pro.gui.app.main()."""


def main(argv=None) -> int:
    from .app import main as _main
    return _main(argv)

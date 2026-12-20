"""`python -m webcheck_pro` launches the GUI; `python -m webcheck_pro --cli ...` runs the CLI."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--cli" in argv:
        argv.remove("--cli")
        try:
            from webcheck_pro.cli import main as cli_main
        except ImportError as e:
            print(f"CLI not available: {e}", file=sys.stderr)
            return 2
        return int(cli_main(argv) or 0)
    from webcheck_pro.gui.app import main as gui_main
    return gui_main([sys.argv[0], *argv])


if __name__ == "__main__":
    sys.exit(main())

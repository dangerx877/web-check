"""Entry point.

* ``python -m webcheck_pro``                   – launch the GUI (default)
* ``python -m webcheck_pro --cli <target> ...`` – classic scanner CLI (same as ``webcheck_cli.py``)
* ``python -m webcheck_pro <command> ...``      – platform CLI (init, worker, user, backup, ...; see ``help``)
"""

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
    if argv:
        from webcheck_pro.platform.cli import is_platform_command
        if is_platform_command(argv):
            from webcheck_pro.platform.cli import main as platform_main
            return int(platform_main(argv) or 0)
    from webcheck_pro.gui.app import main as gui_main
    return gui_main([sys.argv[0], *argv])


if __name__ == "__main__":   # spawn-safe: nothing runs on import
    sys.exit(main())

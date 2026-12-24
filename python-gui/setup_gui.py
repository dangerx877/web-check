#!/usr/bin/env python3
"""WebCheck Pro Setup - graphical installer, repair tool and uninstaller (Python standard library only).

    python setup_gui.py                      wizard (detects an existing installation: Modify / Repair / Uninstall)
    python setup_gui.py --repair             repair page            (--console --yes for scripts)
    python setup_gui.py --uninstall          uninstall page         (--keep-data | --remove-data, --backup-to DIR)
    python setup_gui.py --install --location DIR --components desktop,server --no-shortcuts --yes --quiet
    python setup_gui.py --help               all options; add --json for machine-readable results

See docs/INSTALLER.md. Keep this file compatible with old Pythons so it can say that it needs 3.11+.
"""

import os
import sys

if sys.version_info < (3, 11):
    sys.stderr.write("WebCheck Pro needs Python 3.11 or newer (this is %d.%d): https://www.python.org/downloads/\n"
                     % sys.version_info[:2])
    sys.exit(2)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from installer.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())

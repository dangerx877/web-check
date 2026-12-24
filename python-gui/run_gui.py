#!/usr/bin/env python3
"""Launch the WebCheck Pro desktop GUI:  python run_gui.py"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from webcheck_pro.gui.app import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())

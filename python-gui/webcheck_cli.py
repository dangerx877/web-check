#!/usr/bin/env python3
"""Launcher for the WebCheck Pro command-line interface."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from webcheck_pro.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())

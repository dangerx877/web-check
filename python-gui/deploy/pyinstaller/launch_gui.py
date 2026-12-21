"""PyInstaller entry script: windowed GUI (same dispatch as ``python -m webcheck_pro``)."""

import multiprocessing
import sys

if __name__ == "__main__":
    multiprocessing.freeze_support()      # spawn-safe on Windows/macOS frozen builds
    from webcheck_pro.__main__ import main
    sys.exit(main())

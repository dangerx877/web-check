"""PyInstaller entry script: console CLI (``webcheck-pro``: platform commands + ``scan``)."""

import multiprocessing
import sys

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from webcheck_pro.platform.cli import main
    sys.exit(main())

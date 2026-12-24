"""tests/installer: the standard-library installer in python-gui/installer (see docs/INSTALLER.md)."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if sys.path[0] != ROOT:
    sys.path.insert(0, ROOT)
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))

import installer  # noqa: E402

# a different top-level "installer" distribution (pypa/installer) must not shadow ours
assert hasattr(installer, "PRODUCT"), installer.__file__

"""tests/deploy fixtures (implemented in deploy_helpers.py – unique module name, no package)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from deploy_helpers import installed_venv, wheel_path  # noqa: E402,F401

"""WebCheck Pro graphical installer / repair / uninstaller (standard library only).

Runs *before* the application is installed, so it must not import anything outside the Python standard
library (tkinter/ttk for the wizard, venv + subprocess + pip for the installation). Entry point:
``python setup_gui.py`` (see :mod:`installer.cli`).
"""

from __future__ import annotations

PRODUCT = "WebCheck Pro"
PRODUCT_ID = "WebCheckPro"          # registry key, Windows folder names
PACKAGE = "webcheck_pro"            # import / dist-info name
DIST_NAME = "webcheck-pro"
PUBLISHER = "WebCheck Pro contributors"
MANIFEST_NAME = "install.json"
MANIFEST_SCHEMA = 1
INSTALLER_VERSION = "1.0.0"
MIN_PYTHON = (3, 11)
LICENSE_NAME = "MIT"
LICENSE_SUMMARY = (
    "WebCheck Pro is free software under the MIT licence: you may use, copy, modify and distribute it, "
    "including commercially, provided the copyright notice is kept. It comes WITHOUT ANY WARRANTY."
)
RESPONSIBLE_USE = (
    "Only scan systems you own or have explicit permission to test. Passive checks read public "
    "information; Standard and Active profiles send probes that may show up in the target's logs or IDS. "
    "Research is about organisations: individuals appear only in a published professional role, there is "
    "no person search and no collection of personal contact details."
)
DOCS_URL = "https://github.com/Lissy93/web-check/tree/master/python-gui/docs"

#: component key -> (title, description)
COMPONENTS: dict[str, tuple[str, str]] = {
    "desktop": ("Desktop app", "PySide6 desktop application (Qt incl. QtWebEngine, ~600 MB)"),
    "server": ("Server components", "REST API, background worker and scheduler launchers"),
    "postgres": ("PostgreSQL driver", "psycopg 3 binary driver for a PostgreSQL database"),
    "dev": ("Developer tools", "pytest, pytest-benchmark, bandit"),
}
DEFAULT_COMPONENTS = ("desktop", "server")

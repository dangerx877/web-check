# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for WebCheck Pro 3 – one-folder build for Windows, macOS and Linux.
#
#   python deploy/pyinstaller/build.py            (recommended: icon, clean build, smoke test, zip)
#   python -m PyInstaller --noconfirm deploy/pyinstaller/webcheck_pro.spec
#
# Output: dist/WebCheckPro/
#   WebCheckPro(.exe)     windowed GUI (also dispatches platform commands like `python -m webcheck_pro`)
#   webcheck-pro(.exe)    console CLI (init, migrate, api, worker, scheduler, scan, ...)
#   _internal/            Python runtime, Qt (incl. QtWebEngine + QtWebEngineProcess + resources),
#                         webcheck_pro data files (viz assets, vendored JS/CSS/GeoJSON, JSON data)
# macOS additionally gets dist/WebCheckPro.app.
import os
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

HERE = Path(SPECPATH).resolve()                 # noqa: F821 - provided by PyInstaller
ROOT = HERE.parent.parent                       # python-gui/
sys.path.insert(0, str(ROOT))
NAME = "WebCheckPro"
ICON = HERE / ("webcheck_pro.ico" if sys.platform == "win32" else "webcheck_pro.png")
if sys.platform == "win32" and not ICON.exists():
    ICON = None

# Plugins (crawler, vulnintel, research, analysis, ai, api, exports) and scanner modules are imported
# dynamically (importlib / pkgutil) – collect every submodule explicitly.
hidden = collect_submodules("webcheck_pro", filter=lambda n: ".tests" not in n)
hidden += collect_submodules("uvicorn")
hidden += collect_submodules("sqlalchemy.dialects.sqlite") + collect_submodules("sqlalchemy.dialects.postgresql")
hidden += [
    "psycopg", "psycopg_binary", "argon2", "pyotp", "jwt", "multipart", "python_multipart",
    "openpyxl", "reportlab", "rapidfuzz", "networkx", "qrcode", "qrcode.image.pil",
    "dns.resolver", "dns.dnssec", "dns.zone", "dns.query", "platformdirs", "httpx",
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtWebChannel", "PySide6.QtSvg",
    "PySide6.QtPrintSupport",
]
if sys.version_info < (3, 11):
    hidden.append("tomli")
if sys.platform == "win32":
    hidden.append("tzdata")

# All non-.py files below webcheck_pro (viz/assets/*, viz/vendor/**, analysis/data/*.json, ...).
datas = collect_data_files("webcheck_pro", include_py_files=False,
                           excludes=["**/__pycache__/**", "**/*.pyc"])
datas += collect_data_files("reportlab", include_py_files=False)   # fonts used by PDF exports
if sys.platform == "win32":
    datas += collect_data_files("tzdata")

excludes = ["tkinter", "_tkinter", "pytest", "_pytest", "bandit", "IPython", "matplotlib", "pandas", "scipy",
            "PySide6.Qt3DCore", "PySide6.Qt3DRender", "PySide6.QtQuick3D", "PySide6.QtMultimedia",
            "PySide6.QtBluetooth", "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtLocation"]

common = dict(pathex=[str(ROOT)], binaries=[], datas=datas, hiddenimports=hidden, hookspath=[],
              hooksconfig={}, runtime_hooks=[], excludes=excludes, noarchive=False, optimize=0)

a_gui = Analysis([str(HERE / "launch_gui.py")], **common)    # noqa: F821
a_cli = Analysis([str(HERE / "launch_cli.py")], **common)    # noqa: F821
pyz_gui = PYZ(a_gui.pure)                                     # noqa: F821
pyz_cli = PYZ(a_cli.pure)                                     # noqa: F821

version_file = None
if sys.platform == "win32" and (HERE / "version_info.txt").exists():
    version_file = str(HERE / "version_info.txt")

exe_gui = EXE(                                                # noqa: F821
    pyz_gui, a_gui.scripts, [], exclude_binaries=True, name=NAME, debug=False, bootloader_ignore_signals=False,
    strip=False, upx=False, console=False, disable_windowed_traceback=False, argv_emulation=False,
    target_arch=None, codesign_identity=os.environ.get("WCP_CODESIGN_IDENTITY"), entitlements_file=None,
    icon=str(ICON) if ICON else None, version=version_file,
)
exe_cli = EXE(                                                # noqa: F821
    pyz_cli, a_cli.scripts, [], exclude_binaries=True, name="webcheck-pro", debug=False,
    bootloader_ignore_signals=False, strip=False, upx=False, console=True, target_arch=None,
    codesign_identity=os.environ.get("WCP_CODESIGN_IDENTITY"), entitlements_file=None,
    icon=str(ICON) if ICON else None, version=version_file,
)
coll = COLLECT(                                               # noqa: F821
    exe_gui, exe_cli,
    a_gui.binaries, a_gui.datas,
    a_cli.binaries, a_cli.datas,
    strip=False, upx=False, upx_exclude=[], name=NAME,
)
if sys.platform == "darwin":
    app = BUNDLE(                                             # noqa: F821
        coll, name=f"{NAME}.app", icon=None, bundle_identifier="org.webcheckpro.app",
        info_plist={"CFBundleShortVersionString": "3.0.0", "NSHighResolutionCapable": True,
                    "LSMinimumSystemVersion": "11.0"},
    )

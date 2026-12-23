"""Windows "Apps & features" registration (per user, HKCU – no administrator rights).

The ``winreg`` module is a parameter everywhere so the code can be tested on any OS with a fake.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any

from . import PRODUCT, PRODUCT_ID, PUBLISHER, DOCS_URL
from .launchers import win_args
from .layout import Layout

UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall" + "\\" + PRODUCT_ID
REGISTRY_ID = "HKCU\\" + UNINSTALL_KEY


def _winreg(mod: Any = None) -> Any:
    if mod is not None:
        return mod
    import winreg  # noqa: PLC0415 - Windows only
    return winreg


def uninstall_values(lay: Layout, version: str, *, size_kb: int, icon: str = "",
                     today: _dt.date | None = None) -> dict[str, tuple[Any, str]]:
    """``{value name: (data, "REG_SZ" | "REG_DWORD")}`` for the Uninstall key."""
    setup = str(lay.setup_script)
    py = str(lay.pythonw)
    return {
        "DisplayName": (PRODUCT, "REG_SZ"),
        "DisplayVersion": (version, "REG_SZ"),
        "Publisher": (PUBLISHER, "REG_SZ"),
        "InstallLocation": (str(lay.location), "REG_SZ"),
        "DisplayIcon": (icon or str(lay.gui), "REG_SZ"),
        "UninstallString": (win_args([py, setup, "--uninstall"]), "REG_SZ"),
        "QuietUninstallString": (win_args([py, setup, "--uninstall", "--yes", "--quiet"]), "REG_SZ"),
        "ModifyPath": (win_args([py, setup, "--repair"]), "REG_SZ"),
        "URLInfoAbout": (DOCS_URL, "REG_SZ"),
        "InstallDate": ((today or _dt.date.today()).strftime("%Y%m%d"), "REG_SZ"),
        "EstimatedSize": (int(size_kb), "REG_DWORD"),
        "NoRepair": (0, "REG_DWORD"),
        "NoModify": (0, "REG_DWORD"),
    }


def write_uninstall_entry(values: dict[str, tuple[Any, str]], winreg: Any = None) -> str:
    wr = _winreg(winreg)
    key = wr.CreateKeyEx(wr.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, wr.KEY_WRITE)
    try:
        for name, (data, kind) in values.items():
            wr.SetValueEx(key, name, 0, getattr(wr, kind), data)
    finally:
        wr.CloseKey(key)
    return REGISTRY_ID


def read_uninstall_entry(winreg: Any = None) -> dict[str, Any] | None:
    wr = _winreg(winreg)
    try:
        key = wr.OpenKey(wr.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, wr.KEY_READ)
    except OSError:
        return None
    out: dict[str, Any] = {}
    try:
        i = 0
        while True:
            try:
                name, data, _kind = wr.EnumValue(key, i)
            except OSError:
                break
            out[name] = data
            i += 1
    finally:
        wr.CloseKey(key)
    return out


def delete_uninstall_entry(winreg: Any = None) -> bool:
    wr = _winreg(winreg)
    try:
        wr.DeleteKey(wr.HKEY_CURRENT_USER, UNINSTALL_KEY)
        return True
    except FileNotFoundError:
        return False


def entry_problems(found: dict[str, Any] | None, expected: dict[str, tuple[Any, str]]) -> list[str]:
    if found is None:
        return [f"{REGISTRY_ID} is missing"]
    probs = []
    for name in ("DisplayName", "InstallLocation", "UninstallString", "ModifyPath", "DisplayVersion"):
        if found.get(name) != expected[name][0]:
            probs.append(f"{name} is {found.get(name)!r}, expected {expected[name][0]!r}")
    return probs

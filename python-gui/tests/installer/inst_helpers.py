"""Shared helpers for tests/installer (unique module name, no package)."""

from __future__ import annotations

import base64
import hashlib
import io
import zipfile
from pathlib import Path
from typing import Any


class FakeWinreg:
    """Minimal stand-in for the ``winreg`` module (HKCU only)."""
    HKEY_CURRENT_USER = "HKCU"
    KEY_WRITE, KEY_READ = 0x20006, 0x20019
    REG_SZ, REG_DWORD = 1, 4

    def __init__(self) -> None:
        self.keys: dict[tuple[str, str], dict[str, tuple[Any, int]]] = {}
        self.closed = 0

    def CreateKeyEx(self, root, sub, reserved=0, access=0):  # noqa: N802
        self.keys.setdefault((root, sub), {})
        return (root, sub)

    def OpenKey(self, root, sub, reserved=0, access=0):  # noqa: N802
        if (root, sub) not in self.keys:
            raise FileNotFoundError(2, "The system cannot find the file specified")
        return (root, sub)

    def SetValueEx(self, key, name, reserved, kind, data):  # noqa: N802
        if kind == self.REG_DWORD and not isinstance(data, int):
            raise TypeError("REG_DWORD needs an int")
        if kind == self.REG_SZ and not isinstance(data, str):
            raise TypeError("REG_SZ needs a str")
        self.keys[key][name] = (data, kind)

    def EnumValue(self, key, i):  # noqa: N802
        items = list(self.keys[key].items())
        if i >= len(items):
            raise OSError(259, "No more data is available")
        name, (data, kind) = items[i]
        return name, data, kind

    def DeleteKey(self, root, sub):  # noqa: N802
        if (root, sub) not in self.keys:
            raise FileNotFoundError(2, "not found")
        del self.keys[(root, sub)]

    def CloseKey(self, key):  # noqa: N802
        self.closed += 1


def record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def make_site_packages(root: Path, files: dict[str, bytes], version: str = "3.0.0") -> Path:
    """Fake site-packages with webcheck_pro files + a dist-info RECORD."""
    sp = root / "site-packages"
    di = sp / f"webcheck_pro-{version}.dist-info"
    di.mkdir(parents=True)
    rows = []
    for rel, data in files.items():
        f = sp / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(data)
        rows.append(f"{rel},{record_hash(data)},{len(data)}")
    rows.append(f"{di.name}/RECORD,,")
    rows.append("webcheck_pro/__pycache__/x.cpython-313.pyc,,")
    (di / "RECORD").write_text("\n".join(rows) + "\n", encoding="utf-8")
    return sp


def make_wheel(path: Path, requires: list[str], version: str = "3.0.0") -> Path:
    whl = path / f"webcheck_pro-{version}-py3-none-any.whl"
    meta = "Metadata-Version: 2.1\nName: webcheck-pro\nVersion: " + version + "\n" + \
        "".join(f"Requires-Dist: {r}\n" for r in requires) + "\nlong description\nRequires-Dist: not-a-header\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(f"webcheck_pro-{version}.dist-info/METADATA", meta)
        zf.writestr("webcheck_pro/__init__.py", f'__version__ = "{version}"\n')
    whl.write_bytes(buf.getvalue())
    return whl

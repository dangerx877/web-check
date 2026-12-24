"""Install layout (where the venv, scripts and installer copy live) and source-package detection."""

from __future__ import annotations

import os
import re
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path

from . import MANIFEST_NAME, PACKAGE


@dataclass(frozen=True)
class Layout:
    location: Path
    platform: str = sys.platform

    @property
    def win(self) -> bool:
        return self.platform == "win32"

    @property
    def venv(self) -> Path:
        return self.location / "venv"

    @property
    def bindir(self) -> Path:
        return self.venv / ("Scripts" if self.win else "bin")

    @property
    def python(self) -> Path:
        return self.bindir / ("python.exe" if self.win else "python")

    @property
    def pythonw(self) -> Path:
        """Windowless interpreter for launchers (Windows ``pythonw.exe``; elsewhere ``python``)."""
        return self.bindir / ("pythonw.exe" if self.win else "python")

    def script(self, name: str) -> Path:
        return self.bindir / (name + (".exe" if self.win else ""))

    @property
    def cli(self) -> Path:
        return self.script("webcheck-pro")

    @property
    def gui(self) -> Path:
        return self.script("webcheck-pro-gui")

    @property
    def installer_dir(self) -> Path:
        return self.location / "installer"

    @property
    def setup_script(self) -> Path:
        return self.installer_dir / "setup_gui.py"

    @property
    def packages_dir(self) -> Path:
        return self.installer_dir / "packages"

    @property
    def requirements_file(self) -> Path:
        return self.installer_dir / "requirements-selected.txt"

    @property
    def manifest(self) -> Path:
        return self.location / MANIFEST_NAME

    @property
    def icon_ico(self) -> Path:
        return self.location / "webcheck_pro.ico"

    @property
    def icon_png(self) -> Path:
        return self.location / "webcheck_pro.png"

    @property
    def logs_dir(self) -> Path:
        return self.location / "logs"


# ------------------------------------------------------------------ source --
INSTALLER_ROOT = Path(__file__).resolve().parent.parent     # folder that holds setup_gui.py


@dataclass
class Source:
    """What gets installed: a source tree (pyproject.toml + webcheck_pro/), or a prebuilt wheel
    (``wheels/`` wheelhouse or the installer copy's ``packages/``)."""
    root: Path
    kind: str                     # "tree" | "wheel"
    version: str
    wheel: Path | None = None
    wheelhouse: Path | None = None

    @property
    def offline(self) -> bool:
        return self.wheelhouse is not None

    def requirements(self, name: str) -> Path | None:
        p = self.root / name
        return p if p.is_file() else None

    def icon(self, ext: str) -> Path | None:
        for p in (self.root / "deploy" / "pyinstaller" / f"webcheck_pro.{ext}", self.root / f"webcheck_pro.{ext}"):
            if p.is_file():
                return p
        return None


_WHEEL_RX = re.compile(r"^webcheck_pro-([0-9][^-]*)-.*\.whl$", re.I)


def _version_from_tree(root: Path) -> str | None:
    init = root / PACKAGE / "__init__.py"
    if init.is_file():
        m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', init.read_text(encoding="utf-8"), re.M)
        if m:
            return m.group(1)
    pp = root / "pyproject.toml"
    if pp.is_file():
        m = re.search(r'^version\s*=\s*"([^"]+)"', pp.read_text(encoding="utf-8"), re.M)
        if m:
            return m.group(1)
    return None


def find_wheel(folder: Path) -> Path | None:
    if not folder.is_dir():
        return None
    hits = sorted((p for p in folder.iterdir() if _WHEEL_RX.match(p.name)), key=lambda p: p.name)
    return hits[-1] if hits else None


def detect_source(root: str | os.PathLike | None = None) -> Source:
    """Find what to install next to the installer. Raises ``FileNotFoundError`` with an explanation."""
    r = Path(root).resolve() if root else INSTALLER_ROOT
    if r.is_file() and _WHEEL_RX.match(r.name):
        return Source(r.parent, "wheel", _WHEEL_RX.match(r.name).group(1), wheel=r)
    wheelhouse = r / "wheels"
    wh = wheelhouse if wheelhouse.is_dir() and any(wheelhouse.glob("*.whl")) else None
    if (r / "pyproject.toml").is_file() and (r / PACKAGE / "__init__.py").is_file():
        return Source(r, "tree", _version_from_tree(r) or "0", wheel=find_wheel(wh) if wh else None, wheelhouse=wh)
    for folder in (wh, r / "packages", r / "dist"):
        if folder is not None:
            w = find_wheel(folder)
            if w:
                return Source(r, "wheel", _WHEEL_RX.match(w.name).group(1), wheel=w, wheelhouse=wh)
    raise FileNotFoundError(f"no WebCheck Pro package found in {r}: expected pyproject.toml + {PACKAGE}/ "
                            f"(source folder) or a webcheck_pro-*.whl in wheels/, packages/ or dist/")


def wheel_requirements(wheel: str | os.PathLike, extras: list[str] | tuple[str, ...] = (),
                       exclude: tuple[str, ...] = ()) -> list[str]:
    """``Requires-Dist`` of a wheel for the chosen extras, ``extra == ...`` markers removed,
    distributions in ``exclude`` (normalised names) dropped."""
    with zipfile.ZipFile(wheel) as zf:
        meta = next((n for n in zf.namelist() if n.endswith(".dist-info/METADATA")), None)
        if meta is None:
            raise ValueError(f"{wheel} has no METADATA")
        text = zf.read(meta).decode("utf-8")
    out: list[str] = []
    excl = {_norm(x) for x in exclude}
    for line in text.splitlines():
        if not line.startswith("Requires-Dist:"):
            if line == "":           # end of the header block
                break
            continue
        req = line.split(":", 1)[1].strip()
        spec, _, marker = req.partition(";")
        marker = marker.strip()
        m = re.search(r"""extra\s*==\s*["']([^"']+)["']""", marker)
        if m:
            if m.group(1) not in extras:
                continue
            marker = re.sub(r"""(\s*and\s*)?\(?\s*extra\s*==\s*["'][^"']+["']\s*\)?(\s*and\s*)?""", " ",
                            marker).strip()
            marker = re.sub(r"^and\s+|\s+and$", "", marker).strip()
        name = re.split(r"[\s\[<>=!~;(]", spec.strip(), maxsplit=1)[0]
        if _norm(name) in excl:
            continue
        item = spec.strip() + (f"; {marker}" if marker else "")
        if item not in out:
            out.append(item)
    return out


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()

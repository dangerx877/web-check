"""Cross-platform PyInstaller build for WebCheck Pro (Windows, macOS, Linux).

    python deploy/pyinstaller/build.py [--no-zip] [--no-smoke]

1. generates the icon (Pillow) if missing, 2. runs PyInstaller on webcheck_pro.spec (clean, one-folder),
3. smoke-tests the frozen CLI (`webcheck-pro version`, `scan --list-modules`), 4. zips
dist/WebCheckPro into dist/WebCheckPro-<version>-<os>-<arch>.zip.
Needs: pip install -r requirements.txt pyinstaller   (run from any directory).
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess  # nosec B404 - runs PyInstaller / the frozen CLI with fixed argv
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
NAME = "WebCheckPro"


def _version() -> str:
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib
    with open(ROOT / "pyproject.toml", "rb") as fh:
        return tomllib.load(fh)["project"]["version"]


def _os_tag() -> str:
    return {"win32": "windows", "darwin": "macos"}.get(sys.platform, "linux")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--no-zip", action="store_true")
    ap.add_argument("--no-smoke", action="store_true")
    ap.add_argument("--dist", default=str(ROOT / "dist"))
    ap.add_argument("--work", default=str(ROOT / "build" / "pyinstaller"))
    a = ap.parse_args(argv)
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("PyInstaller is not installed: pip install pyinstaller", file=sys.stderr)
        return 2
    if not (HERE / "webcheck_pro.ico").exists() or not (HERE / "webcheck_pro.png").exists():
        sys.path.insert(0, str(HERE))
        import make_icon
        make_icon.main(str(HERE))
    dist, work = Path(a.dist), Path(a.work)
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN",
           "--distpath", str(dist), "--workpath", str(work), str(HERE / "webcheck_pro.spec")]
    print("+", " ".join(cmd), flush=True)
    rc = subprocess.call(cmd, cwd=str(ROOT))  # nosec B603
    if rc:
        return rc
    out = dist / NAME
    if not a.no_smoke:
        exe = out / ("webcheck-pro.exe" if sys.platform == "win32" else "webcheck-pro")
        env = dict(os.environ, WCP_HOME=tempfile.mkdtemp(prefix="wcp-smoke-"), QT_QPA_PLATFORM="offscreen",
                   PYTHONIOENCODING="utf-8")
        for args in (["version"], ["scan", "--list-modules"]):
            r = subprocess.run([str(exe), *args], env=env, capture_output=True, text=True,  # nosec B603
                               encoding="utf-8", errors="replace", timeout=300)
            print(f"smoke {' '.join(args)} -> {r.returncode}\n{r.stdout[-800:]}{r.stderr[-800:]}")
            if r.returncode != 0:
                return r.returncode
        shutil.rmtree(env["WCP_HOME"], ignore_errors=True)
        vendor = list(out.rglob("vis-network.min.js"))
        if not vendor:
            print("frozen build lacks webcheck_pro/viz/vendor data files", file=sys.stderr)
            return 1
    if not a.no_zip:
        arch = platform.machine().lower().replace("amd64", "x86_64")
        base = dist / f"{NAME}-{_version()}-{_os_tag()}-{arch}"
        src = dist / f"{NAME}.app" if sys.platform == "darwin" and (dist / f"{NAME}.app").exists() else out
        archive = shutil.make_archive(str(base), "zip", root_dir=str(src.parent), base_dir=src.name)
        print("archive:", archive)
    return 0


if __name__ == "__main__":
    sys.exit(main())

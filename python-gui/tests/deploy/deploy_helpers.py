"""Helpers + fixtures for installation / upgrade / packaging tests (tests/deploy).

The wheel is built once per session from a *copy* of the source tree (no build/ or *.egg-info
left in the checkout). Build isolation is used (setuptools from PyPI) and, if that is not possible
(offline), the installed setuptools is tried without isolation.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]          # python-gui/
DEPLOY = ROOT / "deploy"
TESTS = ROOT / "tests"


def run(cmd, *, env=None, cwd=None, timeout=600, check=True, input=None):
    r = subprocess.run([str(c) for c in cmd], env=env, cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout, input=input)
    if check and r.returncode != 0:
        raise AssertionError(f"command failed ({r.returncode}): {' '.join(map(str, cmd))}\n"
                             f"--- stdout\n{r.stdout[-4000:]}\n--- stderr\n{r.stderr[-4000:]}")
    return r


@pytest.fixture(scope="session")
def wheel_path(tmp_path_factory) -> Path:
    src = tmp_path_factory.mktemp("src")
    shutil.copy2(ROOT / "pyproject.toml", src)
    shutil.copy2(ROOT / "README.md", src)
    shutil.copytree(ROOT / "webcheck_pro", src / "webcheck_pro",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    out = tmp_path_factory.mktemp("wheel")
    base = [sys.executable, "-m", "pip", "wheel", str(src), "--no-deps", "-q", "-w", str(out),
            "--disable-pip-version-check"]
    r = run(base, check=False, timeout=900)
    if r.returncode != 0:
        r2 = run(base + ["--no-build-isolation"], check=False, timeout=900)
        if r2.returncode != 0:
            pytest.skip(f"cannot build a wheel here (no network for build isolation and local setuptools "
                        f"failed):\n{r.stderr[-1500:]}\n{r2.stderr[-1500:]}")
    wheels = list(out.glob("webcheck_pro-*.whl"))
    assert len(wheels) == 1, wheels
    return wheels[0]


class Venv:
    def __init__(self, path: Path):
        self.path = path
        bindir = path / ("Scripts" if os.name == "nt" else "bin")
        self.python = bindir / ("python.exe" if os.name == "nt" else "python")
        self.bindir = bindir

    def script(self, name: str) -> Path:
        return self.bindir / (name + (".exe" if os.name == "nt" else ""))


@pytest.fixture(scope="session")
def installed_venv(tmp_path_factory, wheel_path) -> Venv:
    """Fresh venv (re-using the heavy system packages via --system-site-packages) + the wheel."""
    path = tmp_path_factory.mktemp("venv") / "v"
    venv.EnvBuilder(system_site_packages=True, with_pip=True, clear=True).create(path)
    v = Venv(path)
    run([v.python, "-m", "pip", "install", "--no-deps", "--no-index", "-q", "--disable-pip-version-check",
         str(wheel_path)], timeout=600)
    return v


def clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WCP_", "PYTHONPATH"))}
    env.update(QT_QPA_PLATFORM="offscreen", PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    env.update(extra)
    return env

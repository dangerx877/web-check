"""End to end: a real per-user install into a temp folder (real venv, real pip, real init), then Repair of a
tampered file + deleted menu entry, Uninstall keeping data, reinstall, Uninstall removing everything.

``--reuse-site-packages`` (hidden option for tests / offline labs) creates the venv with
``--system-site-packages`` so the already-installed heavy dependencies (PySide6 ...) are not downloaded.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SETUP = ROOT / "setup_gui.py"
PASSWORD = "E2e-Str0ng-Passw0rd!"

pytestmark = [pytest.mark.slow,
              pytest.mark.skipif(sys.platform != "linux", reason="end-to-end launcher checks are freedesktop-specific; "
                                 "Windows/macOS launcher + registry code is unit-tested with fakes")]


def setup(args, env, *, timeout=900):
    r = subprocess.run([sys.executable, str(SETUP), *args], env=env, capture_output=True, text=True, timeout=timeout,
                       cwd=str(Path(env["HOME"])))
    return r


@pytest.fixture()
def env(tmp_path):
    e = {k: v for k, v in os.environ.items() if not k.startswith(("WCP_", "XDG_", "PYTHONPATH"))}
    home = tmp_path / "home"
    home.mkdir()
    e.update(HOME=str(home), WCP_HOME=str(home / "wcp" / "webcheck-pro"), WCP_E2E_PW=PASSWORD,
             PYTHONIOENCODING="utf-8", QT_QPA_PLATFORM="offscreen")
    return e


def test_install_repair_uninstall(tmp_path, env):
    loc = tmp_path / "Apps" / "WebCheck Pro"            # a space in the path on purpose
    home = Path(env["HOME"])
    data = Path(env["WCP_HOME"])
    r = setup(["--install", "--location", str(loc), "--components", "desktop,server", "--admin-user", "admin",
               "--admin-password-env", "WCP_E2E_PW", "--yes", "--json", "--reuse-site-packages"], env)
    if r.returncode != 0 and '"key": "build"' in r.stdout and '"status": "failed"' in r.stdout:
        pytest.skip("cannot build the wheel here (no index for build isolation):\n" + r.stderr[-1500:])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    res = json.loads(r.stdout)
    assert res["ok"] and {s["key"]: s["status"] for s in res["steps"]}["init"] == "ok"
    assert PASSWORD not in r.stdout + r.stderr
    assert PASSWORD not in Path(res["log"]).read_text(encoding="utf-8")
    man = json.loads((loc / "install.json").read_text())
    assert man["version"] and len(man["files"]) > 100 and man["components"] == ["desktop", "server"]
    apps = home / ".local" / "share" / "applications"
    entry = apps / "webcheck-pro.desktop"
    assert entry.is_file() and f'"{loc}/venv/bin/webcheck-pro-gui"' in entry.read_text()
    assert (home / "Desktop" / "webcheck-pro.desktop").is_file()
    assert (loc / "installer" / "setup_gui.py").is_file() and list((loc / "installer" / "packages").glob("*.whl"))
    assert (data / "config" / "config.toml").is_file() and (data / "data" / "webcheck.db").is_file()
    cli = loc / "venv" / "bin" / "webcheck-pro"
    users = subprocess.run([str(cli), "user", "list"], env=env, capture_output=True, text=True, timeout=120)
    assert "admin" in users.stdout

    # --- break it: tamper with an installed file, delete a menu entry; repair from the installed copy
    target = Path(man["site_packages"]) / "webcheck_pro" / "cli.py"
    target.write_text(target.read_text() + "\n# tampered\n")
    entry.unlink()
    r = subprocess.run([sys.executable, str(loc / "installer" / "setup_gui.py"), "--repair", "--yes", "--json"],
                       env=env, capture_output=True, text=True, timeout=900, cwd=str(home))
    rep = json.loads(r.stdout)
    before = {c["key"]: c for c in rep["before"]}
    after = {c["key"]: c for c in rep["after"]}
    assert before["files"]["status"] == "problem" and "modified: webcheck_pro/cli.py" in before["files"]["items"]
    assert before["launchers"]["status"] == "problem"
    assert {a["fix"] for a in rep["actions"] if a["ok"]} >= {"reinstall", "launchers"}
    assert after["files"]["status"] == "ok" and after["launchers"]["status"] == "ok", rep
    assert r.returncode == 0 and rep["ok"], rep
    assert "# tampered" not in target.read_text() and entry.is_file()
    assert Path(rep["log"]).is_file() and "BEFORE" in Path(rep["log"]).read_text()

    # --- uninstall, keep data (default) + backup first
    r = setup(["--uninstall", "--location", str(loc), "--yes", "--json", "--backup-to", str(tmp_path / "bk")], env)
    un = json.loads(r.stdout)
    assert r.returncode == 0 and un["ok"] and not un["failed"], un
    assert not loc.exists() and not entry.exists() and not (home / "Desktop" / "webcheck-pro.desktop").exists()
    assert (data / "data" / "webcheck.db").is_file() and (data / "config" / "master.key").is_file()
    assert list((tmp_path / "bk").glob("wcp-backup-*"))

    # --- reinstall (data kept from before), then remove everything
    r = setup(["--install", "--location", str(loc), "--components", "server", "--no-shortcuts", "--no-init", "--yes",
               "--quiet", "--reuse-site-packages"], env)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    man2 = json.loads((loc / "install.json").read_text())
    assert man2["launchers"] == [] and man2["data_paths"]["data_dir"] == str(data / "data")
    r = setup(["--uninstall", "--location", str(loc), "--remove-data", "--yes", "--json"], env)
    un = json.loads(r.stdout)
    assert r.returncode == 0 and un["ok"] and not un["failed"], un
    assert not loc.exists() and not data.exists()
    assert (tmp_path / "Apps").is_dir()                 # the parent folder is not ours: untouched

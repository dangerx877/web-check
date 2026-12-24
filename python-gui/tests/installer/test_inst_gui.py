"""Drives the tkinter wizard in a subprocess under Xvfb (tkinter is not needed in the test interpreter)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def tk_python() -> str | None:
    for cand in (sys.executable, "/usr/bin/python3.12", "/usr/bin/python3"):
        if cand and Path(cand).exists():
            r = subprocess.run([cand, "-c", "import sys, tkinter; sys.exit(0 if sys.version_info >= (3, 11) else 1)"],
                               capture_output=True)
            if r.returncode == 0:
                return cand
    return None


@pytest.fixture(scope="module")
def runner():
    if sys.platform != "linux" or not shutil.which("xvfb-run"):
        pytest.skip("needs Linux + xvfb-run")
    py = tk_python()
    if not py:
        pytest.skip("no Python >= 3.11 with tkinter")
    return py


def test_wizard_pages_and_validation(runner, tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("WCP_", "XDG_"))}
    env.update(HOME=str(tmp_path / "home"), WCP_HOME=str(tmp_path / "home" / "wcp" / "webcheck-pro"))
    (tmp_path / "home").mkdir()
    loc = tmp_path / "loc"
    r = subprocess.run(["xvfb-run", "-a", "-s", "-screen 0 1024x768x24", runner, str(HERE / "gui_driver.py"), "test",
                        "--location", str(loc)], env=env, capture_output=True, text=True, timeout=300)
    line = next((x for x in r.stdout.splitlines() if x.startswith("RESULT ")), None)
    assert r.returncode == 0 and line, r.stdout[-2000:] + r.stderr[-2000:]
    res = json.loads(line[len("RESULT "):])
    assert res["sequence"] == ["welcome", "welcome", "location", "components", "location", "components"]
    e = res["errors"]
    assert "accept the licence" in e["welcome_no_accept"]
    assert "root" in e["location_root"] and "home folder" in e["location_home"]
    assert "protected system folder" in e["location_system"] and "absolute" in e["location_relative"]
    assert res["stayed"] == ["location"] * 4
    assert "at least the Desktop app" in e["components_none"]
    assert "12 characters" in e["password_weak"] and "do not match" in e["password_mismatch"]
    assert res["meter_weak"] == "Strength: too weak" and res["meter_ok"] == "Strength: strong"
    assert res["components_valid"] == [] and res["install_label"] == "Install"
    assert res["options"] == {"components": ["server"], "admin": "admin", "location": str(loc)}
    assert res["header_steps"][:3] == ["✓ Welcome", "✓ Location", "3  Components"]
    assert res["location_info"]["write"] == "yes"
    for mode in ("repair", "uninstall"):
        assert res[mode]["page"] == mode and "install.json missing" in res[mode]["error"]
        assert res[mode]["cancel_label"] == "Close"
    assert not loc.exists()                       # the wizard did not install anything before "Install"
    mod, un = res["existing_modify"], res["existing_uninstall"]
    assert mod["maint_shown"] and mod["existing"] == str(loc) + "-existing"
    assert mod["page"] == "components" and mod["flow"] == "modify"
    assert mod["components"] == ["server", "postgres"] and mod["init_default"] is False
    assert un["page"] == "uninstall" and un["flow"] == "uninstall"

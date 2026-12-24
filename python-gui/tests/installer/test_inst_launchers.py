"""Launchers: .desktop Exec quoting, Windows shortcut command (no data in argv), macOS bundle, registry."""

from __future__ import annotations

import os
import base64
import json
import plistlib
import shlex
import stat
import subprocess
from pathlib import Path

import pytest
from inst_helpers import FakeWinreg

from installer import launchers as L
from installer import registry as R
from installer.layout import Layout


def unquote_desktop_exec(s: str) -> list[str]:
    """Reference parser for the Desktop Entry spec (string unescape, then quoted-argument rules)."""
    s = s.replace("\\\\", "\x00")          # general string escaping: \\ -> \
    s = s.replace("\x00", "\\")
    out, cur, i, inq, have = [], "", 0, False, False
    while i < len(s):
        ch = s[i]
        if inq:
            if ch == "\\" and i + 1 < len(s) and s[i + 1] in '"`$\\':
                cur += s[i + 1]
                i += 2
                continue
            if ch == '"':
                inq = False
            else:
                cur += ch
        elif ch == '"':
            inq, have = True, True
        elif ch == " ":
            if cur or have:
                out.append(cur)
            cur, have = "", False
        else:
            cur += ch
        i += 1
    if cur or have:
        out.append(cur)
    return [a.replace("%%", "%") for a in out]


@pytest.mark.parametrize("args", [
    ["/opt/wcp/venv/bin/webcheck-pro-gui"],
    ["/home/ann/My Apps/venv/bin/python", "/home/ann/My Apps/installer/setup_gui.py", "--repair"],
    ['/weird "dir"/$HOME/`x`/back\\slash/100%/bin/python', "--uninstall"],
    ["/a/b", ""],
])
def test_desktop_exec_roundtrip(args):
    line = L.desktop_exec_quote(args)
    assert "\n" not in line
    assert unquote_desktop_exec(line) == args


def test_desktop_exec_examples():
    assert L.desktop_exec_quote(["/a b/c"]) == '"/a b/c"'
    assert L.desktop_exec_quote(["/x/100%"]) == "/x/100%%"
    assert L.desktop_exec_quote(['/x/"q"']) == '"/x/\\\\"q\\\\""'


def test_linux_entries(tmp_path):
    lay = Layout(tmp_path / "My Apps" / "wcp", "linux")
    entries = L.linux_entries(lay, ["desktop", "server"], tk_ok=False, icon=str(lay.icon_png))
    assert set(entries) == {"webcheck-pro.desktop", "webcheck-pro-api.desktop", "webcheck-pro-worker.desktop",
                            "webcheck-pro-setup.desktop"}
    main = entries["webcheck-pro.desktop"]
    assert main.startswith("[Desktop Entry]\nType=Application\n")
    exec_line = next(x for x in main.splitlines() if x.startswith("Exec="))
    assert unquote_desktop_exec(exec_line[5:]) == [str(lay.gui)]
    assert "Actions=repair;uninstall;" in main and "[Desktop Action repair]" in main
    setup = entries["webcheck-pro-setup.desktop"]
    assert "Terminal=true" in setup          # no tkinter -> console mode in a terminal
    assert "Terminal=false" in L.linux_entries(lay, ["server"], tk_ok=True)["webcheck-pro-setup.desktop"]
    assert "webcheck-pro.desktop" not in L.linux_entries(lay, ["server"], tk_ok=True)


def test_xdg_desktop_dir(tmp_path):
    cfg = tmp_path / ".config"
    cfg.mkdir()
    assert L.xdg_desktop_dir({}, tmp_path) == tmp_path / "Desktop"
    (cfg / "user-dirs.dirs").write_text('# comment\nXDG_DESKTOP_DIR="$HOME/Schreibtisch"\n')
    assert L.xdg_desktop_dir({}, tmp_path) == tmp_path / "Schreibtisch"


def test_windows_argument_quoting():
    q = L.win_args([r"C:\Users\Ann Lee\AppData\Local\Programs\WebCheckPro\installer\setup_gui.py", "--repair"])
    assert q == r'"C:\Users\Ann Lee\AppData\Local\Programs\WebCheckPro\installer\setup_gui.py" --repair'
    assert L.win_args(['a"b', "c d\\"]) == r'a\"b "c d\\"'


def test_windows_shortcut_specs_and_command():
    lay = Layout(Path(r"C:\Users\Ann Lee\AppData\Local\Programs\WebCheckPro"), "win32")
    specs = L.windows_shortcut_specs(lay, ["desktop", "server"], menu=True, desktop=True, icon="C:/x.ico")
    names = [(s.folder, s.subdir, s.name) for s in specs]
    assert ("Programs", "WebCheck Pro", "WebCheck Pro") in names
    assert ("Programs", "WebCheck Pro", "Repair WebCheck Pro") in names
    assert ("Programs", "WebCheck Pro", "Uninstall WebCheck Pro") in names
    assert ("Desktop", "", "WebCheck Pro") in names
    rep = next(s for s in specs if s.name == "Repair WebCheck Pro")
    assert rep.target.endswith("pythonw.exe")
    assert rep.arguments == f'"{lay.setup_script}" --repair'
    argv, env = L.windows_shortcut_command(specs)
    assert argv[1:6] == ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand"]
    script = base64.b64decode(argv[6]).decode("utf-16-le")
    assert script == L.PS_SHORTCUT_SCRIPT and "$env:WCP_SHORTCUT_SPECS" in script
    assert "Ann Lee" not in " ".join(argv)                       # data only in the environment
    data = json.loads(env["WCP_SHORTCUT_SPECS"])
    assert [d["name"] for d in data] == [s.name for s in specs]
    assert not L.windows_shortcut_specs(lay, ["server"], menu=False, desktop=True)   # desktop needs the GUI


def test_macos_launcher(tmp_path):
    argv = ["/Users/ann/Applications/Web Check/venv/bin/webcheck-pro-gui", "it's $HOME"]
    script = L.macos_launcher_script(argv)
    exec_line = next(x for x in script.splitlines() if x.startswith("exec "))
    assert shlex.split(exec_line)[1:-1] == argv and exec_line.endswith('"$@"')
    app = L.write_app_bundle(tmp_path / "WebCheck Pro.app", argv[:1], "WebCheck Pro", "3.0.0", L.bundle_id())
    info = plistlib.loads((app / "Contents" / "Info.plist").read_bytes())
    assert info["CFBundleExecutable"] == "launcher" and info["CFBundleShortVersionString"] == "3.0.0"
    exe = app / "Contents" / "MacOS" / "launcher"
    if os.name != "nt":                # Windows has no executable bit; the bundle is only used on macOS
        assert exe.stat().st_mode & stat.S_IXUSR
    if subprocess.run(["sh", "-n", str(exe)]).returncode != 0:
        pytest.fail("launcher is not valid sh")


# ------------------------------------------------------------------ registry --
def test_registry_roundtrip_with_fake_winreg():
    wr = FakeWinreg()
    lay = Layout(Path(r"C:\Users\Ann Lee\AppData\Local\Programs\WebCheckPro"), "win32")
    vals = R.uninstall_values(lay, "3.0.0", size_kb=123456, icon=r"C:\x\webcheck_pro.ico")
    assert vals["UninstallString"][0] == f'"{lay.pythonw}" "{lay.setup_script}" --uninstall'
    assert vals["ModifyPath"][0] == f'"{lay.pythonw}" "{lay.setup_script}" --repair'
    assert vals["EstimatedSize"] == (123456, "REG_DWORD") and vals["NoRepair"] == (0, "REG_DWORD")
    assert R.read_uninstall_entry(wr) is None
    assert R.entry_problems(None, vals)
    key = R.write_uninstall_entry(vals, wr)
    assert key == R.REGISTRY_ID and key.startswith("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\")
    stored = wr.keys[("HKCU", R.UNINSTALL_KEY)]
    assert stored["EstimatedSize"] == (123456, wr.REG_DWORD) and stored["DisplayName"] == ("WebCheck Pro", wr.REG_SZ)
    found = R.read_uninstall_entry(wr)
    assert found["InstallLocation"] == str(lay.location) and R.entry_problems(found, vals) == []
    found["ModifyPath"] = "x"
    assert any("ModifyPath" in p for p in R.entry_problems(found, vals))
    assert R.delete_uninstall_entry(wr) is True and R.delete_uninstall_entry(wr) is False
    assert wr.closed >= 2

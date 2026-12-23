"""Install locations, platform data folders and the path safety rules (all three OSes)."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

from installer import MANIFEST_NAME
from installer import platforms as P

WIN_ENV = {"LOCALAPPDATA": r"C:\Users\ann\AppData\Local", "APPDATA": r"C:\Users\ann\AppData\Roaming",
           "SystemDrive": "C:", "SystemRoot": r"C:\Windows", "ProgramFiles": r"C:\Program Files",
           "ProgramFiles(x86)": r"C:\Program Files (x86)", "ProgramData": r"C:\ProgramData",
           "TEMP": r"C:\Users\ann\AppData\Local\Temp"}
WIN_HOME = r"C:\Users\ann"


def test_default_locations():
    assert P.default_location("win32", WIN_ENV, WIN_HOME) == PureWindowsPath(r"C:\Users\ann\AppData\Local\Programs\WebCheckPro")
    assert P.default_location("darwin", {}, "/Users/ann") == PurePosixPath("/Users/ann/Applications/WebCheckPro")
    assert P.default_location("linux", {}, "/home/ann") == PurePosixPath("/home/ann/.local/share/webcheck-pro-app")
    assert P.default_location("linux", {"XDG_DATA_HOME": "/data/x"}, "/home/ann") == PurePosixPath("/data/x/webcheck-pro-app")


def test_default_location_never_overlaps_app_data():
    for plat, env, home in (("win32", WIN_ENV, WIN_HOME), ("darwin", {}, "/Users/ann"), ("linux", {}, "/home/ann")):
        loc = P.default_location(plat, env, home)
        chk = P.check_install_location(str(loc), platform=plat, env=env, home=home, check_fs=False)
        assert chk.ok, (plat, chk.errors)


def test_app_data_dirs_match_platformdirs_layout():
    w = P.app_data_dirs("win32", WIN_ENV, WIN_HOME)
    assert w["data_dir"] == PureWindowsPath(r"C:\Users\ann\AppData\Local\WebCheckPro\webcheck-pro")
    assert w["log_dir"] == w["data_dir"] / "Logs"
    m = P.app_data_dirs("darwin", {}, "/Users/ann")
    assert m["data_dir"] == PurePosixPath("/Users/ann/Library/Application Support/webcheck-pro")
    assert m["log_dir"] == PurePosixPath("/Users/ann/Library/Logs/webcheck-pro")
    lx = P.app_data_dirs("linux", {}, "/home/ann")
    assert lx["config_dir"] == PurePosixPath("/home/ann/.config/webcheck-pro")
    assert lx["log_dir"] == PurePosixPath("/home/ann/.local/state/webcheck-pro/log")
    h = P.app_data_dirs("linux", {"WCP_HOME": "/srv/wcp"}, "/home/ann")
    assert h["data_dir"] == PurePosixPath("/srv/wcp/data")


def test_app_data_dirs_agree_with_installed_app(monkeypatch):
    pytest.importorskip("platformdirs")
    from webcheck_pro.platform.paths import AppPaths
    monkeypatch.delenv("WCP_HOME", raising=False)
    real = AppPaths.default()
    ours = P.app_data_dirs()
    for k in ("config_dir", "data_dir", "cache_dir", "log_dir"):
        assert str(ours[k]) == str(real.__getattribute__(k)), k


@pytest.mark.parametrize("path,needle", [
    ("/", "root"), ("/usr/local/webcheck", "protected"), ("/etc/wcp", "protected"), ("/home", "home folder"),
    ("/home/ann", "home folder"), ("/home/ann/Desktop", "system or personal"), ("/home/ann/.local/share", "personal"),
    ("/tmp", "system or personal"), ("/System/Library/x", "protected"), ("/Applications", "system or personal"),
])
def test_posix_system_paths_refused(path, needle):
    prob = P.system_path_problem(PurePosixPath(path), "linux", {}, "/home/ann")
    assert prob and needle in prob


@pytest.mark.parametrize("path,needle", [
    ("C:\\", "root"), ("D:\\", "root"), (r"C:\Windows\WebCheck", "protected"), (r"C:\Program Files\WebCheckPro", "protected"),
    (r"c:\program files (x86)\x", "protected"), (r"C:\Users", "home folder"), (r"C:\Users\ann", "home"),
    (r"C:\USERS\ANN\APPDATA\LOCAL", "system or personal"), (r"C:\Users\ann\AppData\Local\Programs", "system or personal"),
    (r"C:\ProgramData\x", "protected"),
])
def test_windows_system_paths_refused_case_insensitive(path, needle):
    prob = P.system_path_problem(PureWindowsPath(path), "win32", WIN_ENV, WIN_HOME)
    assert prob and needle in prob


def test_allowed_locations():
    assert P.system_path_problem(PurePosixPath("/home/ann/apps/wcp"), "linux", {}, "/home/ann") is None
    assert P.system_path_problem(PurePosixPath("/tmp/x/wcp"), "linux", {}, "/home/ann") is None
    assert P.system_path_problem(PureWindowsPath(r"D:\Apps\WebCheckPro"), "win32", WIN_ENV, WIN_HOME) is None


def test_windows_lexical_normalisation():
    p = P.normalize(r"C:\Users\ann\AppData\Local\Programs\WebCheckPro\..\..\..\..", "win32", WIN_HOME)
    assert P.same_path(p, PureWindowsPath(r"C:\Users\ann"), "win32")
    chk = P.check_install_location(r"C:\Users\ann\x\..\..", platform="win32", env=WIN_ENV, home=WIN_HOME, check_fs=False)
    assert not chk.ok


def test_check_location_rules(tmp_path, monkeypatch):
    monkeypatch.setenv("WCP_HOME", str(tmp_path / "wcphome" / "webcheck-pro"))
    ok = P.check_install_location(str(tmp_path / "new" / "WebCheckPro"), components=["server"])
    assert ok.ok, ok.errors
    assert ok.free_mb and ok.required_mb == P.required_space_mb(["server"])
    full = tmp_path / "full"
    full.mkdir()
    (full / "notes.txt").write_text("mine")
    r = P.check_install_location(str(full))
    assert not r.ok and "not empty" in " ".join(r.errors)
    (full / MANIFEST_NAME).write_text("{}")
    r = P.check_install_location(str(full))
    assert r.ok and r.existing_install
    f = tmp_path / "afile"
    f.write_text("x")
    assert "not a folder" in " ".join(P.check_install_location(str(f)).errors)
    assert "absolute" in " ".join(P.check_install_location("relative/dir").errors)
    assert "choose" in " ".join(P.check_install_location("  ").errors)
    over = P.check_install_location(str(tmp_path / "wcphome" / "webcheck-pro" / "data" / "x"))
    assert "overlap the WebCheck Pro" in " ".join(over.errors)
    src = P.check_install_location(str(tmp_path / "src" / "inner"), source_dir=str(tmp_path / "src"))
    assert "source folder" in " ".join(src.errors)


def test_disk_space_check(tmp_path, monkeypatch):
    import collections
    usage = collections.namedtuple("usage", "total used free")
    monkeypatch.setattr(P.shutil, "disk_usage", lambda p: usage(10 ** 9, 0, 100 * 1024 * 1024))
    r = P.check_install_location(str(tmp_path / "x"), components=["desktop", "server"])
    assert not r.ok and "not enough disk space" in " ".join(r.errors)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_unwritable_location(tmp_path):
    ro = tmp_path / "ro"
    ro.mkdir()
    ro.chmod(0o500)
    try:
        if os.access(ro, os.W_OK):
            pytest.skip("running as a user that ignores permissions")
        r = P.check_install_location(str(ro / "WebCheckPro"))
        assert "not writable" in " ".join(r.errors)
    finally:
        ro.chmod(0o700)


def test_removal_rules(tmp_path):
    loc = tmp_path / "loc"
    assert P.removal_problem(loc / "venv", loc) is None
    assert "outside" in P.removal_problem(tmp_path / "other", loc)
    assert "outside" in P.removal_problem(loc / ".." / "escape", loc)
    assert P.removal_problem("/", loc)
    assert P.removal_problem(Path.home(), loc)


def test_launcher_and_data_dir_rules():
    lx = {"platform": "linux", "env": {}, "home": "/home/ann"}
    assert P.launcher_removal_problem("/home/ann/.local/share/applications/webcheck-pro.desktop", **lx) is None
    assert "not a launcher" in P.launcher_removal_problem("/home/ann/.bashrc", **lx)
    assert "not a WebCheck Pro" in P.launcher_removal_problem("/home/ann/.local/share/applications/firefox.desktop", **lx)
    assert P.launcher_removal_problem(r"C:\Users\ann\AppData\Roaming\Microsoft\Windows\Start Menu\Programs"
                                      r"\WebCheck Pro\WebCheck Pro.lnk", "win32", WIN_ENV, WIN_HOME) is None
    assert P.data_dir_problem("/home/ann/.local/share/webcheck-pro", **lx) is None
    assert P.data_dir_problem("/home/ann/.local/state/webcheck-pro/log", **lx) is None
    assert "not recognisably" in P.data_dir_problem("/home/ann/stuff/data", **lx)
    assert P.data_dir_problem("/home/ann", **lx)
    assert P.data_dir_problem(r"C:\Users\ann\AppData\Local\WebCheckPro\webcheck-pro", platform="win32", env=WIN_ENV,
                              home=WIN_HOME) is None

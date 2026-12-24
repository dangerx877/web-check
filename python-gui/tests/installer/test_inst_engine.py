"""Engine logic: source detection, requirements from the wheel, passwords, runner (streaming, cancel),
step runner + rollback, repair checks, uninstall planning/safety, console mode."""

from __future__ import annotations

import json
import re
import sys
import threading
import time
from pathlib import Path

import pytest
from inst_helpers import FakeWinreg, make_site_packages, make_wheel

from installer import cli as C
from installer import install as I
from installer import manifest as M
from installer import registry as R
from installer import repair as RP
from installer import uninstall as U
from installer.layout import INSTALLER_ROOT, Layout, detect_source, wheel_requirements
from installer.procs import Cancelled, CommandError, Runner

ROOT = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------------ source --
def test_detect_source_tree_and_wheels(tmp_path):
    src = detect_source(ROOT)
    assert src.kind == "tree" and src.version == __import__("webcheck_pro").__version__ and not src.offline
    (tmp_path / "wheels").mkdir()
    w = make_wheel(tmp_path / "wheels", [])
    (tmp_path / "wheels" / "httpx-0.27.0-py3-none-any.whl").write_bytes(b"")
    s2 = detect_source(tmp_path)
    assert s2.kind == "wheel" and s2.wheel == w and s2.offline and s2.version == "3.0.0"
    assert detect_source(w).wheel == w
    with pytest.raises(FileNotFoundError, match="no WebCheck Pro package"):
        detect_source(tmp_path / "wheels" / "..x")


def test_wheel_requirements_extras_and_exclude(tmp_path):
    w = make_wheel(tmp_path, ["PySide6>=6.6", "httpx>=0.27", "tomli>=2.0; python_version < \"3.11\"",
                              "psycopg[binary]>=3.1", "psycopg[binary]>=3.1; extra == \"postgres\"",
                              "pytest>=7.4; extra == \"dev\"", "pyinstaller>=6.3; extra == \"build\"",
                              "foo; python_version >= \"3.10\" and extra == \"dev\""])
    base = wheel_requirements(w)
    assert base == ["PySide6>=6.6", "httpx>=0.27", 'tomli>=2.0; python_version < "3.11"', "psycopg[binary]>=3.1"]
    dev = wheel_requirements(w, ["dev", "postgres"], exclude=("pyside6",))
    assert "PySide6>=6.6" not in dev and "pytest>=7.4" in dev and 'foo; python_version >= "3.10"' in dev
    assert dev.count("psycopg[binary]>=3.1") == 1 and not any("pyinstaller" in r for r in dev)
    assert "not-a-header" not in " ".join(dev)


# --------------------------------------------------------------- passwords --
def test_password_rules():
    assert I.password_problems("Sup3r-Secret-Pass!", "admin") == []
    assert any("12 characters" in p for p in I.password_problems("Ab1!", "admin"))
    assert any("two of" in p for p in I.password_problems("abcdefghijklmnop"))
    assert any("common" in p for p in I.password_problems("aaaaaaaaaaaaA1"))
    assert any("username" in p for p in I.password_problems("MyAdminPassword1", "admin"))
    assert I.password_strength("")[0] == 0 and I.password_strength("short")[1] == "too weak"
    assert I.password_strength("Sup3r-Secret-Pass!")[1] == "strong"


def test_install_options_validate(tmp_path):
    src = detect_source(ROOT)
    o = I.InstallOptions(tmp_path / "x", src, components=["dev"], admin_user="a b", admin_password="x")
    errs = " ".join(o.validate())
    assert "at least the Desktop app" in errs and "admin username" in errs and "12 characters" in errs
    assert "unknown component" in " ".join(I.InstallOptions(tmp_path, src, ["gui"]).validate())
    assert I.InstallOptions(tmp_path, src, ["server"], run_init=False).validate() == []


# ------------------------------------------------------------- log + runner --
def test_session_log_redacts_and_writes(tmp_path):
    events = []
    log = I.SessionLog(events.append)
    log.add_secret("Sup3r-Secret")
    log("before file Sup3r-Secret")
    log.open(tmp_path / "l" / "x.log")
    log("after")
    log.close()
    text = (tmp_path / "l" / "x.log").read_text()
    assert "Sup3r-Secret" not in text and "before file ********" in text and "after" in text
    assert [e["line"] for e in events][0] == "before file ********"


def test_runner_streams_lines_and_errors():
    lines = []
    r = Runner(lines.append)
    res = r.run([sys.executable, "-c", "import sys; print('one'); print('two', file=sys.stderr); print('three')"])
    assert res.returncode == 0 and res.lines == ["one", "two", "three"]
    assert lines[0].startswith("$ ") and lines[1:] == ["one", "two", "three"]
    with pytest.raises(CommandError) as ei:
        r.run([sys.executable, "-c", "print('bad'); raise SystemExit(3)"])
    assert ei.value.returncode == 3 and "bad" in str(ei.value)


def test_runner_stdin_is_not_logged():
    lines = []
    r = Runner(lines.append)
    res = r.run([sys.executable, "-c", "import sys; s=sys.stdin.readline().strip(); print(len(s))"],
                input_text="TopSecret123!\n")
    assert res.lines == ["13"] and not any("TopSecret" in x for x in lines)


def test_runner_cancel_stops_running_process():
    cancel = threading.Event()
    r = Runner(cancel=cancel)
    threading.Timer(0.5, cancel.set).start()
    t0 = time.time()
    with pytest.raises(Cancelled):
        r.run([sys.executable, "-c", "import time\nfor i in range(100):\n    print(i, flush=True); time.sleep(0.2)"])
    assert time.time() - t0 < 15


# --------------------------------------------------------- step runner -----
def _installer(tmp_path, monkeypatch, **kw):
    monkeypatch.setenv("WCP_HOME", str(tmp_path / "wcp" / "webcheck-pro"))
    opts = I.InstallOptions(tmp_path / "loc", detect_source(ROOT), ["server"], run_init=False, **kw)
    events = []
    inst = I.Installer(opts, emit=events.append)
    return inst, events


def test_failed_step_rolls_back_fresh_install(tmp_path, monkeypatch):
    inst, events = _installer(tmp_path, monkeypatch)
    calls = []

    def boom():
        calls.append("boom")
        (inst.lay.location / "venv").mkdir()
        raise RuntimeError("pip exploded")
    inst.steps = [I.Step("location", "Prepare", inst.s_location), I.Step("x", "Explode", boom),
                  I.Step("never", "Never", lambda: calls.append("never"))]
    res = inst.run()
    assert not res.ok and "pip exploded" in res.error and calls == ["boom"]
    assert [s["status"] for s in res.steps] == ["ok", "failed", "skipped"]
    assert not inst.lay.location.exists() and str(inst.lay.location) in res.rolled_back
    kinds = [e["type"] for e in events]
    assert kinds[0] == "steps" and kinds[-1] == "done" and "progress" in kinds


def test_cancel_between_steps(tmp_path, monkeypatch):
    inst, _ = _installer(tmp_path, monkeypatch)

    def press_cancel():
        inst.cancel.set()
        return "done"
    inst.steps = [I.Step("location", "Prepare", inst.s_location), I.Step("c", "Cancel", press_cancel),
                  I.Step("n", "Next", lambda: "never")]
    res = inst.run()
    assert res.cancelled and not res.ok and [s["status"] for s in res.steps] == ["ok", "ok", "cancelled"]
    assert not inst.lay.location.exists()


def test_existing_install_not_rolled_back(tmp_path, monkeypatch):
    loc = tmp_path / "loc"
    loc.mkdir()
    M.save_manifest(loc, M.new_manifest(loc, "2.0.0"))
    inst, _ = _installer(tmp_path, monkeypatch)
    assert inst.mode == "modify"
    inst.steps = [I.Step("x", "Explode", lambda: (_ for _ in ()).throw(RuntimeError("no")))]
    res = inst.run()
    assert not res.ok and loc.is_dir() and M.load_manifest(loc)["version"] == "2.0.0"


def test_location_step_refuses_unsafe_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("WCP_HOME", str(tmp_path / "wcp" / "webcheck-pro"))
    (tmp_path / "busy").mkdir()
    (tmp_path / "busy" / "mine.txt").write_text("x")
    opts = I.InstallOptions(tmp_path / "busy", detect_source(ROOT), ["server"], run_init=False)
    inst = I.Installer(opts)
    res = inst.run()
    assert not res.ok and "not empty" in res.error
    assert (tmp_path / "busy" / "mine.txt").read_text() == "x"          # nothing of the user's touched


def test_create_launchers_linux(tmp_path):
    if sys.platform in ("win32", "darwin"):
        pytest.skip("freedesktop launchers")
    lay = Layout(tmp_path / "loc", "linux")
    lay.bindir.mkdir(parents=True)
    (lay.python).symlink_to(sys.executable)
    home = tmp_path / "home"
    created = I.create_launchers(lay, ["desktop"], "3.0.0", menu=True, desktop=True, runner=Runner(), log=lambda s: None,
                                 home=home)
    names = sorted(Path(p).name for p in created)
    assert names == ["webcheck-pro-setup.desktop", "webcheck-pro.desktop", "webcheck-pro.desktop"]
    assert (home / "Desktop" / "webcheck-pro.desktop").stat().st_mode & 0o100


# ------------------------------------------------------------------- repair --
def _fake_install(tmp_path, *, launchers=True):
    loc = tmp_path / "loc"
    loc.mkdir()
    sp = make_site_packages(tmp_path, {"webcheck_pro/__init__.py": b"__version__='3.0.0'\n",
                                       "webcheck_pro/cli.py": b"print('x')\n"})
    m = M.new_manifest(loc, "3.0.0")
    lnk = tmp_path / "apps" / "webcheck-pro.desktop"
    if launchers:
        lnk.parent.mkdir()
        lnk.write_text("[Desktop Entry]\n")
    m.update(site_packages=str(sp), files=M.package_files(sp), components=["server"],
             launchers=[str(lnk)] if launchers else [])
    M.save_manifest(loc, m)
    return loc, sp, lnk


def test_repair_checks_on_broken_install(tmp_path):
    loc, sp, lnk = _fake_install(tmp_path)
    (sp / "webcheck_pro" / "cli.py").write_text("tampered")
    lnk.unlink()
    rep = RP.Repairer(loc)
    checks = {c.key: c for c in rep.run_checks()}
    assert checks["venv"].status == "problem" and checks["venv"].fix == "recreate_venv"
    assert checks["files"].status == "problem" and checks["files"].items == ["modified: webcheck_pro/cli.py"]
    assert checks["launchers"].fix == "launchers" and str(lnk) in checks["launchers"].items[0]
    assert checks["installer"].fix == "installer"
    assert checks["package"].status == "skipped" and checks["database"].status == "skipped"
    assert checks["archive"].status == "warning"
    if sys.platform == "win32":        # the real HKCU entry is checked on Windows (none for this fake install)
        assert checks["registry"].status == "problem" and checks["registry"].fix == "registry"
    else:
        assert "registry" not in checks


def test_repair_registry_check_with_fake_winreg(tmp_path):
    loc, *_ = _fake_install(tmp_path)
    wr = FakeWinreg()
    rep = RP.Repairer(loc, platform="win32", winreg=wr)
    reg = next(c for c in rep.run_checks() if c.key == "registry")
    assert reg.status == "problem" and reg.detail == "missing"
    R.write_uninstall_entry(rep.registry_values(), wr)
    reg = next(c for c in rep.run_checks() if c.key == "registry")
    assert reg.status == "ok"


def test_repair_report_text_and_restore_needs_consent(tmp_path):
    loc, *_ = _fake_install(tmp_path)
    rep = RP.Repairer(loc)
    c = RP.Check("database", "Database", "problem", "corrupt", "restore_backup")
    acts = rep.apply([c], allow_restore=False)
    assert acts[0]["fix"] == "restore_backup" and not acts[0]["ok"] and "not confirmed" in acts[0]["detail"]
    r = RP.RepairReport(str(loc), [c], acts, [])
    assert "BEFORE" in r.text() and "problems remain" in r.text() and not r.ok


# ---------------------------------------------------------------- uninstall --
def _manifest_with(loc: Path, **kw) -> dict:
    m = M.new_manifest(loc, "3.0.0")
    m.update(kw)
    return m


def test_uninstall_plan_safety(tmp_path):
    loc = tmp_path / "loc"
    (loc / "venv").mkdir(parents=True)
    apps = tmp_path / "apps"
    apps.mkdir()
    m = _manifest_with(loc, created=[str(loc / "venv"), str(loc / "install.json"), str(tmp_path / "elsewhere"),
                                     str(loc), "/etc"],
                       launchers=[str(apps / "webcheck-pro.desktop"), str(tmp_path / ".bashrc")],
                       registry=[R.REGISTRY_ID, r"HKCU\Software\Other"],
                       data_paths={"config_dir": str(tmp_path / "cfg" / "webcheck-pro"),
                                   "data_dir": str(tmp_path / "share" / "webcheck-pro"),
                                   "cache_dir": str(tmp_path / "share" / "webcheck-pro" / "cache"),
                                   "log_dir": str(tmp_path / "custom" / "logs")})
    keep = U.plan_uninstall(loc, manifest=m)
    removed = [p for p, _ in keep.remove]
    assert str(loc / "venv") in removed and removed[-1] == str(loc / "install.json")
    assert str(apps / "webcheck-pro.desktop") in removed
    refused = dict(keep.refused)
    assert "outside the install folder" in refused[str(tmp_path / "elsewhere")]
    assert refused["/etc"] and "not a launcher" in refused[str(tmp_path / ".bashrc")]
    assert "unknown registry key" in refused[r"HKCU\Software\Other"]
    assert keep.registry == [R.REGISTRY_ID] and keep.data_remove == []
    assert len(keep.keep) == 3                     # cache dir is inside data dir: only outermost dirs listed
    rm = U.plan_uninstall(loc, manifest=m, remove_data=True)
    assert rm.data_remove == [str(tmp_path / "cfg" / "webcheck-pro"), str(tmp_path / "share" / "webcheck-pro")]
    assert "not recognisably" in dict(rm.refused)[str(tmp_path / "custom" / "logs")]


def test_uninstall_plan_refuses_foreign_manifest(tmp_path):
    loc = tmp_path / "loc"
    loc.mkdir()
    with pytest.raises(M.ManifestError, match="belongs to"):
        U.plan_uninstall(loc, manifest=_manifest_with(tmp_path / "other"))
    with pytest.raises(M.ManifestError, match="refusing"):
        U.plan_uninstall("/", manifest=_manifest_with(Path("/")))


def test_uninstall_execute_keeps_data_and_user_files(tmp_path):
    loc = tmp_path / "loc"
    for d in ("venv/bin", "installer", "logs"):
        (loc / d).mkdir(parents=True)
    (loc / "repair-20260101-000000.log").write_text("r")
    (loc / "my-notes.txt").write_text("user file")
    data = tmp_path / "share" / "webcheck-pro"
    data.mkdir(parents=True)
    (data / "webcheck.db").write_text("db")
    lnk = tmp_path / "apps" / "webcheck-pro.desktop"
    lnk.parent.mkdir()
    lnk.write_text("x")
    m = _manifest_with(loc, created=[str(loc / x) for x in ("venv", "installer", "logs", "install.json")],
                       launchers=[str(lnk)], data_paths={"data_dir": str(data)})
    M.save_manifest(loc, m)
    plan = U.plan_uninstall(loc)
    res = U.Uninstaller(plan).run()
    assert res.ok and not res.failed
    assert not (loc / "venv").exists() and not lnk.exists() and not (loc / "install.json").exists()
    assert not (loc / "repair-20260101-000000.log").exists()
    assert (loc / "my-notes.txt").read_text() == "user file"            # unknown files are never deleted
    assert any("not created by Setup" in k for k in res.kept)
    assert (data / "webcheck.db").exists() and str(data) in res.kept


def test_uninstall_aborts_when_backup_fails(tmp_path):
    loc = tmp_path / "loc"
    (loc / "venv").mkdir(parents=True)
    M.save_manifest(loc, _manifest_with(loc, created=[str(loc / "venv"), str(loc / "install.json")]))
    res = U.Uninstaller(U.plan_uninstall(loc)).run(backup_to=tmp_path / "bk")
    assert not res.ok and "nothing was removed" in res.error
    assert (loc / "venv").is_dir() and (loc / "install.json").is_file()


def test_windows_relocation_rules(tmp_path):
    assert not U.needs_relocation(tmp_path, platform="linux")
    assert not U.needs_relocation(INSTALLER_ROOT.parent, platform="win32", env={U.RELOCATED_ENV: "1"})
    assert U.needs_relocation(INSTALLER_ROOT.parent, platform="win32", env={})


# ---------------------------------------------------------------------- cli --
def test_tk_missing_help():
    assert "apt install python3-tk" in C.tk_missing_help("linux", 'ID=ubuntu\nID_LIKE=debian\n')
    assert "dnf install python3-tkinter" in C.tk_missing_help("linux", 'ID="fedora"\n')
    assert "pacman -S tk" in C.tk_missing_help("linux", "ID=arch\n")
    assert "brew install python-tk@" in C.tk_missing_help("darwin")
    assert "tcl/tk" in C.tk_missing_help("win32")


def test_console_install_refuses_unsafe_location(capsys):
    rc = C.main(["--install", "--location", "/", "--yes", "--quiet", "--components", "server"])
    assert rc == C.EXIT_USAGE and "refusing to install here" in capsys.readouterr().err


def test_console_repair_and_uninstall_need_an_installation(tmp_path, capsys):
    assert C.main(["--repair", "--console", "--location", str(tmp_path)]) == C.EXIT_USAGE
    assert "install.json missing" in capsys.readouterr().err
    assert C.main(["--uninstall", "--yes", "--location", str(tmp_path)]) == C.EXIT_USAGE


def test_console_check_only_json(tmp_path, capsys):
    loc, *_ = _fake_install(tmp_path)
    rc = C.main(["--repair", "--check-only", "--json", "--location", str(loc)])
    out = json.loads(capsys.readouterr().out)
    assert rc == C.EXIT_FAIL and out["actions"] == [] and out["after"] == []
    assert {c["key"] for c in out["before"] if c["status"] == "problem"} >= {"venv", "installer"}
    assert Path(out["log"]).is_file()


def test_no_shell_true_anywhere():
    for f in (ROOT / "installer").glob("*.py"):
        text = f.read_text(encoding="utf-8")
        assert not re.search(r"[,(]\s*shell\s*=\s*True", text), f
        assert "os.system(" not in text and "os.popen(" not in text, f

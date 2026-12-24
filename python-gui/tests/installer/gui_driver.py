"""Drives the tkinter wizard (run under Xvfb with a Python that has tkinter).

    python gui_driver.py test    --location DIR            # page sequence + validation errors -> JSON on stdout
    python gui_driver.py screens --location DIR --shots DIR  # real install + repair + uninstall pages, screenshots

Used by tests/installer/test_installer_gui.py; ``screens`` also produces the documentation screenshots.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import tkinter as tk  # noqa: E402

from installer.cli import build_parser  # noqa: E402
from installer.gui import App  # noqa: E402


def make_app(argv: list[str]) -> tuple[tk.Tk, App]:
    root = tk.Tk()
    root.geometry("820x600+0+0")
    app = App(root, build_parser().parse_args(argv))
    app.ask = lambda title, msg: True          # confirmations are answered "yes"
    pump(root)
    return root, app


def pump(root: tk.Tk, seconds: float = 0.15) -> None:
    end = time.time() + seconds
    while time.time() < end:
        root.update()
        time.sleep(0.02)


def wait_until(root: tk.Tk, cond, timeout: float = 600.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        root.update()
        if cond():
            return True
        time.sleep(0.05)
    return False


def shot(root: tk.Tk, shots: Path | None, name: str) -> None:
    if shots is None:
        return
    pump(root, 0.4)
    out = shots / f"installer_{name}.png"
    if shutil.which("import"):
        subprocess.run(["import", "-window", "root", "-crop", "820x600+0+0", str(out)], check=True)
    else:  # x11-apps + imagemagick convert
        xwd = out.with_suffix(".xwd")
        subprocess.run(["xwd", "-root", "-silent", "-out", str(xwd)], check=True)
        subprocess.run(["convert", str(xwd), str(out)], check=True)
        xwd.unlink()
    print(f"screenshot {out}", file=sys.stderr)


# ------------------------------------------------------------------ test --
def run_test(loc: str) -> dict:
    res: dict = {"sequence": [], "errors": {}}
    root, app = make_app(["--location", loc])
    seq = res["sequence"]
    seq.append(app.current_key)
    app.btn_next.invoke()
    pump(root)
    res["errors"]["welcome_no_accept"] = app.page.error_var.get()
    seq.append(app.current_key)
    app.pages["welcome"].accept_var.set(True)
    app.btn_next.invoke()
    pump(root)
    seq.append(app.current_key)
    lp = app.pages["location"]
    for key, value in (("root", "/"), ("home", str(Path.home())), ("system", "/usr/lib/webcheck"),
                       ("relative", "relative/dir")):
        lp.path_var.set(value)
        pump(root)
        app.btn_next.invoke()
        pump(root)
        res["errors"][f"location_{key}"] = app.page.error_var.get()
        res.setdefault("stayed", []).append(app.current_key)
    lp.path_var.set(loc)
    pump(root)
    res["location_info"] = {k: v.get() for k, v in lp.vars.items()}
    app.btn_next.invoke()
    pump(root)
    seq.append(app.current_key)
    cp = app.pages["components"]
    res["install_label"] = str(app.btn_next.cget("text"))
    cp.comp_vars["desktop"].set(False)
    cp.comp_vars["server"].set(False)
    cp.pw_var.set("Sup3r-Secret-Pass!")
    cp.pw2_var.set("Sup3r-Secret-Pass!")
    app.btn_next.invoke()
    pump(root)
    res["errors"]["components_none"] = app.page.error_var.get()
    cp.comp_vars["server"].set(True)
    cp.pw_var.set("short")
    cp.pw2_var.set("short")
    app.btn_next.invoke()
    pump(root)
    res["errors"]["password_weak"] = app.page.error_var.get()
    res["meter_weak"] = cp.meter_var.get()
    cp.pw_var.set("Sup3r-Secret-Pass!")
    cp.pw2_var.set("Sup3r-Secret-Pass?")
    app.btn_next.invoke()
    pump(root)
    res["errors"]["password_mismatch"] = app.page.error_var.get()
    cp.pw2_var.set("Sup3r-Secret-Pass!")
    pump(root)
    res["meter_ok"] = cp.meter_var.get()
    res["components_valid"] = cp.validate()
    res["options"] = {"components": app.install_options().components, "admin": app.install_options().admin_user,
                      "location": str(app.install_options().location)}
    app.btn_back.invoke()
    pump(root)
    seq.append(app.current_key)
    app.btn_next.invoke()
    pump(root)
    seq.append(app.current_key)
    res["header_steps"] = [w.cget("text") for w in app.steps_bar.winfo_children() if w.cget("text") != "›"]
    root.destroy()
    # an existing installation: Welcome offers Modify / Repair / Uninstall
    from installer import manifest as M
    ex = Path(loc + "-existing")
    ex.mkdir(parents=True)
    m = M.new_manifest(ex, "3.0.0")
    m["components"] = ["server", "postgres"]
    M.save_manifest(ex, m)
    for choice in ("modify", "uninstall"):
        root, app = make_app(["--location", str(ex)])
        wp = app.pages["welcome"]
        out = {"existing": str(app.existing), "maint_shown": bool(wp.maint.winfo_manager())}
        wp.maint_var.set(choice)
        wp.accept_var.set(True)
        app.btn_next.invoke()
        wait_until(root, lambda: not app.busy, 30)
        out.update(page=app.current_key, flow=app.flow_name)
        if choice == "modify":
            out["components"] = app.pages["components"].components()
            out["init_default"] = app.pages["components"].init_var.get()
        res[f"existing_{choice}"] = out
        root.destroy()
    # repair + uninstall pages for a folder without an installation
    for mode in ("--repair", "--uninstall"):
        root, app = make_app([mode, "--location", loc])
        wait_until(root, lambda: not app.busy, 30)
        pump(root)
        res[mode.strip("-")] = {"page": app.current_key, "error": app.page.error_var.get(),
                                "cancel_label": str(app.btn_cancel.cget("text"))}
        root.destroy()
    return res


# --------------------------------------------------------------- screens --
def run_screens(loc: str, shots: Path) -> dict:
    shots.mkdir(parents=True, exist_ok=True)
    out: dict = {}
    root, app = make_app(["--location", loc])
    app.pages["welcome"].accept_var.set(True)
    shot(root, shots, "1_welcome")
    app.btn_next.invoke()
    pump(root, 0.5)
    shot(root, shots, "2_location")
    app.btn_next.invoke()
    pump(root)
    cp = app.pages["components"]
    cp.comp_vars["desktop"].set(False)      # no PySide6 download for the screenshot run
    cp.comp_vars["postgres"].set(True)
    cp.update_size()
    cp.pw_var.set("Sup3r-Secret-Pass!")
    cp.pw2_var.set("Sup3r-Secret-Pass!")
    shot(root, shots, "3_components")
    app.btn_next.invoke()
    prog = app.pages["progress"]
    wait_until(root, lambda: "Collecting" in prog.log.get("1.0", "end") or "Downloading" in prog.log.get("1.0", "end")
               or prog.result is not None, 600)
    pump(root, 2.0)
    shot(root, shots, "4_progress")
    wait_until(root, lambda: prog.result is not None, 1800)
    out["install"] = prog.result
    pump(root, 0.5)
    shot(root, shots, "4b_progress_done")
    app.btn_next.invoke()
    pump(root, 0.5)
    shot(root, shots, "5_finish")
    app.pages["finish"].launch_var.set(False)
    root.destroy()
    if not (prog.result or {}).get("ok"):
        return out
    # tamper with an installed file + delete a menu entry, then repair
    man = json.loads((Path(loc) / "install.json").read_text())
    target = Path(man["site_packages"]) / "webcheck_pro" / "cli.py"
    with open(target, "a", encoding="utf-8") as fh:
        fh.write("\n# tampered\n")
    for p in man["launchers"]:
        if p.endswith("webcheck-pro-setup.desktop"):
            os.unlink(p)
    root, app = make_app(["--repair", "--location", loc])
    page = app.pages["repair"]
    wait_until(root, lambda: bool(page.checks) and not app.busy, 300)
    pump(root, 0.5)
    shot(root, shots, "6_repair_checks")
    page.btn_repair.invoke()
    wait_until(root, lambda: page.report is not None, 900)
    out["repair"] = {"ok": page.report["ok"], "log": page.report["log"]}
    pump(root, 0.5)
    shot(root, shots, "7_repair_report")
    root.destroy()
    root, app = make_app(["--uninstall", "--location", loc])
    page = app.pages["uninstall"]
    wait_until(root, lambda: page.plan is not None, 120)
    page.backup_var.set(True)
    pump(root, 0.5)
    shot(root, shots, "8_uninstall")
    page.data_var.set("keep")
    page.backup_var.set(False)
    page.btn_go.invoke()
    wait_until(root, lambda: page.done, 300)
    pump(root, 0.5)
    shot(root, shots, "9_uninstall_done")
    out["uninstalled"] = not (Path(loc) / "install.json").exists()
    root.destroy()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["test", "screens"])
    ap.add_argument("--location", required=True)
    ap.add_argument("--shots")
    a = ap.parse_args()
    res = run_test(a.location) if a.mode == "test" else run_screens(a.location, Path(a.shots))
    print("RESULT " + json.dumps(res, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

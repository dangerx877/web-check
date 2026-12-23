"""Command line of ``setup_gui.py``: wizard (default), ``--install``/``--modify``/``--repair``/``--uninstall``
in console mode (``--console``/``--yes``/``--quiet``/``--json``; no tkinter needed)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable

from . import COMPONENTS, DEFAULT_COMPONENTS, INSTALLER_VERSION, PRODUCT
from . import manifest as M
from . import platforms as P
from .layout import INSTALLER_ROOT, detect_source

EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_CANCEL = 0, 1, 2, 3


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="setup_gui.py", description=f"{PRODUCT} Setup {INSTALLER_VERSION}: install, "
                                 "modify, repair or uninstall (graphical wizard unless a console option is given)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--install", action="store_true", help="install (or upgrade) without the wizard")
    mode.add_argument("--modify", action="store_true", help="change the components of an existing installation")
    mode.add_argument("--repair", action="store_true", help="check and repair an installation")
    mode.add_argument("--uninstall", action="store_true", help="remove an installation")
    ap.add_argument("--location", metavar="DIR", help="install folder (default: per-user, see docs/INSTALLER.md)")
    ap.add_argument("--components", metavar="LIST",
                    help=f"comma separated: {','.join(COMPONENTS)} (default: {','.join(DEFAULT_COMPONENTS)})")
    ap.add_argument("--source", metavar="DIR", help="package folder (default: the folder of setup_gui.py)")
    ap.add_argument("--no-shortcuts", action="store_true", help="no desktop shortcut and no menu entries")
    ap.add_argument("--no-desktop-shortcut", action="store_true", help="no desktop shortcut")
    ap.add_argument("--no-menu", action="store_true", help="no Start Menu / application menu entries")
    ap.add_argument("--no-init", action="store_true", help="do not run 'webcheck-pro init' after installing")
    ap.add_argument("--admin-user", metavar="NAME", help="create this admin account during init")
    pw = ap.add_mutually_exclusive_group()
    pw.add_argument("--admin-password-env", metavar="VAR", help="admin password from this environment variable")
    pw.add_argument("--admin-password-stdin", action="store_true", help="read the admin password from stdin")
    ap.add_argument("--check-only", action="store_true", help="repair: only report, change nothing")
    ap.add_argument("--restore-backup", action="store_true",
                    help="repair: allow restoring the latest backup if the database is corrupt")
    data = ap.add_mutually_exclusive_group()
    data.add_argument("--keep-data", action="store_true", help="uninstall: keep config, database, backups, logs (default)")
    data.add_argument("--remove-data", action="store_true", help="uninstall: also delete the user data folders")
    ap.add_argument("--backup-to", metavar="DIR", help="uninstall: back up the data into DIR first")
    ap.add_argument("--backup-passphrase-env", metavar="VAR",
                    help="uninstall: encrypt that backup with a passphrase (includes the master key)")
    ap.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation (console mode)")
    ap.add_argument("-q", "--quiet", action="store_true", help="console mode, no live output")
    ap.add_argument("--json", action="store_true", help="console mode, print the result as JSON")
    ap.add_argument("--console", action="store_true", help="console mode even if tkinter is available")
    ap.add_argument("--reuse-site-packages", action="store_true", help=argparse.SUPPRESS)  # tests / offline labs
    return ap


# ------------------------------------------------------------------ helpers --
def tk_available() -> tuple[bool, str]:
    try:
        import tkinter  # noqa: F401
        return True, ""
    except ImportError as e:
        return False, str(e)


def tk_missing_help(platform: str = sys.platform, os_release: str | None = None) -> str:
    v = f"{sys.version_info[0]}.{sys.version_info[1]}"
    if platform == "darwin":
        return (f"tkinter is missing from this Python. Use the python.org installer (includes Tk), or with Homebrew: "
                f"brew install python-tk@{v}")
    if platform == "win32":
        return "tkinter is missing: re-run the python.org installer, choose Modify and tick 'tcl/tk and IDLE'."
    if os_release is None:
        try:
            os_release = Path("/etc/os-release").read_text(encoding="utf-8")
        except OSError:
            os_release = ""
    ids = " ".join(line.split("=", 1)[1].strip('"').lower() for line in os_release.splitlines()
                   if line.startswith(("ID=", "ID_LIKE=")))
    if any(x in ids for x in ("debian", "ubuntu")):
        cmd = "sudo apt install python3-tk"
    elif any(x in ids for x in ("fedora", "rhel", "centos")):
        cmd = "sudo dnf install python3-tkinter"
    elif "arch" in ids:
        cmd = "sudo pacman -S tk"
    elif "suse" in ids:
        cmd = "sudo zypper install python3-tk"
    elif "alpine" in ids:
        cmd = "sudo apk add python3-tkinter"
    else:
        cmd = "install your distribution's python3-tk / python3-tkinter package"
    return f"tkinter (Tk GUI toolkit) is missing for {sys.executable}. Fix: {cmd}"


def parse_components(s: str | None) -> list[str]:
    if not s:
        return list(DEFAULT_COMPONENTS)
    return [c.strip().lower() for c in s.split(",") if c.strip()]


def candidate_locations(explicit: str | None = None) -> list[str]:
    cands: list[str] = []
    if explicit:
        cands.append(explicit)
    if (INSTALLER_ROOT.parent / M.manifest_path("").name).is_file() and INSTALLER_ROOT.name == "installer":
        cands.append(str(INSTALLER_ROOT.parent))            # running from <location>/installer
    if sys.platform == "win32":
        from .repair import manifest_registered_location
        reg = manifest_registered_location()
        if reg:
            cands.append(reg)
    cands.append(str(P.default_location()))
    return cands


def find_existing(explicit: str | None = None) -> Path | None:
    from .repair import find_installations
    found = find_installations(candidate_locations(explicit))
    return found[0] if found else None


class Printer:
    """Console event sink (live log + step marks). ``--json`` keeps stdout for the JSON result."""

    def __init__(self, quiet: bool, json_mode: bool):
        self.quiet, self.out = quiet, (sys.stderr if json_mode else sys.stdout)
        enc = (getattr(self.out, "encoding", None) or "ascii").lower()
        try:
            "✓✗".encode(enc)
            self.marks = {"ok": "✓", "failed": "✗", "warning": "!", "skipped": "-", "cancelled": "✗", "running": ">"}
        except (UnicodeEncodeError, LookupError):
            self.marks = {"ok": "OK", "failed": "X", "warning": "!", "skipped": "-", "cancelled": "X", "running": ">"}
        self.titles: list[str] = []

    def __call__(self, ev: dict[str, Any]) -> None:
        t = ev.get("type")
        if t == "steps":
            self.titles = ev["steps"]
        elif t == "log" and not self.quiet:
            print(ev["line"], file=self.out, flush=True)
        elif t == "step" and ev["status"] != "running" and not self.quiet:
            print(f"{self.marks.get(ev['status'], '?')} {self.titles[ev['index']]}"
                  + (f"  ({ev['detail']})" if ev.get("detail") else ""), file=self.out, flush=True)


def run_cancellable(fn: Callable[[], Any], cancel: threading.Event) -> Any:
    """Run ``fn`` in a worker thread; Ctrl+C sets ``cancel`` (the engine stops the running command safely)."""
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["result"] = fn()
        except BaseException as e:  # noqa: BLE001 - re-raised in the main thread
            box["error"] = e
    t = threading.Thread(target=target, daemon=True)
    t.start()
    while t.is_alive():
        try:
            t.join(0.2)
        except KeyboardInterrupt:
            print("\ncancelling ...", file=sys.stderr, flush=True)
            cancel.set()
    if "error" in box:
        raise box["error"]
    return box.get("result")


def confirm(prompt: str, a: argparse.Namespace) -> bool:
    if a.yes:
        return True
    if not (sys.stdin and sys.stdin.isatty()):
        print(f"{prompt} - not confirmed (no terminal): pass --yes", file=sys.stderr)
        return False
    return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")


def emit_result(a: argparse.Namespace, data: dict[str, Any], text: str) -> None:
    if a.json:
        print(json.dumps(data, indent=2, default=str))
    elif text:
        print(text)


# ------------------------------------------------------------------- modes --
def admin_password(a: argparse.Namespace) -> str:
    if a.admin_password_env:
        v = os.environ.get(a.admin_password_env, "")
        if not v:
            raise SystemExit(f"error: environment variable {a.admin_password_env} is not set")
        return v
    if a.admin_password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    if sys.stdin and sys.stdin.isatty():
        pw = getpass.getpass(f"Password for admin {a.admin_user}: ")
        if getpass.getpass("Repeat: ") != pw:
            raise SystemExit("error: passwords do not match")
        return pw
    raise SystemExit("error: --admin-user needs --admin-password-env VAR or --admin-password-stdin (no terminal)")


def console_install(a: argparse.Namespace, *, modify: bool = False) -> int:
    from .install import InstallOptions, Installer
    try:
        src = detect_source(a.source)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE
    loc = a.location or (str(find_existing() or "") if modify else "") or str(P.default_location())
    prev = None
    try:
        prev = M.load_manifest(loc)
    except M.ManifestError:
        if modify:
            print(f"error: no installation found in {loc}", file=sys.stderr)
            return EXIT_USAGE
    comps = parse_components(a.components) if a.components or not prev else list(prev.get("components", []))
    run_init = not a.no_init and not (modify and not a.admin_user)
    pw = admin_password(a) if (run_init and a.admin_user) else ""
    opts = InstallOptions(Path(P.normalize(loc)), src, comps, desktop_shortcut=not (a.no_shortcuts or a.no_desktop_shortcut),
                          menu_entry=not (a.no_shortcuts or a.no_menu), run_init=run_init,
                          admin_user=a.admin_user or "", admin_password=pw, reuse_site_packages=a.reuse_site_packages)
    errs = opts.validate()
    chk = P.check_install_location(opts.location, components=comps,
                                   source_dir=None if src.root == Path(opts.location) / "installer" else src.root)
    errs += chk.errors
    if errs:
        for e in errs:
            print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE
    if not a.quiet and not a.json:
        print(f"{PRODUCT} {src.version} -> {opts.location} [{', '.join(comps)}]"
              + (f" (offline from {src.wheelhouse})" if src.offline else ""))
    if not confirm(f"{'Modify' if prev else 'Install'} {PRODUCT} in {opts.location}?", a):
        return EXIT_CANCEL
    cancel = threading.Event()
    inst = Installer(opts, emit=Printer(a.quiet, a.json), cancel=cancel)
    res = run_cancellable(inst.run, cancel)
    text = ("Installed." if res.ok else "Cancelled." if res.cancelled else f"FAILED: {res.error}") + \
        (f"\nLog: {res.log_path}" if res.log_path else "")
    emit_result(a, res.to_dict(), text)
    return EXIT_OK if res.ok else (EXIT_CANCEL if res.cancelled else EXIT_FAIL)


def console_repair(a: argparse.Namespace) -> int:
    from .repair import Repairer
    loc = a.location or find_existing()
    if not loc:
        print("error: no installation found; pass --location DIR", file=sys.stderr)
        return EXIT_USAGE
    try:
        cancel = threading.Event()
        rep_obj = Repairer(loc, emit=Printer(a.quiet, a.json), cancel=cancel)
    except M.ManifestError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE

    def ask_restore(check: Any) -> bool:
        return confirm("The database is corrupt. Restore the latest backup (the corrupt file is kept)?",
                       argparse.Namespace(yes=False))
    rep = run_cancellable(lambda: rep_obj.repair(apply=not a.check_only, allow_restore=a.restore_backup,
                                                 confirm_restore=None if a.yes else ask_restore), cancel)
    # the live log already ends with the report; --quiet prints it once at the end
    emit_result(a, rep.to_dict(), (rep.text() + "\n" if a.quiet else "") + f"Report: {rep.log_path}")
    return EXIT_CANCEL if rep.cancelled else (EXIT_OK if rep.ok else EXIT_FAIL)


def console_uninstall(a: argparse.Namespace) -> int:
    from .install import SessionLog
    from .layout import Layout
    from .procs import Runner
    from .uninstall import Uninstaller, plan_uninstall, query_data_paths
    loc = a.location or find_existing()
    if not loc:
        print("error: no installation found; pass --location DIR", file=sys.stderr)
        return EXIT_USAGE
    printer = Printer(a.quiet, a.json)
    try:
        dp = query_data_paths(Layout(Path(loc)), Runner(SessionLog(printer)))
        plan = plan_uninstall(loc, remove_data=a.remove_data, data_paths=dp)
    except M.ManifestError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_USAGE
    if not a.quiet and not a.json:
        print(plan.text())
    if not confirm(f"Uninstall {PRODUCT} from {loc}" + (" and DELETE the user data" if a.remove_data else "") + "?", a):
        return EXIT_CANCEL
    pp = os.environ.get(a.backup_passphrase_env, "") if a.backup_passphrase_env else ""
    if a.backup_passphrase_env and not pp:
        print(f"error: environment variable {a.backup_passphrase_env} is not set", file=sys.stderr)
        return EXIT_USAGE
    cancel = threading.Event()
    res = run_cancellable(lambda: Uninstaller(plan, emit=printer, cancel=cancel).run(backup_to=a.backup_to,
                                                                                      passphrase=pp), cancel)
    out = res.to_dict()
    out["plan"] = plan.to_dict()
    emit_result(a, out, res.text())
    return EXIT_OK if res.ok and not res.failed else EXIT_FAIL


# --------------------------------------------------------------------- main --
def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    a = build_parser().parse_args(argv)
    if a.uninstall and sys.platform == "win32":
        from .uninstall import needs_relocation, relaunch_from_temp
        loc = a.location or find_existing()
        if loc and needs_relocation(Path(loc)):
            try:
                man = M.load_manifest(loc)
                gui = not (a.console or a.yes or a.quiet or a.json)
                if relaunch_from_temp(Path(loc), argv, man, gui=gui):
                    return EXIT_OK
            except (M.ManifestError, OSError) as e:
                print(f"warning: could not relaunch from %TEMP% ({e}); files in use are removed after exit",
                      file=sys.stderr)
    console = a.console or a.yes or a.quiet or a.json
    ok, err = tk_available()
    if not console and not ok:
        print(tk_missing_help(), file=sys.stderr)
        if sys.stdin and sys.stdin.isatty() and input("Continue in console mode? [Y/n] ").strip().lower() in ("", "y", "yes"):
            console = True
        else:
            print("Console mode: python setup_gui.py --install --yes [--location DIR] (see --help)", file=sys.stderr)
            return EXIT_USAGE
    try:
        if console:
            if a.repair:
                return console_repair(a)
            if a.uninstall:
                return console_uninstall(a)
            if a.install or a.modify or not (a.repair or a.uninstall):
                return console_install(a, modify=a.modify)
        from .gui import run_gui
        return run_gui(a)
    finally:
        if a.uninstall:
            from .uninstall import cleanup_relocated_copy
            cleanup_relocated_copy()

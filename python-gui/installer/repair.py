"""Repair: real checks of an installation (each with a status and a fix action), fixes for what is broken,
and a before/after report saved to ``<location>/repair-<timestamp>.log``."""

from __future__ import annotations

import os
import sys
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import PRODUCT
from . import manifest as M
from . import registry as R
from .install import (AppTools, Emit, InstallOptions, Installer, SessionLog, create_launchers, copy_installer,
                      timestamp)
from .layout import INSTALLER_ROOT, Layout, Source, detect_source, find_wheel
from .procs import Cancelled, Runner

OK, PROBLEM, WARNING, SKIPPED = "ok", "problem", "warning", "skipped"

FIX_TITLES = {
    "recreate_venv": "Recreate the virtual environment and reinstall",
    "reinstall": "Reinstall the WebCheck Pro package (pip --force-reinstall --no-deps)",
    "deps": "Install missing / inconsistent dependencies",
    "installer": "Copy Setup back into the install folder",
    "launchers": "Recreate shortcuts and menu entries",
    "registry": "Rewrite the Apps & features entry",
    "config_create": "Create a default configuration (webcheck-pro init --no-admin)",
    "config_reset": "Move the broken config.toml aside and create a default one",
    "init_db": "Create the database (webcheck-pro init --no-admin)",
    "restore_backup": "Restore the latest backup (the corrupt database is kept as *.corrupt-<time>)",
    "migrate": "Apply pending database migrations",
}
FIX_SHORT = {"recreate_venv": "recreate venv", "reinstall": "reinstall package", "deps": "install dependencies",
             "installer": "copy Setup", "launchers": "recreate launchers", "registry": "rewrite registry",
             "config_reset": "reset config (kept)", "config_create": "create config", "init_db": "create database",
             "restore_backup": "restore backup", "migrate": "run migrations"}
#: order in which fixes run
FIX_ORDER = ["recreate_venv", "reinstall", "deps", "installer", "launchers", "registry", "config_reset",
             "config_create", "init_db", "restore_backup", "migrate"]


@dataclass
class Check:
    key: str
    title: str
    status: str = OK
    detail: str = ""
    fix: str | None = None
    items: list[str] = field(default_factory=list)

    @property
    def fix_title(self) -> str:
        return FIX_TITLES.get(self.fix or "", "")

    @property
    def fix_short(self) -> str:
        return FIX_SHORT.get(self.fix or "", "")


@dataclass
class RepairReport:
    location: str
    before: list[Check]
    actions: list[dict[str, Any]] = field(default_factory=list)
    after: list[Check] = field(default_factory=list)
    log_path: str = ""
    cancelled: bool = False

    @property
    def ok(self) -> bool:
        final = self.after or self.before
        return not self.cancelled and all(c.status != PROBLEM for c in final)

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "location": self.location, "cancelled": self.cancelled, "log": self.log_path,
                "before": [asdict(c) for c in self.before], "actions": self.actions,
                "after": [asdict(c) for c in self.after]}

    def text(self) -> str:
        out = [f"{PRODUCT} repair report - {self.location}", ""]

        def table(title: str, checks: list[Check]) -> None:
            out.append(title)
            for c in checks:
                out.append(f"  [{c.status.upper():7}] {c.title}" + (f" - {c.detail}" if c.detail else ""))
                out.extend(f"              {x}" for x in c.items[:20])
            out.append("")
        table("BEFORE", self.before)
        if self.actions:
            out.append("ACTIONS")
            out.extend(f"  [{'OK' if a['ok'] else 'FAILED':7}] {a['title']}" + (f" - {a['detail']}" if a["detail"] else "")
                       for a in self.actions)
            out.append("")
        if self.after:
            table("AFTER", self.after)
        out.append("RESULT: " + ("cancelled" if self.cancelled else "OK" if self.ok else "problems remain"))
        return "\n".join(out)


def problems(checks: list[Check]) -> list[Check]:
    return [c for c in checks if c.status == PROBLEM and c.fix]


class Repairer:
    def __init__(self, location: str | os.PathLike, *, emit: Emit | None = None, cancel: threading.Event | None = None,
                 platform: str = sys.platform, winreg: Any = None):
        self.lay = Layout(Path(location), platform)
        self.emit = emit or (lambda e: None)
        self.log = SessionLog(self.emit)
        self.cancel = cancel or threading.Event()
        self.runner = Runner(self.log, self.cancel)
        self.manifest = M.load_manifest(self.lay.location)
        wh = self.manifest.get("source", {}).get("wheelhouse") or ""
        self.wheelhouse = Path(wh) if wh and Path(wh).is_dir() else None
        self.reuse = bool(self.manifest.get("options", {}).get("reuse_site_packages"))
        self.tools = AppTools(self.lay, self.runner, offline_dir=self.wheelhouse, no_index=self.reuse and not self.wheelhouse)
        self.winreg = winreg
        self.doctor_report: dict[str, Any] | None = None

    # ============================================================ checks --
    def run_checks(self) -> list[Check]:
        m = self.manifest
        checks: list[Check] = []
        add = checks.append
        self.log("--- checks")
        # 1 venv interpreter
        c = Check("venv", "Interpreter (venv)")
        r = self.runner.run([self.lay.python, "-I", "-c", "import sys; print(sys.version.split()[0])"], check=False) \
            if self.lay.python.exists() else None
        if r is None or r.returncode != 0:
            c.status, c.fix = PROBLEM, "recreate_venv"
            c.detail = f"{self.lay.python} " + ("is missing" if r is None else f"fails (exit {r.returncode})")
        else:
            c.detail = f"Python {r.lines[-1] if r.lines else '?'}"
        add(c)
        venv_ok = c.status == OK
        # 2 package importable
        c = Check("package", "Package importable")
        if not venv_ok:
            c.status, c.detail = SKIPPED, "needs a working interpreter"
        else:
            try:
                v = self.tools.installed_version()
                if v != m.get("version"):
                    c.status, c.fix, c.detail = PROBLEM, "reinstall", f"version {v}, manifest says {m.get('version')}"
                else:
                    c.detail = f"version {v}"
            except Exception as e:  # noqa: BLE001
                c.status, c.fix, c.detail = PROBLEM, "reinstall", f"import failed: {str(e).splitlines()[0][:200]}"
        add(c)
        pkg_ok = c.status == OK
        # 3 file hashes
        c = Check("files", "File hashes (SHA-256)")
        site = Path(m.get("site_packages") or "")
        files = m.get("files") or {}
        if not files or not site.is_dir():
            c.status, c.fix = PROBLEM, "reinstall"
            c.detail = "no file list in the manifest" if not files else f"{site} is missing"
        else:
            modified, missing = M.verify_files(site, files)
            if modified or missing:
                c.status, c.fix = PROBLEM, "reinstall"
                c.detail = f"{len(modified)} modified, {len(missing)} missing of {len(files)}"
                c.items = [f"modified: {x}" for x in modified] + [f"missing: {x}" for x in missing]
            else:
                c.detail = f"{len(files)} files OK"
        add(c)
        # 4 stored package for reinstall
        c = Check("archive", "Repair archive (wheel)")
        wheel = self.stored_wheel()
        if wheel is None:
            src = self.fallback_source()
            c.status = WARNING
            c.detail = (f"no stored wheel; {src.root} will be used" if src else
                        "no stored wheel and no source folder: run the installer from the downloaded package to repair")
        else:
            c.detail = wheel.name
        add(c)
        # 5 pip check
        c = Check("pip", "Dependencies (pip check)")
        if not venv_ok:
            c.status, c.detail = SKIPPED, "needs a working interpreter"
        else:
            probs, ignored = self.tools.pip_check_problems(site if site.is_dir() else None,
                                                           components=list(m.get("components") or []))
            if probs:
                c.status, c.fix, c.items = PROBLEM, "deps", probs
                c.detail = f"{len(probs)} problem(s)"
            else:
                c.detail = "OK" + (f" ({len(ignored)} expected issue(s) ignored)" if ignored else "")
        add(c)
        # 6 installer copy
        c = Check("installer", "Setup copy")
        if not (self.lay.setup_script.is_file() and (self.lay.installer_dir / "installer" / "__init__.py").is_file()):
            c.status, c.fix, c.detail = PROBLEM, "installer", f"{self.lay.setup_script} is missing"
        else:
            c.detail = str(self.lay.setup_script)
        add(c)
        # 7 launchers
        c = Check("launchers", "Shortcuts / menu entries")
        launchers = m.get("launchers") or []
        missing_l = [p for p in launchers if not (os.path.lexists(p))]
        if missing_l:
            c.status, c.fix, c.items = PROBLEM, "launchers", [f"missing: {p}" for p in missing_l]
            c.detail = f"{len(missing_l)} of {len(launchers)} missing"
        else:
            c.detail = f"{len(launchers)} present" if launchers else "none were created"
        add(c)
        # 8 registry (Windows)
        if self.lay.win:
            c = Check("registry", "Apps & features entry")
            try:
                found = R.read_uninstall_entry(self.winreg)
                exp = self.registry_values()
                probs = R.entry_problems(found, exp)
                if probs:
                    c.status, c.fix, c.items = PROBLEM, "registry", probs
                    c.detail = "missing" if found is None else "outdated"
                else:
                    c.detail = R.REGISTRY_ID
            except OSError as e:
                c.status, c.fix, c.detail = PROBLEM, "registry", str(e)
            add(c)
        # 9-12 config / database / migrations / audit via the app's own `doctor` command
        checks += self.app_checks(pkg_ok)
        for ch in checks:
            self.log(f"[{ch.status.upper()}] {ch.title}" + (f": {ch.detail}" if ch.detail else ""))
            for x in ch.items[:20]:
                self.log(f"    {x}")
        return checks

    def app_checks(self, pkg_ok: bool) -> list[Check]:
        cfg = Check("config", "Configuration file")
        db = Check("database", "Database + integrity")
        mig = Check("migrations", "Migrations")
        aud = Check("audit", "Audit hash chain")
        out = [cfg, db, mig, aud]
        if not pkg_ok:
            for c in out:
                c.status, c.detail = SKIPPED, "needs a working installation"
            return out
        try:
            rep = self.doctor_report = self.tools.doctor()
        except Exception as e:  # noqa: BLE001
            for c in out:
                c.status, c.detail = PROBLEM, f"webcheck-pro doctor failed: {str(e).splitlines()[0][:200]}"
            cfg.fix = "reinstall"
            return out
        c, d, mg, au = rep["config"], rep["database"], rep["migrations"], rep["audit"]
        if c["ok"]:
            cfg.detail = c["path"]
        elif not c["exists"]:
            cfg.status, cfg.fix, cfg.detail = PROBLEM, "config_create", f"{c['path']} does not exist"
        else:
            cfg.status, cfg.fix, cfg.detail = PROBLEM, "config_reset", c["error"] or "invalid"
        cfg.items = list(c.get("warnings") or [])
        if d["reachable"]:
            db.detail = d["url"] + (f" (integrity {d['integrity']})" if d.get("integrity") else "")
        elif d.get("integrity") not in (None, "ok"):
            db.status = PROBLEM
            db.detail = f"{d['sqlite_path']}: {d['integrity']}"
            latest = rep["backups"].get("latest")
            if latest:
                db.fix, db.items = "restore_backup", [f"latest backup: {latest}"]
            else:
                db.items = [f"no backup in {rep['backups']['dir']}: restore one manually; the file is left untouched"]
        elif d.get("exists") is False:
            db.status, db.fix, db.detail = PROBLEM, ("init_db" if c["exists"] else "config_create"), d["error"]
        else:
            db.status, db.detail = PROBLEM, d.get("error") or "not reachable"
            if "master key" in (d.get("error") or ""):
                db.items = ["restore config/master.key from your backup copy; a new key would make stored "
                            "secrets unreadable, so it is not created automatically"]
        if not d["reachable"]:
            mig.status, mig.detail = SKIPPED, "database not reachable"
            aud.status, aud.detail = SKIPPED, "database not reachable"
            return out
        if mg["pending"]:
            mig.status, mig.fix, mig.items = PROBLEM, "migrate", list(mg["pending"])
            mig.detail = f"{len(mg['pending'])} pending"
        else:
            mig.detail = ", ".join(f"{k}={v}" for k, v in sorted(mg["current"].items()))
        if mg["problems"]:
            mig.status = WARNING if mig.status == OK else mig.status
            mig.items += list(mg["problems"])
        if au["ok"] is None:
            aud.status, aud.detail = SKIPPED, "; ".join(au["problems"]) or "not checked"
        elif au["ok"]:
            aud.detail = f"{au['checked']} entries"
        else:
            aud.status, aud.items = WARNING, list(au["problems"])
            aud.detail = "TAMPERING DETECTED - investigate (not changed by repair: it is evidence)"
        return out

    # =========================================================== helpers --
    def stored_wheel(self) -> Path | None:
        w = self.manifest.get("source", {}).get("wheel") or ""
        if w and Path(w).is_file():
            return Path(w)
        return find_wheel(self.lay.packages_dir)

    def fallback_source(self) -> Source | None:
        if INSTALLER_ROOT.resolve() == self.lay.installer_dir.resolve():
            return None
        try:
            return detect_source(INSTALLER_ROOT)
        except FileNotFoundError:
            return None

    def registry_values(self) -> dict[str, tuple[Any, str]]:
        from . import platforms as P
        return R.uninstall_values(self.lay, self.manifest.get("version", ""), size_kb=P.dir_size_kb(self.lay.location),
                                  icon=str(self.lay.icon_ico) if self.lay.icon_ico.is_file() else "")

    def installer_obj(self) -> Installer:
        m = self.manifest
        wheel = self.stored_wheel()
        if wheel is not None:
            src = Source(self.lay.installer_dir, "wheel", m.get("version", "0"), wheel=wheel, wheelhouse=self.wheelhouse)
        else:
            src = self.fallback_source()
            if src is None:
                raise RuntimeError("no package to reinstall from: run setup_gui.py from the downloaded WebCheck Pro "
                                   "folder and choose Repair")
        o = m.get("options", {})
        opts = InstallOptions(self.lay.location, src, components=list(m.get("components") or ["desktop", "server"]),
                              desktop_shortcut=bool(o.get("desktop_shortcut", True)),
                              menu_entry=bool(o.get("menu_entry", True)), run_init=False,
                              reuse_site_packages=self.reuse)
        inst = Installer(opts, emit=self.emit, cancel=self.cancel, platform=self.lay.platform, log=self.log,
                         runner=self.runner)
        inst.history_action = "repair"
        inst.wheel = wheel
        return inst

    # ============================================================= fixes --
    def apply(self, checks: list[Check], *, allow_restore: bool = False) -> list[dict[str, Any]]:
        fixes = {c.fix for c in problems(checks)}
        if "recreate_venv" in fixes:
            fixes |= {"reinstall"}
        if "reinstall" in fixes:
            fixes |= {"deps"}
        actions: list[dict[str, Any]] = []
        inst: Installer | None = None
        rehash = False
        self.log("--- repair")
        for fix in FIX_ORDER:
            if fix not in fixes:
                continue
            if self.cancel.is_set():
                raise Cancelled()
            title = FIX_TITLES[fix]
            self.log(f"==> {title}")
            self.emit({"type": "fix", "fix": fix, "status": "running", "title": title})
            ok, detail = True, ""
            try:
                if fix in ("recreate_venv", "reinstall", "deps") and inst is None:
                    inst = self.installer_obj()
                if fix == "recreate_venv":
                    detail = inst.s_venv()
                elif fix == "reinstall":
                    if inst.wheel is None:
                        inst.s_build()
                    detail = inst.s_package()
                    rehash = True
                elif fix == "deps":
                    if inst.wheel is None:
                        inst.s_build()
                    detail = inst.s_deps()
                elif fix == "installer":
                    copied = copy_installer(self.lay.installer_dir)
                    if not copied:
                        raise RuntimeError("Setup is running from the install folder itself; run it from the downloaded package")
                    detail = str(self.lay.setup_script)
                elif fix == "launchers":
                    o = self.manifest.get("options", {})
                    created = create_launchers(self.lay, list(self.manifest.get("components") or []),
                                               self.manifest.get("version", ""), menu=bool(o.get("menu_entry", True)),
                                               desktop=bool(o.get("desktop_shortcut", True)), runner=self.runner,
                                               log=self.log)
                    self.manifest["launchers"] = created
                    M.save_manifest(self.lay.location, self.manifest)
                    detail = f"{len(created)} launcher(s)"
                elif fix == "registry":
                    detail = R.write_uninstall_entry(self.registry_values(), self.winreg)
                elif fix == "config_reset":
                    cfg = Path((self.doctor_report or {})["config"]["path"])
                    aside = cfg.with_name(cfg.name + f".broken-{timestamp()}")
                    os.replace(cfg, aside)
                    self.log(f"moved {cfg} to {aside} (kept)")
                    self.tools.cli("init", "--no-admin")
                    detail = f"broken file kept as {aside.name}"
                elif fix in ("config_create", "init_db"):
                    self.tools.cli("init", "--no-admin")
                    detail = "created"
                elif fix == "restore_backup":
                    if not allow_restore:
                        raise RuntimeError("not confirmed: restoring replaces the database (use --restore-backup or "
                                           "confirm in the dialog)")
                    detail = self.restore_latest()
                elif fix == "migrate":
                    self.tools.cli("migrate")
                    detail = "applied"
            except Cancelled:
                raise
            except Exception as e:  # noqa: BLE001
                ok, detail = False, str(e).splitlines()[0][:300] if str(e) else type(e).__name__
            self.log(f"    {'OK' if ok else 'FAILED'}: {detail}")
            actions.append({"fix": fix, "title": title, "ok": ok, "detail": detail})
            self.emit({"type": "fix", "fix": fix, "status": "ok" if ok else "failed", "title": title, "detail": detail})
        if rehash and inst is not None:
            try:
                inst.manifest = self.manifest
                d = inst.s_manifest()
                self.manifest = M.load_manifest(self.lay.location)
                actions.append({"fix": "manifest", "title": "Refresh file hashes in the manifest", "ok": True, "detail": d})
            except Exception as e:  # noqa: BLE001
                actions.append({"fix": "manifest", "title": "Refresh file hashes in the manifest", "ok": False,
                                "detail": str(e)})
        return actions

    def restore_latest(self) -> str:
        rep = self.doctor_report or {}
        latest = rep.get("backups", {}).get("latest")
        if not latest:
            raise RuntimeError("no backup found")
        db = rep.get("database", {}).get("sqlite_path")
        ts = timestamp()
        kept = []
        if db:
            for suffix in ("", "-wal", "-shm", "-journal"):
                f = Path(db + suffix)
                if f.exists():
                    aside = f.with_name(f.name + f".corrupt-{ts}")
                    os.replace(f, aside)
                    kept.append(aside.name)
        self.log("corrupt database kept as: " + ", ".join(kept))
        self.tools.cli("restore", latest, "--yes")
        return f"restored {Path(latest).name}; corrupt file kept as {', '.join(kept) or '-'}"

    # ============================================================== flow --
    def repair(self, *, apply: bool = True, allow_restore: bool = False,
               confirm_restore: Callable[[Check], bool] | None = None) -> RepairReport:
        log_path = self.lay.location / f"repair-{timestamp()}.log"
        self.log.open(log_path)
        rep = RepairReport(str(self.lay.location), [], log_path=str(log_path))
        try:
            rep.before = self.run_checks()
            todo = problems(rep.before)
            if apply and todo:
                restore = next((c for c in todo if c.fix == "restore_backup"), None)
                if restore and not allow_restore and confirm_restore is not None:
                    allow_restore = bool(confirm_restore(restore))
                rep.actions = self.apply(rep.before, allow_restore=allow_restore)
                rep.after = self.run_checks()
        except Cancelled:
            rep.cancelled = True
            self.log("cancelled by the user")
        self.log("")
        for line in rep.text().splitlines():
            self.log(line)
        self.log.close()
        self.emit({"type": "done", "result": rep.to_dict()})
        return rep


def manifest_registered_location(winreg: Any = None) -> str | None:
    """Install location from the Apps & features entry (Windows) – used to find an installation."""
    try:
        e = R.read_uninstall_entry(winreg)
    except (OSError, ImportError):
        return None
    return (e or {}).get("InstallLocation")


def find_installations(candidates: list[str | os.PathLike]) -> list[Path]:
    out = []
    for c in candidates:
        if c and (Path(c) / M.manifest_path("").name).is_file():
            p = Path(c).resolve()
            if p not in out:
                out.append(p)
    return out


"""Uninstall: plan what will be removed (only paths recorded in the manifest, inside the install folder, plus
the recorded launchers and registry key), optional data backup, removal, and a summary of leftovers."""

from __future__ import annotations

import fnmatch
import json
import os
import shutil
import subprocess  # nosec B404 - argv lists only (Windows relaunch / deferred cleanup)
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import PRODUCT
from . import launchers as L
from . import manifest as M
from . import platforms as P
from . import registry as R
from .install import AppTools, Emit, SessionLog, rm_path, timestamp
from .layout import INSTALLER_ROOT, Layout
from .procs import Runner, creation_flags

#: files the installer itself writes into the install folder besides the manifest-recorded ones
GENERATED_PATTERNS = ("repair-*.log", "install.json.tmp", "*.command")
DATA_KEYS = ("config_dir", "data_dir", "cache_dir", "log_dir")
RELOCATED_ENV = "WCP_INSTALLER_RELOCATED"


@dataclass
class UninstallPlan:
    location: Path
    manifest: dict[str, Any]
    remove_data: bool
    remove: list[tuple[str, str]] = field(default_factory=list)       # (path, what)
    registry: list[str] = field(default_factory=list)
    data_remove: list[str] = field(default_factory=list)
    keep: list[tuple[str, str]] = field(default_factory=list)         # (path, why)
    refused: list[tuple[str, str]] = field(default_factory=list)      # (path, reason)
    data_source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"location": str(self.location), "remove_data": self.remove_data,
                "remove": [{"path": p, "what": w} for p, w in self.remove], "registry": self.registry,
                "data_remove": self.data_remove, "keep": [{"path": p, "why": w} for p, w in self.keep],
                "refused": [{"path": p, "reason": r} for p, r in self.refused], "data_source": self.data_source}

    def text(self) -> str:
        out = [f"Will be removed from {self.location}:"]
        out += [f"  - {w}: {p}" for p, w in self.remove]
        out += [f"  - registry: {k}" for k in self.registry]
        if self.data_remove:
            out.append("User data that will be DELETED:")
            out += [f"  - {p}" for p in self.data_remove]
        if self.keep:
            out.append("Kept:")
            out += [f"  - {p} ({w})" for p, w in self.keep]
        if self.refused:
            out.append("Refused (safety rules):")
            out += [f"  - {p}: {r}" for p, r in self.refused]
        return "\n".join(out)


@dataclass
class UninstallResult:
    removed: list[str] = field(default_factory=list)
    failed: list[tuple[str, str]] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    deferred: list[str] = field(default_factory=list)
    backup: str = ""
    notes: list[str] = field(default_factory=list)
    ok: bool = True
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "error": self.error, "removed": self.removed,
                "failed": [{"path": p, "error": e} for p, e in self.failed], "kept": self.kept,
                "deferred": self.deferred, "backup": self.backup, "notes": self.notes}

    def text(self) -> str:
        out = [("Uninstall finished." if self.ok else f"Uninstall stopped: {self.error}")]
        if self.backup:
            out.append(f"Backup: {self.backup}")
        out.append(f"Removed {len(self.removed)} item(s).")
        if self.kept:
            out.append("Kept:")
            out += [f"  - {p}" for p in self.kept]
        if self.deferred:
            out.append("Removed after Setup exits (files in use):")
            out += [f"  - {p}" for p in self.deferred]
        if self.failed:
            out.append("Could NOT be removed:")
            out += [f"  - {p}: {e}" for p, e in self.failed]
        out += self.notes
        return "\n".join(out)


# ================================================================ planning --
def query_data_paths(lay: Layout, runner: Runner) -> dict[str, str] | None:
    """Ask the installed app (``webcheck_pro.platform.paths`` in the venv) for its data folders."""
    if not lay.python.exists():
        return None
    try:
        return AppTools(lay, runner).data_paths()
    except Exception:  # noqa: BLE001 - venv broken: fall back to the manifest
        return None


def plan_uninstall(location: str | os.PathLike, *, remove_data: bool = False, manifest: dict[str, Any] | None = None,
                   data_paths: dict[str, str] | None = None, platform: str = sys.platform,
                   env: dict[str, str] | None = None, home: str | os.PathLike | None = None) -> UninstallPlan:
    loc = Path(location)
    m = manifest if manifest is not None else M.load_manifest(loc)
    recorded = P.normalize(m.get("install_location", ""), platform, home)
    if not P.same_path(recorded, P.normalize(loc, platform, home), platform):
        raise M.ManifestError(f"the manifest belongs to {recorded}, not {loc}: refusing to uninstall")
    prob = P.system_path_problem(P.normalize(loc, platform, home), platform, env, home)
    if prob:
        raise M.ManifestError(f"refusing to uninstall from {loc}: {prob}")
    plan = UninstallPlan(loc, m, remove_data)
    for p in m.get("launchers") or []:
        why = P.launcher_removal_problem(p, platform, env, home)
        (plan.refused.append((p, why)) if why else plan.remove.append((p, "launcher")))
    for p in sorted(m.get("created") or [], key=lambda x: (x.endswith("install.json"), x)):
        why = P.removal_problem(p, loc, platform=platform, env=env, home=home)
        if why:
            plan.refused.append((p, why))
        elif P.same_path(P.normalize(p, platform, home), P.normalize(loc, platform, home), platform):
            plan.refused.append((p, "the install folder itself is removed last, only when empty"))
        else:
            plan.remove.append((p, _what(p, loc)))
    plan.registry = [k for k in (m.get("registry") or []) if k == R.REGISTRY_ID]
    plan.refused += [(k, "unknown registry key") for k in (m.get("registry") or []) if k != R.REGISTRY_ID]
    plan.data_source = "installed app" if data_paths else "install manifest"
    dp = data_paths or m.get("data_paths") or {}
    dirs: list[str] = []
    for k in DATA_KEYS:
        if dp.get(k) and dp[k] not in dirs:
            dirs.append(dp[k])
    dirs = _outermost(dirs, platform, home)
    for d in dirs:
        if not remove_data:
            plan.keep.append((d, "user data (kept by default)"))
            continue
        why = P.data_dir_problem(d, loc, platform, env, home)
        (plan.refused.append((d, why)) if why else plan.data_remove.append(d))
    bdir = dp.get("backup_dir")
    if bdir and not any(P.is_within(P.normalize(bdir, platform, home), P.normalize(d, platform, home), platform)
                        for d in dirs):
        plan.keep.append((bdir, "backup folder outside the data folders (never removed automatically)"))
    return plan


def _what(p: str, loc: Path) -> str:
    name = Path(p).name
    return {"venv": "virtual environment", "installer": "Setup copy", "logs": "install logs",
            "install.json": "install manifest"}.get(name, "file")


def _outermost(dirs: list[str], platform: str, home: Any) -> list[str]:
    norm = [(d, P.normalize(d, platform, home)) for d in dirs]
    return [d for d, n in norm if not any(o is not n and not P.same_path(n, o, platform) and P.is_within(n, o, platform)
                                          for _, o in norm)]


# =============================================================== execution --
class Uninstaller:
    def __init__(self, plan: UninstallPlan, *, emit: Emit | None = None, cancel: threading.Event | None = None,
                 winreg: Any = None, platform: str = sys.platform):
        self.plan = plan
        self.emit = emit or (lambda e: None)
        self.log = SessionLog(self.emit)
        self.runner = Runner(self.log, cancel)
        self.lay = Layout(plan.location, platform)
        self.winreg = winreg

    def _progress(self, i: int, n: int, what: str) -> None:
        self.emit({"type": "progress", "value": i / max(n, 1), "label": what})

    def backup(self, dest: Path, passphrase: str = "") -> str:
        """Run the app's own ``backup create`` into ``dest`` (passphrase via env, never argv)."""
        dest.mkdir(parents=True, exist_ok=True)
        args = ["backup", "create", "--dir", str(dest), "--label", "before-uninstall"]
        env = dict(os.environ)
        if passphrase:
            self.log.add_secret(passphrase)
            env["WCP_UNINSTALL_BACKUP_PASSPHRASE"] = passphrase
            args += ["--passphrase-env", "WCP_UNINSTALL_BACKUP_PASSPHRASE", "--include-key"]
        r = self.runner.run([self.lay.cli, *args], cwd=self.lay.location, env=env)
        line = next((x for x in r.lines if x.startswith("backup written:")), "")
        return line.split(":", 1)[1].split(" (")[0].strip() if line else str(dest)

    def run(self, *, backup_to: str | os.PathLike | None = None, passphrase: str = "") -> UninstallResult:
        plan, res = self.plan, UninstallResult()
        total = len(plan.remove) + len(plan.registry) + len(plan.data_remove) + 2
        i = 0
        if backup_to:
            self.log(f"==> Backing up user data to {backup_to}")
            try:
                res.backup = self.backup(Path(backup_to), passphrase)
                self.log(f"backup: {res.backup}")
                if plan.remove_data and not passphrase:
                    copied = self._copy_config(Path(backup_to))
                    if copied:
                        res.notes.append(f"The backup is encrypted with the master key: config.toml and master.key "
                                         f"were copied to {copied} - keep that folder private.")
            except Exception as e:  # noqa: BLE001 - never delete anything if the backup failed
                res.ok, res.error = False, f"backup failed, nothing was removed: {str(e).splitlines()[0]}"
                self.log(res.error)
                self.emit({"type": "done", "result": res.to_dict()})
                return res
        i += 1
        self._progress(i, total, "backup")
        running_inside = self._running_inside()
        self.log("==> Removing launchers and program files")
        for p, what in plan.remove:
            i += 1
            self._progress(i, total, p)
            self._remove(Path(p), res, running_inside)
            if what == "launcher":
                self._prune_empty_parent(Path(p), {L.START_MENU_FOLDER.lower()})
        for key in plan.registry:
            i += 1
            try:
                R.delete_uninstall_entry(self.winreg)
                res.removed.append(key)
                self.log(f"removed {key}")
            except OSError as e:
                res.failed.append((key, str(e)))
        # files the installer generated inside the folder (repair logs, .command launchers)
        if plan.location.is_dir():
            for child in plan.location.iterdir():
                if any(fnmatch.fnmatch(child.name, pat) for pat in GENERATED_PATTERNS) and child.is_file():
                    self._remove(child, res, running_inside)
        self.log.close()
        if plan.location.is_dir():
            left = sorted(c.name for c in plan.location.iterdir())
            if not left:
                try:
                    plan.location.rmdir()
                    res.removed.append(str(plan.location))
                except OSError as e:
                    res.failed.append((str(plan.location), str(e)))
            elif res.deferred:
                res.deferred.append(str(plan.location))
            else:
                res.kept.append(f"{plan.location} (contains files not created by Setup: {', '.join(left[:8])})")
        if plan.data_remove:
            self.log("==> Removing user data")
        for d in plan.data_remove:
            i += 1
            self._progress(i, total, d)
            self._remove(Path(d), res, False)
            self._prune_empty_parent(Path(d), P.APP_DIR_NAMES | {"webcheckpro"})
        res.kept += [p for p, _w in plan.keep]
        res.failed += [(p, f"refused: {r}") for p, r in plan.refused
                       if not r.startswith("the install folder itself")]
        if res.deferred and self.lay.win:
            schedule_deferred_removal(res.deferred)
        self._progress(total, total, "done")
        self.emit({"type": "done", "result": res.to_dict()})
        return res

    def _copy_config(self, dest: Path) -> str:
        dp = self.plan.manifest.get("data_paths") or {}
        files = [Path(dp[k]) for k in ("config_file", "key_file") if dp.get(k) and Path(dp[k]).is_file()]
        if not files:
            return ""
        out = dest / f"config-{timestamp()}"
        out.mkdir(parents=True, exist_ok=True)
        for f in files:
            shutil.copy2(f, out / f.name)
        P_restrict(out)
        return str(out)

    def _running_inside(self) -> bool:
        loc = self.plan.location.resolve()
        for p in (Path(sys.executable), INSTALLER_ROOT):
            try:
                if p.resolve().is_relative_to(loc):
                    return True
            except (OSError, ValueError):
                pass
        return False

    def _remove(self, p: Path, res: UninstallResult, running_inside: bool) -> None:
        if not os.path.lexists(p):
            self.log(f"already gone: {p}")
            return
        try:
            rm_path(p)
            res.removed.append(str(p))
            self.log(f"removed {p}")
        except OSError as e:
            if self.lay.win and running_inside:
                res.deferred.append(str(p))
                self.log(f"in use, removed after exit: {p}")
            else:
                res.failed.append((str(p), str(e)))
                self.log(f"could not remove {p}: {e}")

    def _prune_empty_parent(self, p: Path, names: set[str]) -> None:
        parent = p.parent
        for _ in range(2):
            if parent.name.lower() not in names or not parent.is_dir():
                return
            try:
                if any(parent.iterdir()):
                    return
                parent.rmdir()
                self.log(f"removed empty folder {parent}")
            except OSError:
                return
            parent = parent.parent


def P_restrict(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o700)
            for f in path.iterdir():
                os.chmod(f, 0o600)
        except OSError:
            pass


# ======================================================== Windows specifics --
def schedule_deferred_removal(paths: list[str], pid: int | None = None) -> None:
    """Windows: a detached PowerShell waits for this process to exit, then deletes ``paths`` (passed as
    JSON in an environment variable – no quoting, no shell)."""
    env = dict(os.environ)
    env["WCP_WAIT_PID"] = str(pid or os.getpid())
    env["WCP_DELETE_PATHS"] = json.dumps(paths)
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | \
        creation_flags()
    subprocess.Popen(L.powershell_argv(L.PS_DEFERRED_DELETE_SCRIPT), env=env, creationflags=flags,  # nosec B603
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)


def needs_relocation(location: Path, platform: str = sys.platform, env: dict[str, str] | None = None) -> bool:
    """Windows cannot delete the running interpreter / script: if Setup runs from inside the install folder
    it first relaunches itself from a copy in %TEMP%."""
    env = os.environ if env is None else env
    if platform != "win32" or env.get(RELOCATED_ENV):
        return False
    loc = location.resolve()
    return any(_inside(p, loc) for p in (Path(sys.executable), INSTALLER_ROOT))


def _inside(p: Path, loc: Path) -> bool:
    try:
        return p.resolve().is_relative_to(loc)
    except (OSError, ValueError):
        return False


def relaunch_from_temp(location: Path, argv: list[str], manifest: dict[str, Any], *, gui: bool) -> bool:
    """Copy setup_gui.py + installer/ to %TEMP% and start it with the base interpreter (outside the venv).
    Returns False if no usable base interpreter exists (then files in use are removed after exit)."""
    base = Path(manifest.get("python", {}).get("base_executable") or getattr(sys, "_base_executable", "") or "")
    if gui and base.name.lower() == "python.exe" and (base.parent / "pythonw.exe").is_file():
        base = base.parent / "pythonw.exe"
    if not base.is_file() or _inside(base, location.resolve()):
        return False
    tmp = Path(tempfile.mkdtemp(prefix="WebCheckPro-setup-"))
    shutil.copy2(INSTALLER_ROOT / "setup_gui.py", tmp / "setup_gui.py")
    shutil.copytree(INSTALLER_ROOT / "installer", tmp / "installer", ignore=shutil.ignore_patterns("__pycache__"))
    env = dict(os.environ)
    env[RELOCATED_ENV] = str(tmp)
    args, skip = [], False
    for a in argv:                       # drop any previous --location DIR / --location=DIR
        if skip:
            skip = False
        elif a == "--location":
            skip = True
        elif not a.startswith("--location="):
            args.append(a)
    cmd = [str(base), str(tmp / "setup_gui.py"), *args, "--location", str(location)]
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen(cmd, env=env, creationflags=flags, close_fds=True, cwd=str(tmp))  # nosec B603
    return True


def cleanup_relocated_copy() -> None:
    """Called at exit by a relocated Setup: schedule removal of its own %TEMP% copy."""
    tmp = os.environ.get(RELOCATED_ENV)
    if sys.platform == "win32" and tmp and Path(tmp).name.startswith("WebCheckPro-setup-"):
        schedule_deferred_removal([tmp])

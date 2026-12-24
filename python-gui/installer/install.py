"""Installation engine: a list of real steps, each runs commands through :class:`procs.Runner` and reports
its real output. Used by the wizard (worker thread) and the console mode alike."""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import shutil
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import COMPONENTS, MIN_PYTHON, PACKAGE, PRODUCT
from . import launchers as L
from . import manifest as M
from . import platforms as P
from . import registry as R
from .layout import INSTALLER_ROOT, Layout, Source, wheel_requirements
from .procs import Cancelled, CommandError, Runner

Event = dict[str, Any]
Emit = Callable[[Event], None]

PATHS_SNIPPET = """\
import json
from webcheck_pro.platform.paths import AppPaths
p = AppPaths.default()
d = {k: str(getattr(p, k)) for k in ("config_dir", "data_dir", "cache_dir", "log_dir")}
d.update(config_file=str(p.config_file), key_file=str(p.key_file), database=str(p.default_sqlite))
try:
    from webcheck_pro.platform.config import Config
    d["backup_dir"] = str(Config.load(paths=p).backup_dir)
except Exception as e:
    d["backup_dir"] = str(p.backup_dir)
    d["config_error"] = str(e)
print("WCP-PATHS " + json.dumps(d))
"""
SITE_SNIPPET = "import sysconfig; print('WCP-SITE ' + sysconfig.get_paths()['purelib'])"
VERSION_SNIPPET = "import webcheck_pro, sys; print('WCP-VERSION ' + webcheck_pro.__version__); print(webcheck_pro.__file__)"
#: distributions removed from the venv when a component is deselected (Modify)
COMPONENT_DISTS = {"desktop": ["PySide6", "PySide6-Addons", "PySide6-Essentials", "shiboken6"],
                   "dev": ["pytest", "pytest-benchmark", "bandit"]}


class StepSkipped(Exception):
    """Raised by a step that does not apply (the reason is shown)."""


class StepWarning(Exception):
    """The step finished but something non-fatal went wrong (shown as a warning)."""


@dataclass
class Step:
    key: str
    title: str
    func: Callable[[], str | None]
    status: str = "pending"          # pending | running | ok | warning | skipped | failed | cancelled
    detail: str = ""


# ------------------------------------------------------------------ logging --
class SessionLog:
    """Collects log lines, forwards them as events and writes them to a log file once one is opened.
    Registered secrets are masked in every line (defence in depth – they are never passed in argv)."""

    def __init__(self, emit: Emit | None = None):
        self.emit = emit or (lambda e: None)
        self._lines: list[str] = []
        self._fh = None
        self._secrets: list[str] = []
        self._lock = threading.Lock()
        self.path: Path | None = None

    def add_secret(self, s: str) -> None:
        if s:
            self._secrets.append(s)

    def redact(self, line: str) -> str:
        for s in self._secrets:
            line = line.replace(s, "********")
        return line

    def __call__(self, line: str) -> None:
        line = self.redact(line)
        with self._lock:
            self._lines.append(line)
            if self._fh:
                self._fh.write(line + "\n")
                self._fh.flush()
        self.emit({"type": "log", "line": line})

    def open(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._fh = open(path, "a", encoding="utf-8")
            self.path = path
            for line in self._lines:
                self._fh.write(line + "\n")
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if self._fh:
                self._fh.close()
                self._fh = None

    @property
    def lines(self) -> list[str]:
        return list(self._lines)


def timestamp() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")


# ------------------------------------------------------------ app helpers --
class AppTools:
    """Commands against an installed (or being installed) venv."""

    def __init__(self, lay: Layout, runner: Runner, *, offline_dir: Path | None = None, no_index: bool = False):
        self.lay, self.runner = lay, runner
        self.offline_dir, self.no_index = offline_dir, no_index

    @property
    def index_opts(self) -> list[str]:
        if self.offline_dir:
            return ["--no-index", "--find-links", str(self.offline_dir)]
        return ["--no-index"] if self.no_index else []

    def pip(self, *args: str, check: bool = True, quiet_output: bool = False):
        return self.runner.run([self.lay.python, "-m", "pip", *args], cwd=self.lay.location, check=check,
                               quiet_output=quiet_output)

    def pip_install(self, *args: str, check: bool = True):
        return self.pip("install", "--progress-bar", "off", *self.index_opts, *args, check=check)

    def py(self, code: str, *, check: bool = True, quiet_output: bool = False):
        label = {PATHS_SNIPPET: "<print data folders>", SITE_SNIPPET: "<print site-packages>",
                 VERSION_SNIPPET: "<import webcheck_pro>"}.get(code, code if "\n" not in code else "<script>")
        self.runner.log(f"$ {self.lay.python} -I -c {label}")
        return self.runner.run([self.lay.python, "-I", "-c", code], cwd=self.lay.location, check=check,
                               quiet_output=quiet_output, echo=False)

    def cli(self, *args: str, input_text: str | None = None, check: bool = True, quiet_output: bool = False):
        return self.runner.run([self.lay.cli, *args], cwd=self.lay.location, input_text=input_text, check=check,
                               quiet_output=quiet_output)

    def site_packages(self) -> Path:
        r = self.py(SITE_SNIPPET, quiet_output=True)
        line = next(x for x in r.lines if x.startswith("WCP-SITE "))
        return Path(line[len("WCP-SITE "):].strip())

    def installed_version(self) -> str:
        r = self.py(VERSION_SNIPPET)
        line = next(x for x in r.lines if x.startswith("WCP-VERSION "))
        return line.split(" ", 1)[1].strip()

    def data_paths(self) -> dict[str, str]:
        r = self.py(PATHS_SNIPPET, quiet_output=True)
        line = next(x for x in r.lines if x.startswith("WCP-PATHS "))
        return json.loads(line[len("WCP-PATHS "):])

    def doctor(self) -> dict[str, Any]:
        r = self.cli("doctor", "--json", check=False, quiet_output=True)
        text = "\n".join(r.lines)
        start = text.find("{")
        if start < 0:
            raise CommandError([str(self.lay.cli), "doctor", "--json"], r.returncode, r.lines)
        return json.loads(text[start:])

    def pip_check_problems(self, site: Path | None = None, components: list[str] | tuple[str, ...] = ("desktop",)
                           ) -> tuple[list[str], list[str]]:
        """``pip check`` -> ``(problems in this venv, ignored lines)``. Ignored: packages from the system
        site-packages (``--reuse-site-packages``) and PySide6 missing on a deliberately headless install."""
        r = self.pip("check", check=False, quiet_output=True)
        if r.returncode == 0:
            return [], []
        site = site or self.site_packages()
        own = {M_norm(p.name.split("-")[0]) for p in site.glob("*.dist-info")}
        probs, ignored = [], []
        for line in r.lines:
            if not line.strip() or line.startswith("No broken requirements"):
                continue
            name = M_norm(line.split()[0])
            headless = "desktop" not in components and re.search(r"requires pyside6\b", line, re.I)
            (probs if (name in own or not own) and not headless else ignored).append(line)
        return probs, ignored


def M_norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def python_problem(exe_version: tuple[int, ...] = tuple(sys.version_info[:3])) -> str | None:
    if exe_version[:2] < MIN_PYTHON:
        return (f"Python {'.'.join(map(str, exe_version))} is too old: WebCheck Pro needs Python "
                f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer")
    return None


def venv_support_problem() -> str | None:
    try:
        import ensurepip  # noqa: F401
        import venv  # noqa: F401
    except ImportError:
        v = f"{sys.version_info[0]}.{sys.version_info[1]}"
        return (f"the venv/ensurepip modules are missing. Debian/Ubuntu: sudo apt install python{v}-venv; "
                f"Fedora: sudo dnf install python3; or use a python.org build")
    return None


def base_python() -> str:
    """Interpreter for new venvs: the one running the installer (its base when run from a venv)."""
    return getattr(sys, "_base_executable", None) or sys.executable


def copy_installer(dest: Path, src_root: Path = INSTALLER_ROOT) -> list[str]:
    """Copy setup_gui.py + the installer package (+ requirement files, icons) to ``dest``."""
    if dest.resolve() == src_root.resolve():
        return []
    dest.mkdir(parents=True, exist_ok=True)
    copied = []
    pkg_dest = dest / "installer"
    if pkg_dest.exists():
        shutil.rmtree(pkg_dest)
    shutil.copytree(src_root / "installer", pkg_dest, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    copied.append(str(pkg_dest))
    for name in ("setup_gui.py", "requirements.txt", "requirements-server.txt", "requirements-minimal.txt",
                 "requirements-dev.txt", "constraints.txt"):
        if (src_root / name).is_file():
            shutil.copy2(src_root / name, dest / name)
            copied.append(str(dest / name))
    return copied


# ================================================================== options --
@dataclass
class InstallOptions:
    location: Path
    source: Source
    components: list[str] = field(default_factory=lambda: ["desktop", "server"])
    desktop_shortcut: bool = True
    menu_entry: bool = True
    run_init: bool = True
    admin_user: str = ""
    admin_password: str = field(default="", repr=False)
    reuse_site_packages: bool = False

    def validate(self) -> list[str]:
        errs = []
        unknown = [c for c in self.components if c not in COMPONENTS]
        if unknown:
            errs.append(f"unknown component(s): {', '.join(unknown)} (choose from {', '.join(COMPONENTS)})")
        if not ({"desktop", "server"} & set(self.components)):
            errs.append("select at least the Desktop app or the Server components")
        if self.run_init and self.admin_user:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]{1,63}", self.admin_user):
                errs.append("admin username: 2-64 letters, digits, '.', '_', '@' or '-'")
            errs += [f"admin password {p}" for p in password_problems(self.admin_password, self.admin_user)]
        return errs


COMMON = {"password", "password1", "password123", "123456789012", "qwertyuiopas", "letmein12345",
          "administrator", "webcheckpro", "webcheck-pro", "changeme1234", "welcome12345", "iloveyou1234"}


def password_problems(pw: str, user: str = "") -> list[str]:
    """Mirror of the app's policy (security.password_*: >= 12 chars, not common/repetitive, no username)
    plus the installer's own minimum of two character classes for the admin account."""
    p = []
    if len(pw) < 12:
        p.append("must be at least 12 characters")
    if len(pw) > 1024:
        p.append("must be at most 1024 characters")
    if password_classes(pw) < 2:
        p.append("must mix at least two of: lowercase, uppercase, digits, symbols")
    if pw.lower() in COMMON or len(set(pw)) < 4:
        p.append("is too common or too repetitive")
    if user and len(user) >= 3 and user.lower() in pw.lower():
        p.append("must not contain the username")
    return p


def password_classes(pw: str) -> int:
    return sum(bool(re.search(rx, pw)) for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))


def password_strength(pw: str, user: str = "") -> tuple[int, str]:
    """0-4 score and a label for the strength meter."""
    if not pw:
        return 0, ""
    if password_problems(pw, user):
        return 1, "too weak"
    score = 2 + (len(pw) >= 16) + (password_classes(pw) >= 3)
    return score, {2: "fair", 3: "good", 4: "strong"}[score]


# ================================================================ installer --
@dataclass
class RunResult:
    ok: bool
    cancelled: bool
    steps: list[dict[str, str]]
    error: str = ""
    log_path: str = ""
    manifest_path: str = ""
    rolled_back: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "cancelled": self.cancelled, "error": self.error, "steps": self.steps,
                "log": self.log_path, "manifest": self.manifest_path, "rolled_back": self.rolled_back}


class Installer:
    def __init__(self, opts: InstallOptions, *, emit: Emit | None = None, cancel: threading.Event | None = None,
                 platform: str = sys.platform, log: SessionLog | None = None, runner: Runner | None = None):
        self.opts = opts
        self.emit = emit or (lambda e: None)
        self.log = log or SessionLog(self.emit)
        self.log.add_secret(opts.admin_password)
        self.cancel = cancel or threading.Event()
        self.runner = runner or Runner(self.log, self.cancel)
        self.history_action = ""
        self.lay = Layout(Path(opts.location), platform)
        src = opts.source
        self.tools = AppTools(self.lay, self.runner, offline_dir=src.wheelhouse,
                              no_index=opts.reuse_site_packages and not src.wheelhouse)
        self.previous: dict[str, Any] | None = None
        try:
            self.previous = M.load_manifest(self.lay.location)
        except M.ManifestError:
            self.previous = None
        self.created_location = False
        self.created_launchers: list[str] = []
        self.registry_written = False
        self.manifest = dict(self.previous) if self.previous else M.new_manifest(self.lay.location, src.version)
        self.wheel: Path | None = None
        self.steps = self._plan()

    @property
    def mode(self) -> str:
        return "modify" if self.previous else "install"

    # ------------------------------------------------------------- plan --
    def _plan(self) -> list[Step]:
        o = self.opts
        s = [Step("python", "Check Python and venv support", self.s_python),
             Step("location", "Prepare install folder", self.s_location),
             Step("venv", "Create virtual environment", self.s_venv),
             Step("pip", "Upgrade pip", self.s_pip),
             Step("build", "Prepare WebCheck Pro package", self.s_build),
             Step("package", "Install WebCheck Pro", self.s_package),
             Step("deps", "Install dependencies", self.s_deps)]
        if self.previous and set(self.previous.get("components", [])) - set(o.components):
            s.append(Step("remove", "Remove deselected components", self.s_remove_components))
        s += [Step("verify", "Verify the installation", self.s_verify),
              Step("installer", "Copy Setup into the install folder", self.s_copy_installer),
              Step("init", "Initialise config, database and admin" if o.run_init
                   else "Apply database migrations", self.s_init),
              Step("datapaths", "Locate user data folders", self.s_datapaths),
              Step("launchers", "Create shortcuts and menu entries", self.s_launchers)]
        if self.lay.win:
            s.append(Step("registry", "Register in Apps & features", self.s_registry))
        s.append(Step("manifest", "Write install manifest", self.s_manifest))
        return s

    # -------------------------------------------------------------- run --
    def run(self) -> RunResult:
        self.emit({"type": "steps", "steps": [st.title for st in self.steps]})
        self.log(f"{PRODUCT} {self.opts.source.version} - {self.mode} into {self.lay.location}")
        self.log(f"components: {', '.join(self.opts.components)}; installer Python {sys.version.split()[0]} "
                 f"({sys.executable})")
        error, cancelled = "", False
        n = len(self.steps)
        for i, st in enumerate(self.steps):
            if self.cancel.is_set():
                cancelled = True
                break
            st.status = "running"
            self.emit({"type": "step", "index": i, "status": "running", "detail": ""})
            self.log(f"==> [{i + 1}/{n}] {st.title}")
            try:
                st.detail = st.func() or ""
                st.status = "ok"
            except StepSkipped as e:
                st.status, st.detail = "skipped", str(e)
            except StepWarning as e:
                st.status, st.detail = "warning", str(e)
            except Cancelled:
                st.status, st.detail, cancelled = "cancelled", "cancelled by the user", True
            except Exception as e:  # noqa: BLE001 - every failure is reported, nothing is hidden
                st.status, st.detail, error = "failed", str(e), f"{st.title}: {e}"
            if st.detail:
                self.log(f"    {st.status}: {st.detail}")
            self.emit({"type": "step", "index": i, "status": st.status, "detail": st.detail})
            self.emit({"type": "progress", "value": (i + 1) / n})
            if st.status in ("failed", "cancelled"):
                break
        rolled: list[str] = []
        if cancelled or error:
            for st in self.steps:
                if st.status == "pending":
                    st.status = "cancelled" if cancelled else "skipped"
            rolled = self.rollback()
        ok = not (cancelled or error)
        self.log("installation finished" if ok else ("cancelled" if cancelled else f"FAILED: {error}"))
        res = RunResult(ok, cancelled, [{"key": s.key, "title": s.title, "status": s.status, "detail": s.detail}
                                        for s in self.steps], error, str(self.log.path or ""),
                        str(self.lay.manifest) if ok else "", rolled)
        self.log.close()
        self.emit({"type": "done", "result": res.to_dict()})
        return res

    def rollback(self) -> list[str]:
        """Undo a cancelled/failed *fresh* install (only what this run created). An existing installation
        that was being modified is left in place – run Repair."""
        if self.previous:
            self.log("the previous installation was kept; run Repair if WebCheck Pro does not start")
            return []
        removed = []
        for p in self.created_launchers:
            try:
                rm_path(Path(p))
                removed.append(p)
            except OSError as e:
                self.log(f"could not remove {p}: {e}")
        if self.registry_written:
            try:
                R.delete_uninstall_entry()
                removed.append(R.REGISTRY_ID)
            except OSError as e:
                self.log(f"could not remove {R.REGISTRY_ID}: {e}")
        if self.created_location and self.lay.location.is_dir():
            self.log.close()          # the log lives inside the folder
            try:
                shutil.rmtree(self.lay.location)
                removed.append(str(self.lay.location))
            except OSError as e:
                self.log(f"could not remove {self.lay.location}: {e}")
        if removed:
            self.log("rolled back: " + ", ".join(removed))
        return removed

    # ------------------------------------------------------------ steps --
    def s_python(self) -> str:
        prob = python_problem() or venv_support_problem()
        if prob:
            raise RuntimeError(prob)
        return f"Python {sys.version.split()[0]} ({base_python()})"

    def s_location(self) -> str:
        o = self.opts
        chk = P.check_install_location(o.location, components=o.components, source_dir=None
                                       if o.source.root == self.lay.installer_dir else o.source.root)
        if not chk.ok:
            raise RuntimeError("; ".join(chk.errors))
        if not self.lay.location.exists():
            self.lay.location.mkdir(parents=True)
            self.created_location = True
        self.log.open(self.lay.logs_dir / f"{self.mode}-{timestamp()}.log")
        msg = f"{self.lay.location} ({chk.free_mb} MB free, ~{chk.required_mb} MB needed)"
        if chk.warnings:
            raise StepWarning(msg + "; " + "; ".join(chk.warnings))
        return msg

    def s_venv(self) -> str:
        if self.lay.python.exists():
            r = self.runner.run([self.lay.python, "-c", "import sys; print(sys.version.split()[0])"], check=False)
            if r.returncode == 0:
                return f"existing virtual environment reused ({self.lay.venv})"
            self.log("the existing virtual environment is broken: recreating it")
        cmd = [base_python(), "-m", "venv", "--clear"]
        if self.opts.reuse_site_packages:
            cmd.append("--system-site-packages")
        self.runner.run(cmd + [str(self.lay.venv)], cwd=self.lay.location)
        return str(self.lay.venv) + (" (with system site-packages)" if self.opts.reuse_site_packages else "")

    def s_pip(self) -> str:
        if self.opts.reuse_site_packages and not self.opts.source.wheelhouse:
            raise StepSkipped("--reuse-site-packages: no package index is used")
        r = self.tools.pip_install("--upgrade", "pip", check=False)
        if r.returncode != 0:
            raise StepWarning("pip could not be upgraded (the bundled version is used)")
        return next((x for x in reversed(r.lines) if "pip" in x.lower()), "pip upgraded")

    def s_build(self) -> str:
        src = self.opts.source
        dest = self.lay.packages_dir
        dest.mkdir(parents=True, exist_ok=True)
        for old in dest.glob("webcheck_pro-*.whl"):
            if src.wheel is None or old.resolve() != src.wheel.resolve():
                old.unlink()
        if src.wheel is not None:
            if src.wheel.resolve().parent != dest.resolve():
                shutil.copy2(src.wheel, dest / src.wheel.name)
            self.wheel = dest / src.wheel.name
            return f"prebuilt wheel {src.wheel.name}"
        build = self.lay.installer_dir / ".build-src"
        if build.exists():
            shutil.rmtree(build)
        build.mkdir(parents=True)
        try:
            for name in ("pyproject.toml", "README.md", "setup.cfg", "setup.py", "MANIFEST.in"):
                if (src.root / name).is_file():
                    shutil.copy2(src.root / name, build / name)
            shutil.copytree(src.root / PACKAGE, build / PACKAGE,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.egg-info"))
            self.log(f"copied the package source to {build}")
            base = ["wheel", "--no-deps", "--progress-bar", "off", "-w", str(dest)]
            # isolated build: setuptools comes from the wheelhouse (offline) or the package index – even with
            # --reuse-site-packages, whose system setuptools may be a distro-patched one
            build_opts = ["--no-index", "--find-links", str(src.wheelhouse)] if src.wheelhouse else []
            r = self.tools.pip(*base, *build_opts, str(build), check=False)
            if r.returncode != 0:
                self.log("isolated build failed; retrying with the venv's setuptools (--no-build-isolation)")
                self.tools.pip_install("setuptools>=64", "wheel", check=False)
                self.tools.pip(*base, *self.tools.index_opts, "--no-build-isolation", str(build))
        finally:
            shutil.rmtree(build, ignore_errors=True)
        wheels = sorted(dest.glob("webcheck_pro-*.whl"))
        if not wheels:
            raise RuntimeError("pip did not produce a webcheck_pro wheel")
        self.wheel = wheels[-1]
        return f"built {self.wheel.name} (kept for Repair in {dest})"

    def s_package(self) -> str:
        assert self.wheel is not None
        self.tools.pip_install("--force-reinstall", "--no-deps", str(self.wheel))
        return self.wheel.name

    def requirements(self) -> list[str]:
        assert self.wheel is not None
        comps = self.opts.components
        extras = [c for c in ("postgres", "dev") if c in comps]
        exclude = () if "desktop" in comps else ("PySide6",)
        return wheel_requirements(self.wheel, extras, exclude)

    def s_deps(self) -> str:
        reqs = self.requirements()
        f = self.lay.requirements_file
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("# written by the WebCheck Pro installer for: " + ", ".join(self.opts.components) + "\n"
                     + "\n".join(reqs) + "\n", encoding="utf-8")
        self.tools.pip_install("-r", str(f))
        names = ", ".join(COMPONENTS[c][0] for c in self.opts.components if c in COMPONENTS)
        return f"{names}: {len(reqs)} requirement(s), list saved to {f.name}"

    def s_remove_components(self) -> str:
        assert self.previous is not None
        gone = sorted(set(self.previous.get("components", [])) - set(self.opts.components))
        dists = [d for c in gone for d in COMPONENT_DISTS.get(c, [])]
        if not dists:
            raise StepSkipped(f"{', '.join(gone)}: nothing to uninstall (only launchers change)")
        r = self.tools.pip("uninstall", "-y", *dists, check=False)
        removed = [m.group(1) for x in r.lines for m in [re.search(r"Successfully uninstalled (\S+)", x)] if m]
        outside = [m.group(1) for x in r.lines for m in [re.search(r"Not uninstalling (\S+) at", x)] if m]
        if r.returncode != 0:
            raise StepWarning("pip uninstall reported problems (see log)")
        msg = ("removed " + ", ".join(removed)) if removed else "nothing installed in the venv"
        return msg + (f"; not touched (outside the venv): {', '.join(outside)}" if outside else "")

    def s_verify(self) -> str:
        v = self.tools.installed_version()
        if v != self.opts.source.version:
            raise RuntimeError(f"installed version is {v}, expected {self.opts.source.version}")
        if "desktop" in self.opts.components:
            self.tools.py("import PySide6; print('PySide6', PySide6.__version__)")
        probs, ignored = self.tools.pip_check_problems(components=self.opts.components)
        if ignored:
            self.log(f"pip check: {len(ignored)} expected issue(s) ignored (system site-packages / headless install)")
        if probs:
            raise StepWarning("pip check: " + "; ".join(probs[:5]))
        return f"webcheck_pro {v} imports; pip check OK"

    def s_copy_installer(self) -> str:
        copied = copy_installer(self.lay.installer_dir)
        for name, ext in (("icon_ico", "ico"), ("icon_png", "png")):
            icon = self.opts.source.icon(ext) or (INSTALLER_ROOT / "deploy" / "pyinstaller" / f"webcheck_pro.{ext}")
            if icon.is_file() and icon.resolve() != getattr(self.lay, name).resolve():
                shutil.copy2(icon, getattr(self.lay, name))
        if not copied:
            return "already running from the installed copy"
        return f"{self.lay.setup_script}"

    def s_init(self) -> str:
        o = self.opts
        if o.run_init:
            if o.admin_user:
                # password via stdin: never on the command line (visible to other users) and never logged
                self.tools.cli("init", "--admin-user", o.admin_user, "--password-stdin",
                               input_text=o.admin_password + "\n")
            else:
                self.tools.cli("init", "--no-admin")
            self.tools.cli("migrate")
            return "init + migrate done" + (f"; admin user {o.admin_user!r}" if o.admin_user else "")
        paths = self.tools.data_paths()
        if Path(paths["config_file"]).is_file():
            self.tools.cli("migrate")
            return "existing configuration: migrations applied"
        raise StepSkipped("not selected (run 'webcheck-pro init' later)")

    def s_datapaths(self) -> str:
        d = self.tools.data_paths()
        self.manifest["data_paths"] = d
        return f"data {d['data_dir']}, config {d['config_dir']}"

    def s_launchers(self) -> str:
        o = self.opts
        old = list(self.previous.get("launchers", [])) if self.previous else []
        created = create_launchers(self.lay, o.components, o.source.version, menu=o.menu_entry,
                                   desktop=o.desktop_shortcut, runner=self.runner, log=self.log)
        self.created_launchers = [p for p in created if p not in old]
        for p in old:
            if p not in created:
                prob = P.launcher_removal_problem(p)
                if prob is None:
                    rm_path(Path(p))
                    self.log(f"removed old launcher {p}")
        self.manifest["launchers"] = created
        if not created:
            raise StepSkipped("no shortcuts selected")
        return f"{len(created)} launcher(s)"

    def s_registry(self) -> str:
        vals = R.uninstall_values(self.lay, self.opts.source.version, size_kb=P.dir_size_kb(self.lay.location),
                                  icon=str(self.lay.icon_ico) if self.lay.icon_ico.is_file() else "")
        key = R.write_uninstall_entry(vals)
        self.registry_written = not self.previous
        self.manifest["registry"] = [key]
        return key

    def s_manifest(self) -> str:
        o, m = self.opts, self.manifest
        site = self.tools.site_packages()
        files = M.package_files(site)
        m.update(version=o.source.version, install_location=str(self.lay.location), components=list(o.components),
                 options={"desktop_shortcut": o.desktop_shortcut, "menu_entry": o.menu_entry,
                          "reuse_site_packages": o.reuse_site_packages},
                 python={"base_executable": base_python(), "version": sys.version.split()[0],
                         "venv_python": str(self.lay.python), "venv_pythonw": str(self.lay.pythonw)},
                 paths={"venv": str(self.lay.venv), "installer": str(self.lay.installer_dir),
                        "cli": str(self.lay.cli), "gui": str(self.lay.gui), "logs": str(self.lay.logs_dir)},
                 source={"kind": o.source.kind, "path": str(o.source.root),
                         "wheel": str(self.wheel) if self.wheel else "",
                         "wheelhouse": str(o.source.wheelhouse or "")},
                 site_packages=str(site), files=files)
        created = {str(self.lay.venv), str(self.lay.installer_dir), str(self.lay.logs_dir), str(self.lay.manifest)}
        for icon in (self.lay.icon_ico, self.lay.icon_png):
            if icon.is_file():
                created.add(str(icon))
        m["created"] = sorted(created)
        m.setdefault("history", []).append({"at": M.now_iso(), "action": self.history_action or self.mode, "version": o.source.version,
                                            "components": list(o.components)})
        M.save_manifest(self.lay.location, m)
        return f"{self.lay.manifest} ({len(files)} files hashed)"


# =============================================================== launchers --
def create_launchers(lay: Layout, components: list[str], version: str, *, menu: bool, desktop: bool,
                     runner: Runner, log: Callable[[str], None], home: Path | None = None) -> list[str]:
    """Create the launchers for this platform; returns the created paths (recorded in the manifest)."""
    home = home or Path.home()
    created: list[str] = []
    if lay.win:
        icon = str(lay.icon_ico) if lay.icon_ico.is_file() else ""
        specs = L.windows_shortcut_specs(lay, components, menu=menu, desktop=desktop, icon=icon)
        if not specs:
            return []
        argv, extra = L.windows_shortcut_command(specs)
        env = dict(os.environ)
        env.update(extra)
        r = runner.run(argv, env=env, echo=False)
        log(f"PowerShell WScript.Shell: {len(specs)} shortcut(s)")
        created = [ln[len("CREATED "):].strip() for ln in r.lines if ln.startswith("CREATED ")]
        if len(created) != len(specs):
            raise RuntimeError(f"PowerShell created {len(created)} of {len(specs)} shortcuts")
        return created
    if lay.platform == "darwin":
        apps = L.macos_applications_dir(home)
        setup = [str(lay.python), str(lay.setup_script)]
        if menu and "desktop" in components:
            apps.mkdir(parents=True, exist_ok=True)
            app = L.write_app_bundle(apps / f"{PRODUCT}.app", [str(lay.gui)], PRODUCT, version, L.bundle_id())
            created.append(str(app))
        if menu:
            for title, flag in (("Repair", "--repair"), ("Uninstall", "--uninstall")):
                created.append(str(L.write_command_file(lay.location / f"{title} {PRODUCT}.command", setup + [flag])))
        if desktop and "desktop" in components and created and created[0].endswith(".app"):
            link = home / "Desktop" / f"{PRODUCT}.app"
            if link.is_symlink() or not link.exists():
                if link.is_symlink():
                    link.unlink()
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(created[0])
                created.append(str(link))
        for p in created:
            log(f"created {p}")
        return created
    # Linux / other POSIX: freedesktop .desktop entries
    tk_ok = runner.run([lay.python, "-c", "import tkinter"], check=False, echo=False).returncode == 0
    icon = str(lay.icon_png) if lay.icon_png.is_file() else ""
    apps = L.xdg_data_home(home=home) / "applications"
    entries = L.linux_entries(lay, components, tk_ok=tk_ok, icon=icon)
    if menu:
        apps.mkdir(parents=True, exist_ok=True)
        for name, content in entries.items():
            p = apps / name
            write_text_atomic(p, content)
            p.chmod(0o755)
            created.append(str(p))
            log(f"created {p}")
    if desktop and "webcheck-pro.desktop" in entries:
        ddir = L.xdg_desktop_dir(home=home)
        ddir.mkdir(parents=True, exist_ok=True)
        p = ddir / "webcheck-pro.desktop"
        write_text_atomic(p, entries["webcheck-pro.desktop"])
        p.chmod(0o755)          # GNOME/KDE only launch executable (trusted) desktop files
        created.append(str(p))
        log(f"created {p}")
    return created


def write_text_atomic(p: Path, text: str) -> None:
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, p)


def rm_path(p: Path) -> None:
    """Remove a file, symlink (never followed) or directory tree."""
    if p.is_symlink() or p.is_file():
        p.unlink()
    elif p.is_dir():
        shutil.rmtree(p)

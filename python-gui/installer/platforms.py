"""Platform paths and the safety rules for where the installer may write and what it may delete.

Every function takes ``platform`` / ``env`` / ``home`` arguments (defaulting to the running system) so
the Windows and macOS rules can be unit-tested on any OS. Paths for a foreign platform are handled as
``PureWindowsPath`` / ``PurePosixPath`` and compared case-insensitively on Windows.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Mapping

from . import MANIFEST_NAME, PRODUCT_ID

APP_NAME = "webcheck-pro"          # platformdirs app name used by webcheck_pro.platform.paths
#: names a WebCheck Pro data directory (or one of its parents up to the app folder) may carry
APP_DIR_NAMES = {"webcheck-pro", "webcheckpro", "webcheck pro"}

#: rough disk use in MB per component (venv + wheels, measured on Linux/Windows x64)
SPACE_MB = {"base": 200, "desktop": 650, "server": 0, "postgres": 15, "dev": 60}


def is_windows(platform: str | None = None) -> bool:
    return (platform or sys.platform) == "win32"


def pure(path: str | os.PathLike, platform: str | None = None) -> PurePath:
    return PureWindowsPath(path) if is_windows(platform) else PurePosixPath(path)


def _key(p: PurePath, platform: str | None) -> tuple[str, ...]:
    parts = p.parts
    return tuple(x.lower() for x in parts) if is_windows(platform) else tuple(parts)


def same_path(a: PurePath, b: PurePath, platform: str | None = None) -> bool:
    return _key(a, platform) == _key(b, platform)


def is_within(child: PurePath, parent: PurePath, platform: str | None = None, *, strict: bool = False) -> bool:
    """True if ``child`` is ``parent`` or below it (``strict``: below only)."""
    c, p = _key(child, platform), _key(parent, platform)
    if len(c) < len(p) or c[:len(p)] != p:
        return False
    return len(c) > len(p) if strict else True


def normalize(path: str | os.PathLike, platform: str | None = None, home: str | os.PathLike | None = None) -> PurePath:
    """Absolute, normalised path. On the running platform symlinks are resolved; a leading ``~`` is
    expanded with ``home``."""
    s = os.fspath(path).strip().strip('"')
    if s == "~" or s.startswith(("~/", "~\\")):
        s = os.fspath(home or Path.home()) + s[1:]
    if (platform or sys.platform) == sys.platform:
        return pure(Path(s).expanduser().resolve(strict=False), platform)
    p = pure(s, platform)
    parts: list[str] = []
    for part in p.parts:          # lexical normalisation of .. and . for foreign platforms
        if part == "..":
            if len(parts) > 1:
                parts.pop()
        elif part != ".":
            parts.append(part)
    return type(p)(*parts) if parts else p


def _env_path(env: Mapping[str, str], name: str, fallback: PurePath, platform: str | None) -> PurePath:
    v = env.get(name)
    return pure(v, platform) if v else fallback


# ---------------------------------------------------------------- locations --
def default_location(platform: str | None = None, env: Mapping[str, str] | None = None,
                     home: str | os.PathLike | None = None) -> PurePath:
    """Per-user default install location.

    * Windows: ``%LOCALAPPDATA%\\Programs\\WebCheckPro``
    * macOS:   ``~/Applications/WebCheckPro``
    * Linux:   ``~/.local/share/webcheck-pro-app`` – *not* ``~/.local/share/webcheck-pro``, which is
      the application's own data directory (database, backups); keeping them apart means uninstalling
      the program can never touch user data by accident.
    """
    env = os.environ if env is None else env
    h = pure(home or Path.home(), platform)
    if is_windows(platform):
        return _env_path(env, "LOCALAPPDATA", h / "AppData" / "Local", platform) / "Programs" / PRODUCT_ID
    if (platform or sys.platform) == "darwin":
        return h / "Applications" / PRODUCT_ID
    return _env_path(env, "XDG_DATA_HOME", h / ".local" / "share", platform) / (APP_NAME + "-app")


def app_data_dirs(platform: str | None = None, env: Mapping[str, str] | None = None,
                  home: str | os.PathLike | None = None) -> dict[str, PurePath]:
    """Best-effort copy of ``webcheck_pro.platform.paths.AppPaths.default()`` (platformdirs rules) for
    use *before* the app is installed (safety checks). After installation the real paths are always
    asked from the installed app."""
    env = os.environ if env is None else env
    h = pure(home or Path.home(), platform)
    if env.get("WCP_HOME"):
        root = normalize(env["WCP_HOME"], platform, home)
        return {"config_dir": root / "config", "data_dir": root / "data", "cache_dir": root / "cache",
                "log_dir": root / "logs"}
    if is_windows(platform):
        base = _env_path(env, "LOCALAPPDATA", h / "AppData" / "Local", platform) / PRODUCT_ID / APP_NAME
        return {"config_dir": base, "data_dir": base, "cache_dir": base / "Cache", "log_dir": base / "Logs"}
    if (platform or sys.platform) == "darwin":
        sup = h / "Library" / "Application Support" / APP_NAME
        return {"config_dir": sup, "data_dir": sup, "cache_dir": h / "Library" / "Caches" / APP_NAME,
                "log_dir": h / "Library" / "Logs" / APP_NAME}
    return {"config_dir": _env_path(env, "XDG_CONFIG_HOME", h / ".config", platform) / APP_NAME,
            "data_dir": _env_path(env, "XDG_DATA_HOME", h / ".local" / "share", platform) / APP_NAME,
            "cache_dir": _env_path(env, "XDG_CACHE_HOME", h / ".cache", platform) / APP_NAME,
            "log_dir": _env_path(env, "XDG_STATE_HOME", h / ".local" / "state", platform) / APP_NAME / "log"}


def protected_dirs(platform: str | None = None, env: Mapping[str, str] | None = None,
                   home: str | os.PathLike | None = None) -> tuple[list[PurePath], list[PurePath]]:
    """``(exact, trees)``: never install into / delete one of ``exact`` itself; never touch anything
    inside ``trees`` (operating-system and program directories)."""
    env = os.environ if env is None else env
    h = pure(home or Path.home(), platform)
    if is_windows(platform):
        drive = PureWindowsPath(env.get("SystemDrive", "C:") + "\\")
        trees = [pure(env.get(k) or d, platform) for k, d in (
            ("SystemRoot", str(drive / "Windows")), ("ProgramFiles", str(drive / "Program Files")),
            ("ProgramFiles(x86)", str(drive / "Program Files (x86)")), ("ProgramData", str(drive / "ProgramData")),
            ("ProgramW6432", str(drive / "Program Files")))]
        trees.append(drive / "$Recycle.Bin")
        local = _env_path(env, "LOCALAPPDATA", h / "AppData" / "Local", platform)
        roaming = _env_path(env, "APPDATA", h / "AppData" / "Roaming", platform)
        exact = [drive, drive / "Users", h, h / "AppData", local, roaming, local / "Programs", local / "Temp",
                 roaming / "Microsoft", local / "Microsoft"]
        exact += [h / n for n in ("Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos", "OneDrive")]
        if env.get("TEMP"):
            exact.append(pure(env["TEMP"], platform))
        return exact, trees
    trees = [PurePosixPath(p) for p in ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32",
                                        "/proc", "/run", "/sbin", "/snap", "/sys", "/usr", "/var/lib", "/var/log",
                                        "/System", "/Library", "/private/etc", "/private/var/db", "/cores")]
    exact = [PurePosixPath(p) for p in ("/", "/home", "/Users", "/opt", "/srv", "/tmp", "/var", "/var/tmp",  # nosec B108
                                        "/mnt", "/media", "/private", "/private/tmp", "/Applications",
                                        "/Volumes", "/root")]
    exact += [h, h / ".local", h / ".local" / "share", h / ".local" / "state", h / ".config", h / ".cache",
              h / "Applications", h / "Library", h / "Library" / "Application Support"]
    exact += [h / n for n in ("Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos", "Public",
                              "Templates", "bin", "src", "Movies")]
    if (platform or sys.platform) == "darwin":
        trees.append(h / "Library" / "Keychains")
    return exact, trees


def is_drive_or_fs_root(p: PurePath) -> bool:
    return p.parent == p or (isinstance(p, PureWindowsPath) and len(p.parts) <= 1)


def system_path_problem(p: PurePath, platform: str | None = None, env: Mapping[str, str] | None = None,
                        home: str | os.PathLike | None = None) -> str | None:
    """Why ``p`` must never be installed into or deleted, or ``None``."""
    if is_drive_or_fs_root(p):
        return f"{p} is a drive or file-system root"
    h = pure(home or Path.home(), platform)
    if is_within(h, p, platform):
        return f"{p} is your home folder or contains it"
    exact, trees = protected_dirs(platform, env, home)
    for e in exact:
        if same_path(p, e, platform):
            return f"{p} is a system or personal folder"
    for t in trees:
        if is_within(p, t, platform):
            return f"{p} is inside the protected system folder {t}"
    if isinstance(p, PureWindowsPath) and str(p).startswith("\\\\") and len(p.parts) <= 1:
        return f"{p} is a network share root"
    return None


# --------------------------------------------------------------- filesystem --
def nearest_existing(path: Path) -> Path:
    p = Path(path)
    while not p.exists() and p.parent != p:
        p = p.parent
    return p


def is_writable_dir(path: Path) -> bool:
    """Really try to create (and remove) a file in the nearest existing parent of ``path``."""
    base = nearest_existing(path)
    if not base.is_dir():
        return False
    try:
        fd, name = tempfile.mkstemp(prefix=".wcp-write-test-", dir=str(base))
        os.close(fd)
        os.unlink(name)
        return True
    except OSError:
        return False


def free_space_mb(path: Path) -> int:
    return int(shutil.disk_usage(str(nearest_existing(path))).free // (1024 * 1024))


def required_space_mb(components: list[str] | tuple[str, ...]) -> int:
    return SPACE_MB["base"] + sum(SPACE_MB.get(c, 0) for c in components)


def dir_size_kb(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total // 1024


@dataclass
class LocationCheck:
    path: PurePath
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    existing_install: bool = False
    free_mb: int | None = None
    required_mb: int | None = None

    @property
    def ok(self) -> bool:
        return not self.errors


def check_install_location(path: str | os.PathLike, *, components: list[str] | tuple[str, ...] = (),
                           source_dir: str | os.PathLike | None = None, platform: str | None = None,
                           env: Mapping[str, str] | None = None, home: str | os.PathLike | None = None,
                           check_fs: bool = True) -> LocationCheck:
    """Validate an install location (all rules of docs/INSTALLER.md "Safety")."""
    raw = os.fspath(path).strip()
    if not raw:
        return LocationCheck(pure(".", platform), errors=["choose an install folder"])
    p = normalize(raw, platform, home)
    res = LocationCheck(p)
    if not (raw.startswith("~") or pure(raw, platform).is_absolute()):
        res.errors.append("the install folder must be an absolute path")
    prob = system_path_problem(p, platform, env, home)
    if prob:
        res.errors.append(f"refusing to install here: {prob}")
    for name, d in app_data_dirs(platform, env, home).items():
        if is_within(p, d, platform) or is_within(d, p, platform):
            res.errors.append(f"the install folder must not overlap the WebCheck Pro {name.replace('_', ' ')} "
                              f"({d}); user data is kept separate from the program")
            break
    if source_dir is not None:
        src = normalize(source_dir, platform, home)
        if is_within(p, src, platform) or is_within(src, p, platform):
            res.errors.append(f"the install folder must not overlap the installer's source folder ({src})")
    if check_fs and (platform or sys.platform) == sys.platform:
        real = Path(str(p))
        if real.exists() and not real.is_dir():
            res.errors.append(f"{p} exists and is not a folder")
        elif real.is_dir():
            try:
                entries = [e.name for e in real.iterdir()]
            except OSError as e:
                entries = []
                res.errors.append(f"cannot read {p}: {e}")
            if MANIFEST_NAME in entries:
                res.existing_install = True
            elif entries:
                res.errors.append(f"{p} is not empty and contains no WebCheck Pro installation; choose an empty "
                                  f"or new folder")
        if not is_writable_dir(real):
            res.errors.append(f"{nearest_existing(real)} is not writable for your user account")
        else:
            res.free_mb = free_space_mb(real)
            res.required_mb = required_space_mb(list(components))
            if res.free_mb < res.required_mb:
                res.errors.append(f"not enough disk space: {res.free_mb} MB free, about {res.required_mb} MB needed")
            elif res.free_mb < res.required_mb * 2:
                res.warnings.append(f"disk space is low: {res.free_mb} MB free")
    return res


def removal_problem(target: str | os.PathLike, location: str | os.PathLike, *, allowed_outside: bool = False,
                    platform: str | None = None, env: Mapping[str, str] | None = None,
                    home: str | os.PathLike | None = None) -> str | None:
    """Why the uninstaller must not delete ``target`` (or ``None``). ``target`` has to be inside the
    install ``location`` unless ``allowed_outside`` (a launcher recorded in the manifest, checked
    separately by :func:`launcher_removal_problem`)."""
    t = normalize(target, platform, home)
    loc = normalize(location, platform, home)
    prob = system_path_problem(t, platform, env, home)
    if prob:
        return prob
    if not allowed_outside and not is_within(t, loc, platform):
        return f"{t} is outside the install folder {loc}"
    return None


LAUNCHER_SUFFIXES = {".lnk", ".desktop", ".app", ".command"}


def launcher_removal_problem(target: str | os.PathLike, platform: str | None = None,
                             env: Mapping[str, str] | None = None, home: str | os.PathLike | None = None) -> str | None:
    t = normalize(target, platform, home) if (platform or sys.platform) != sys.platform else \
        pure(os.path.abspath(os.path.expanduser(os.fspath(target))), platform)   # do not resolve symlinks
    if t.suffix.lower() not in LAUNCHER_SUFFIXES:
        return f"{t} is not a launcher file"
    if "webcheck" not in t.name.lower():
        return f"{t} is not a WebCheck Pro launcher"
    return system_path_problem(t, platform, env, home)


def data_dir_problem(target: str | os.PathLike, location: str | os.PathLike | None = None,
                     platform: str | None = None, env: Mapping[str, str] | None = None,
                     home: str | os.PathLike | None = None) -> str | None:
    """A data directory is only deleted when it is clearly WebCheck Pro's own folder."""
    t = normalize(target, platform, home)
    prob = system_path_problem(t, platform, env, home)
    if prob:
        return prob
    if not any(part.lower() in APP_DIR_NAMES for part in t.parts[-3:]):
        return (f"{t} is not recognisably a WebCheck Pro folder (custom WCP_HOME?); delete it yourself if you "
                f"no longer need it")
    return None

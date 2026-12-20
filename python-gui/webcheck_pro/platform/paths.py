"""Per-user directories (cross-platform) for WebCheck Pro.

Resolution order for every directory:

1. ``WCP_HOME`` environment variable (or an explicit ``home`` argument): everything lives below one root
   (``<home>/config``, ``<home>/data``, ``<home>/cache``, ``<home>/logs``) – handy for portable installs,
   Docker volumes and tests.
2. ``platformdirs`` defaults, e.g. on Windows ``%LOCALAPPDATA%\\WebCheckPro\\...``, on macOS
   ``~/Library/Application Support/WebCheckPro``, on Linux ``~/.local/share/webcheck-pro`` (XDG).
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "webcheck-pro"
APP_AUTHOR = "WebCheckPro"
HOME_ENV = "WCP_HOME"


def ensure_dir(path: str | os.PathLike, private: bool = True) -> Path:
    """Create *path* (and parents) if needed. With ``private`` the directory is restricted to the
    current user on a best-effort basis (``0o700`` on POSIX; on Windows ``chmod`` only toggles the
    read-only flag, so per-user profile directories – which are already private – are relied upon)."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    if private:
        restrict_permissions(p)
    return p


def restrict_permissions(path: str | os.PathLike) -> bool:
    """Best-effort: make a file (0600) or directory (0700) accessible to the owner only.
    Never raises; returns True if permissions were (probably) applied."""
    if os.name == "nt":       # NTFS ACLs: chmod cannot express "owner only"; rely on profile ACLs
        return False
    try:
        p = Path(path)
        mode = stat.S_IRWXU if p.is_dir() else (stat.S_IRUSR | stat.S_IWUSR)
        os.chmod(p, mode)
        return True
    except OSError:
        return False


def write_private_file(path: str | os.PathLike, data: bytes) -> Path:
    """Atomically write *data* to *path* with owner-only permissions (best effort)."""
    p = Path(path)
    ensure_dir(p.parent, private=False)
    tmp = p.with_name(p.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    restrict_permissions(tmp)
    os.replace(tmp, p)
    return p


@dataclass(frozen=True)
class AppPaths:
    config_dir: Path
    data_dir: Path
    cache_dir: Path
    log_dir: Path

    @property
    def config_file(self) -> Path:
        return self.config_dir / "config.toml"

    @property
    def key_file(self) -> Path:
        return self.config_dir / "master.key"

    @property
    def default_sqlite(self) -> Path:
        return self.data_dir / "webcheck.db"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"

    def ensure(self) -> "AppPaths":
        for d in (self.config_dir, self.data_dir, self.cache_dir, self.log_dir):
            ensure_dir(d)
        return self

    @classmethod
    def from_home(cls, home: str | os.PathLike) -> "AppPaths":
        h = Path(home).expanduser().resolve()
        return cls(h / "config", h / "data", h / "cache", h / "logs")

    @classmethod
    def default(cls, home: str | os.PathLike | None = None) -> "AppPaths":
        home = home or os.environ.get(HOME_ENV) or None
        if home:
            return cls.from_home(home)
        import platformdirs
        d = platformdirs.PlatformDirs(APP_NAME, APP_AUTHOR, roaming=False)
        return cls(Path(d.user_config_dir), Path(d.user_data_dir), Path(d.user_cache_dir),
                   Path(d.user_log_dir))

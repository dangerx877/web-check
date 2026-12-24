"""Persistent settings (QSettings, INI file) and scan-history storage.

Everything lives under ``~/.webcheck_pro`` (override with the WEBCHECK_PRO_HOME environment
variable, used by the tests). Directories are created with mode 0o700, history files 0o600.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSettings

from ..core.context import USER_AGENT, ScanConfig

MAX_HISTORY_FILE = 50 * 1024 * 1024      # refuse to load absurdly large report files
MAX_RECENT_TARGETS = 25
_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")


def app_home() -> Path:
    base = os.environ.get("WEBCHECK_PRO_HOME")
    if base:
        return Path(base).expanduser()
    platform_home = os.environ.get("WCP_HOME")   # keep GUI data with the platform data when relocated
    if platform_home:
        return Path(platform_home).expanduser() / "gui"
    return Path.home() / ".webcheck_pro"


def _ensure_dir(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def history_dir() -> Path:
    home = _ensure_dir(app_home())
    return _ensure_dir(home / "history")


def sanitize_filename(text: str, max_len: int = 80) -> str:
    """Strictly restrict to [A-Za-z0-9._-]; no leading dots, never empty, bounded length."""
    s = _SAFE_RE.sub("_", text or "")
    s = s.lstrip(".-")
    s = re.sub(r"\.{2,}", ".", s)[:max_len].strip("._-")
    return s or "target"


# ----------------------------------------------------------------------------- settings --
@dataclass
class ScanSettings:
    timeout: float = 10.0
    workers: int = 6
    module_timeout: float = 90.0
    request_delay: float = 0.0
    verify_tls: bool = True
    use_third_party: bool = True
    user_agent: str = USER_AGENT

    def config_kwargs(self) -> dict[str, Any]:
        return {"timeout": self.timeout, "workers": self.workers, "module_timeout": self.module_timeout,
                "request_delay": self.request_delay, "verify_tls": self.verify_tls,
                "use_third_party": self.use_third_party, "user_agent": self.user_agent or USER_AGENT}

    def to_config(self, profile: str, authorized: bool = False) -> ScanConfig:
        return ScanConfig.for_profile(profile, authorized=authorized, **self.config_kwargs())


def _to_bool(v: Any, default: bool) -> bool:
    if isinstance(v, bool):
        return v
    if v is None:
        return default
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _clamp(v: Any, lo: float, hi: float, default: float, cast=float):
    try:
        x = cast(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, x))


class AppSettings:
    """Thin typed wrapper around a QSettings INI file."""

    def __init__(self, path: Path | None = None):
        path = path or (_ensure_dir(app_home()) / "settings.ini")
        self.qs = QSettings(str(path), QSettings.IniFormat)

    # scan settings
    def scan(self) -> ScanSettings:
        d = ScanSettings()
        g = self.qs.value
        ua = str(g("scan/user_agent", d.user_agent) or d.user_agent)
        ua = "".join(ch for ch in ua if ch.isprintable())[:300] or d.user_agent
        return ScanSettings(
            timeout=_clamp(g("scan/timeout", d.timeout), 1, 120, d.timeout),
            workers=_clamp(g("scan/workers", d.workers), 1, 32, d.workers, int),
            module_timeout=_clamp(g("scan/module_timeout", d.module_timeout), 2, 1800, d.module_timeout),
            request_delay=_clamp(g("scan/request_delay", d.request_delay), 0, 10, d.request_delay),
            verify_tls=_to_bool(g("scan/verify_tls", d.verify_tls), d.verify_tls),
            use_third_party=_to_bool(g("scan/use_third_party", d.use_third_party), d.use_third_party),
            user_agent=ua,
        )

    def set_scan(self, s: ScanSettings) -> None:
        for k, v in s.__dict__.items():
            self.qs.setValue(f"scan/{k}", v)
        self.qs.sync()

    # ui
    def theme(self) -> str:
        t = str(self.qs.value("ui/theme", "dark"))
        return t if t in ("dark", "light") else "dark"

    def set_theme(self, name: str) -> None:
        self.qs.setValue("ui/theme", name)
        self.qs.sync()

    def recent_targets(self) -> list[str]:
        raw = self.qs.value("ui/recent_targets", "[]")
        try:
            items = json.loads(raw) if isinstance(raw, str) else list(raw or [])
        except (ValueError, TypeError):
            items = []
        return [str(x)[:500] for x in items if isinstance(x, str) and x.strip()][:MAX_RECENT_TARGETS]

    def add_recent_target(self, target: str) -> list[str]:
        items = [t for t in self.recent_targets() if t != target]
        items.insert(0, target)
        items = items[:MAX_RECENT_TARGETS]
        self.qs.setValue("ui/recent_targets", json.dumps(items))
        self.qs.sync()
        return items

    def last_profile(self) -> str:
        p = str(self.qs.value("ui/profile", "standard"))
        return p if p in ScanConfig.PROFILES else "standard"

    def set_last_profile(self, p: str) -> None:
        self.qs.setValue("ui/profile", p)

    def save_geometry(self, geometry: bytes, state: bytes) -> None:
        self.qs.setValue("ui/geometry", geometry)
        self.qs.setValue("ui/state", state)
        self.qs.sync()

    def geometry(self):
        return self.qs.value("ui/geometry"), self.qs.value("ui/state")

    # dock layout of the scan page inside the platform shell (separate from the classic window's state)
    def save_embedded_state(self, state: bytes) -> None:
        self.qs.setValue("shell/scan_state", state)
        self.qs.sync()

    def embedded_state(self):
        return self.qs.value("shell/scan_state")

    # platform shell window
    def save_shell(self, geometry: bytes, page: str) -> None:
        self.qs.setValue("shell/geometry", geometry)
        self.qs.setValue("shell/page", page)
        self.qs.sync()

    def shell_geometry(self):
        return self.qs.value("shell/geometry")

    def shell_page(self) -> str:
        v = self.qs.value("shell/page", "home")
        return v if isinstance(v, str) and v.isidentifier() else "home"


# ------------------------------------------------------------------------------ history --
@dataclass
class HistoryEntry:
    path: Path
    host: str
    when: str
    size: int


def save_history(report_dict: dict[str, Any]) -> Path:
    """Write a report dict to history/<host>-<timestamp>.json (0o600). Returns the path."""
    d = history_dir()
    host = sanitize_filename(str(report_dict.get("host", "target")))
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    path = d / f"{host}-{stamp}.json"
    n = 1
    while path.exists():
        path = d / f"{host}-{stamp}-{n}.json"
        n += 1
    data = json.dumps(report_dict, indent=2, ensure_ascii=False, default=str)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(data)
    return path


def list_history() -> list[HistoryEntry]:
    d = history_dir()
    out = []
    for p in d.glob("*.json"):
        if not p.is_file() or p.is_symlink():
            continue
        st = p.stat()
        m = re.match(r"^(.*)-(\d{8})-(\d{6})(?:-\d+)?\.json$", p.name)
        if m:
            host = m.group(1)
            when = dt.datetime.strptime(m.group(2) + m.group(3), "%Y%m%d%H%M%S").strftime("%Y-%m-%d %H:%M:%S")
        else:
            host = p.stem
            when = dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        out.append(HistoryEntry(p, host, when, st.st_size))
    out.sort(key=lambda e: (e.when, e.path.name), reverse=True)
    return out


def _inside_history(path: Path) -> bool:
    try:
        return path.resolve().parent == history_dir().resolve()
    except OSError:
        return False


def delete_history(path: Path) -> bool:
    """Delete a history file, but only if it really lives in the history directory."""
    path = Path(path)
    if path.suffix != ".json" or path.is_symlink() or not _inside_history(path):
        return False
    try:
        path.unlink()
        return True
    except OSError:
        return False


def load_report_file(path: str | os.PathLike) -> dict[str, Any]:
    """Load a report JSON file (reports.load_json if available) with a size cap."""
    p = Path(path)
    if p.stat().st_size > MAX_HISTORY_FILE:
        raise ValueError(f"File too large ({p.stat().st_size} bytes)")
    data: Any = None
    try:
        from .. import reports  # noqa: PLC0415 - optional, written by another component
        loader = getattr(reports, "load_json", None)
    except ImportError:
        loader = None
    if loader is not None:
        data = loader(str(p))
    else:
        with open(p, encoding="utf-8") as fh:
            data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("Not a WebCheck Pro report (expected a JSON object)")
    return data

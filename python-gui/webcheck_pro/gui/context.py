"""Application context shared by all platform pages: the Platform, the signed-in Principal, lazily created
services, GUI preferences and helpers to run work in the background with error reporting."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Callable

from PySide6.QtCore import QObject, Signal

from .errors import show_error
from .tasks import TaskError, run_task

log = logging.getLogger("webcheck_pro.gui")


class ServiceUnavailable(RuntimeError):
    """A subsystem package failed to import or register (shown as "module not installed")."""


class Prefs:
    """Small JSON preference store under the platform config dir (per user keys where needed)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        try:
            self.data: dict[str, Any] = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(self.data, dict):
                self.data = {}
        except (OSError, ValueError):
            self.data = {}

    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self.data[key] = value
        try:
            from webcheck_pro.platform.paths import write_private_file
            write_private_file(self.path, json.dumps(self.data, indent=2, ensure_ascii=False))
        except Exception:  # noqa: BLE001 - preferences are best effort
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
            except OSError:
                log.warning("could not save GUI preferences", exc_info=True)


class AppContext(QObject):
    status_message = Signal(str)
    navigate = Signal(str, object)        # page key, argument
    data_changed = Signal(str)            # domain name ("vuln", "research", "jobs", "config" …)

    def __init__(self, platform: Any, principal: Any, *, viz_fallback: bool = False, theme: str = "dark"):
        super().__init__()
        self.platform = platform
        self.principal = principal
        self.viz_fallback = viz_fallback
        self.theme = theme
        self.prefs = Prefs(Path(platform.paths.config_dir) / "gui_prefs.json")
        self._services: dict[str, Any] = {}

    # ------------------------------------------------------------ identity --
    @property
    def username(self) -> str:
        return getattr(self.principal, "username", "local")

    def can(self, perm: str) -> bool:
        return bool(self.principal is None or self.principal.has(perm))

    # ------------------------------------------------------------ services --
    def _plugin_error(self, module: str) -> str:
        errs = getattr(self.platform, "plugin_errors", {}) or {}
        return str(errs.get(module, "") or "")

    def service(self, name: str) -> Any:
        if name in self._services:
            return self._services[name]
        module = f"webcheck_pro.{name}"
        try:
            err = self._plugin_error(module)
            if err:
                raise ServiceUnavailable(f"{module} failed to load:\n{err}")
            if name == "vulnintel":
                from webcheck_pro.vulnintel import VulnIntelService
                svc = VulnIntelService(self.platform)
            elif name == "research":
                svc = getattr(self.platform, "research", None)
                if svc is None:
                    raise ServiceUnavailable("webcheck_pro.research is not loaded (plugin disabled or missing)")
            elif name == "ai":
                from webcheck_pro.ai.service import AIService
                svc = AIService(self.platform)
            elif name == "crawler":
                from webcheck_pro.crawler.service import CrawlerService
                svc = CrawlerService(self.platform)
            elif name == "analysis":
                from webcheck_pro.analysis import get_service
                svc = get_service(self.platform)
            else:
                raise ServiceUnavailable(f"unknown service {name}")
            plugins = getattr(self.platform, "plugins", {}) or {}
            if name != "research" and module not in plugins:
                raise ServiceUnavailable(f"{module} is installed but not loaded "
                                         "(plugin disabled in general.disabled_plugins?)")
        except ServiceUnavailable:
            raise
        except Exception as e:  # ImportError and anything raised while constructing
            raise ServiceUnavailable(f"{module} is not installed or failed to import: {type(e).__name__}: {e}") from e
        self._services[name] = svc
        return svc

    # ---------------------------------------------------------- background --
    def run(self, receiver: QObject, fn: Callable[[], Any], on_done: Callable[[Any], None] | None = None, *,
            title: str = "Operation failed", on_error: Callable[[TaskError], None] | None = None,
            busy: str = "", on_progress: Callable[[Any], None] | None = None) -> None:
        if busy:
            self.status_message.emit(busy + "…")

        def done(v: Any) -> None:
            if busy:
                self.status_message.emit(busy + " – done")
            if on_done:
                on_done(v)

        def failed(err: TaskError) -> None:
            self.status_message.emit(f"{title}: {err}")
            if on_error:
                on_error(err)
            else:
                show_error(receiver if hasattr(receiver, "window") else None, title, err)

        run_task(receiver, fn, done, failed, on_progress)

    def error(self, parent: Any, title: str, err: Any) -> None:
        show_error(parent, title, err)

    def audit(self, action: str, target_type: str = "", target_id: str = "", details: dict | None = None) -> None:
        try:
            self.platform.audit.record(self.username, action, target_type, target_id, details or {})
        except Exception:  # noqa: BLE001
            log.warning("audit record failed", exc_info=True)

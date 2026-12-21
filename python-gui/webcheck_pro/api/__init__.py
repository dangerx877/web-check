"""WebCheck Pro REST API (FastAPI) – see ``docs/API.md``.

    from webcheck_pro.api import create_app
    app = create_app(platform)                 # ASGI app, versioned under /api/v1

``register(platform)`` (called by the plugin loader) adds the ``api`` migration domain (refresh tokens),
API permissions, the ``scanner.scan`` job (if nobody registered it) and the ``api`` CLI command.
"""

from __future__ import annotations

from typing import Any

API_PERMISSIONS = {
    "scan:active": ("Run ACTIVE (intrusive) scans against authorised targets", []),
    "scan:private": ("Scan targets on private/loopback networks", []),
    "metrics:read": ("Read Prometheus metrics", ["auditor"]),
}


def create_app(platform: Any, **overrides: Any) -> Any:
    from .app import create_app as _create
    return _create(platform, **overrides)


def _register_permissions(platform: Any) -> bool:
    sec = platform.security
    changed = False
    for name, (desc, roles) in API_PERMISSIONS.items():
        if name not in sec.permissions:
            sec.register_permission(name, desc, roles=roles)
            changed = True
    return changed


def ensure_registered_runtime(platform: Any) -> None:
    """Idempotent runtime registration (for apps built on a platform that did not load this plugin)."""
    from .scan_job import ensure_registered
    if _register_permissions(platform) and getattr(platform, "_ready", False):
        platform.security.sync_roles()
    ensure_registered(platform)


def register(platform: Any) -> None:
    from webcheck_pro.platform.migrations import create_tables

    from .models import MODELS
    from .scan_job import ensure_registered
    from .server import configure_parser, run_command
    platform.migrations.register("api", 1, [create_tables(*MODELS)], "API refresh tokens",
                                 requires=[("platform", 1)])
    _register_permissions(platform)
    ensure_registered(platform)
    platform.on_ready(lambda p: ensure_registered(p))      # if another plugin registers later, theirs wins first
    platform.cli.register_command("api", configure_parser, run_command,
                                  help="run the REST API server (uvicorn) or rotate its JWT signing key")

    def _purge(p: Any, cutoff: Any) -> int:
        from sqlalchemy import delete

        from .models import ApiRefreshToken
        with p.db.session_scope() as s:
            return s.execute(delete(ApiRefreshToken).where(ApiRefreshToken.expires_at < cutoff)).rowcount
    platform.privacy.register_retention_handler("api_sessions", _purge, "expired API login sessions (refresh tokens)")


__all__ = ["create_app", "register"]

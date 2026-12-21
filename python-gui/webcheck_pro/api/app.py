"""FastAPI application factory."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .auth import AuthService
from .errors import install_error_handlers
from .metrics import Metrics
from .middleware import ApiMiddleware
from .options import ApiOptions
from .ratelimit import TokenBucketLimiter


@dataclass
class ApiState:
    platform: Any
    options: ApiOptions
    auth: AuthService
    metrics: Metrics
    ip_limiter: TokenBucketLimiter
    user_limiter: TokenBucketLimiter
    login_limiter: TokenBucketLimiter
    route_paths: dict = field(default_factory=dict)
    domain_status: dict = field(default_factory=dict)


def iter_routes(app: FastAPI) -> list[tuple[str, set[str], Any, Any]]:
    """Flattened (full path, methods, endpoint, original route) – works with included routers."""
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:          # older FastAPI: app.routes is already flat
        return [(r.path, set(getattr(r, "methods", None) or ()), getattr(r, "endpoint", None), r) for r in app.routes]
    return [(c.path, set(getattr(c.original_route, "methods", None) or ()), c.endpoint, c.original_route)
            for c in iter_route_contexts(app.routes)]


def create_app(platform: Any, **overrides: Any) -> FastAPI:
    """Build the API for ``platform``. ``overrides`` are :class:`ApiOptions` fields (tests, embedding)."""
    from . import ensure_registered_runtime
    opts = ApiOptions.from_platform(platform, **overrides)
    ensure_registered_runtime(platform)
    docs = opts.docs_enabled
    app = FastAPI(
        title="WebCheck Pro API", version=f"1.0 (app {platform.version})",
        description="Website analysis, defensive security, research and information management API. "
                    "Authenticate with POST /auth/login (or an API token) and send `Authorization: Bearer <token>`.",
        openapi_url="/api/openapi.json" if docs else None,
        docs_url="/api/docs" if docs else None, redoc_url="/api/redoc" if docs else None,
        swagger_ui_oauth2_redirect_url="/api/docs/oauth2-redirect" if docs else None,
    )
    st = ApiState(platform, opts, AuthService(platform, opts), Metrics(),
                  TokenBucketLimiter(opts.rate_limit_per_ip, opts.rate_limit_burst),
                  TokenBucketLimiter(opts.rate_limit_per_user, opts.rate_limit_user_burst),
                  TokenBucketLimiter(opts.login_rate_per_minute / 60.0, max(1.0, opts.login_rate_per_minute)))
    app.state.wcp = st
    install_error_handlers(app)

    from .routers import admin, auth, domains, jobs, scans, system, users
    base = opts.base_path
    for r in (system.router, auth.router, users.router, scans.router, jobs.router, admin.router):
        app.include_router(r, prefix=base)
    droutes, st.domain_status = domains.domain_routers(platform)
    for r, prefix in droutes:
        app.include_router(r, prefix=base + prefix)
    # health endpoints also at the root for load balancers / orchestrators
    app.add_api_route("/health", system.health, methods=["GET"], include_in_schema=False,
                      dependencies=system.router.routes[0].dependencies)

    for path, methods, ep, _route in iter_routes(app):
        for m in methods or {"*"}:
            st.route_paths.setdefault((ep, m), path)
    if opts.cors_origins:
        app.add_middleware(CORSMiddleware, allow_origins=list(opts.cors_origins), allow_credentials=False,
                           allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                           allow_headers=["Authorization", "Content-Type", "X-Request-ID", "X-Step-Up-Token",
                                          "If-None-Match", "Last-Event-ID"],
                           expose_headers=["X-Request-ID", "ETag", "Retry-After", "Content-Disposition"], max_age=600)
    app.add_middleware(ApiMiddleware, state=st)
    return app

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
    sse_streams: dict = field(default_factory=dict)     # principal -> open SSE streams


def iter_routes(app: FastAPI) -> list[tuple[str, set[str], Any, Any]]:
    """Flattened (full path, methods, endpoint, original route) – works with included routers."""
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:          # older FastAPI: app.routes is already flat
        return [(r.path, set(getattr(r, "methods", None) or ()), getattr(r, "endpoint", None), r) for r in app.routes]
    return [(c.path, set(getattr(c.original_route, "methods", None) or ()), c.endpoint, c.original_route)
            for c in iter_route_contexts(app.routes)]


_PROBLEM_REF = {"$ref": "#/components/schemas/Problem"}
_ERRORS = {
    "401": "Missing, invalid or expired credentials",
    "403": "Authenticated but not allowed (permission, step-up, MFA enrolment)",
    "413": "Request body too large",
    "422": "Request validation failed (`errors` lists the problems)",
    "429": "Rate limit exceeded (see `Retry-After`)",
}


def _document_problems(spec: dict) -> dict:
    """Make the OpenAPI document match what the API really returns for errors: every error is
    ``application/problem+json`` (``errors.py``), not FastAPI's default ``HTTPValidationError`` JSON."""
    from . import schemas as S
    comps = spec.setdefault("components", {}).setdefault("schemas", {})
    comps["Problem"] = S.Problem.model_json_schema(ref_template="#/components/schemas/{model}")
    for path_item in (spec.get("paths") or {}).values():
        for method, op in path_item.items():
            if not isinstance(op, dict) or "responses" not in op:
                continue
            resp = op["responses"]
            codes = ["422", "429"]
            if op.get("security"):
                codes += ["401", "403"]
            if method in ("post", "put", "patch"):
                codes.append("413")
            for code in codes:
                entry = resp.setdefault(code, {"description": _ERRORS[code]})
                if code == "422" and entry.get("description") == "Validation Error":
                    entry["description"] = _ERRORS[code]
                entry["content"] = {"application/problem+json": {"schema": _PROBLEM_REF}}
            for code, entry in resp.items():
                if code[:1] in ("4", "5") and isinstance(entry, dict) and entry.get("content") in (None, {}):
                    entry["content"] = {"application/problem+json": {"schema": _PROBLEM_REF}}
    # FastAPI's default validation schemas are no longer referenced
    text = __import__("json").dumps(spec.get("paths", {}))
    for name in ("HTTPValidationError", "ValidationError"):
        if f"/{name}\"" not in text:
            comps.pop(name, None)
    return spec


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

    base_openapi = app.openapi

    def openapi() -> dict:
        if app.openapi_schema is None:
            app.openapi_schema = _document_problems(base_openapi())
        return app.openapi_schema
    app.openapi = openapi  # type: ignore[method-assign]
    return app

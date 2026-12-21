"""FastAPI dependencies: authentication, RBAC, step-up, pagination, sorting.

**Every route must declare exactly one access dependency** – ``require("perm")``, ``authenticated()``
or ``public()``. ``tests/api`` walks all routes and fails if one is missing (domain routers included).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from webcheck_pro.platform.security import AuthenticationError

from .auth import AuthInfo
from .errors import ApiError

MAX_LIMIT = 500
DEFAULT_LIMIT = 50
PUBLIC_MARK = "__wcp_public__"
PERM_MARK = "__wcp_permission__"

_bearer = HTTPBearer(auto_error=False, description="JWT access token or API token (wcp_…)")


def api_state(request: Request) -> Any:
    return request.app.state.wcp


def client_ip(request: Request) -> str:
    return str(request.scope.get("state", {}).get("client_ip") or (request.client.host if request.client else ""))


def _authenticate(request: Request, creds: HTTPAuthorizationCredentials | None) -> AuthInfo:
    cached = getattr(request.state, "auth", None)
    if cached is not None:
        return cached
    st = api_state(request)
    if creds is None or not creds.credentials:
        raise ApiError(401, "authentication required", code="unauthorized",
                       headers={"WWW-Authenticate": 'Bearer realm="webcheck-pro"'})
    try:
        info = st.auth.resolve(creds.credentials)
    except AuthenticationError as e:
        st.metrics.auth_failures += 1
        raise ApiError(401, str(e), code="authentication-failed", reason=e.reason,
                       headers={"WWW-Authenticate": 'Bearer realm="webcheck-pro", error="invalid_token"'}) from None
    ok, wait = st.user_limiter.hit("u:" + info.principal.username)
    if not ok:
        st.metrics.rate_limited += 1
        raise ApiError(429, "rate limit exceeded for this user", code="rate-limited",
                       headers={"Retry-After": str(max(1, int(wait + 0.999)))}, retry_after=round(wait, 2))
    request.state.auth = info
    request.state.principal = info.principal
    return info


def authenticated(*, allow_enrol: bool = False, interactive: bool = False) -> Callable[..., AuthInfo]:
    """Any authenticated principal (self-service endpoints). ``interactive`` refuses API tokens."""
    def dep(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> AuthInfo:
        info = _authenticate(request, creds)
        if info.enrol_only and not allow_enrol:
            raise ApiError(403, "MFA enrolment required before using the API", code="mfa-enrolment-required")
        if interactive and info.via != "password":
            raise ApiError(403, "this endpoint requires an interactive login session (not an API token)",
                           code="interactive-session-required")
        return info
    setattr(dep, PERM_MARK, "@authenticated")
    return dep


def require(*permissions: str, step_up: bool = False) -> Callable[..., AuthInfo]:
    """RBAC dependency: the principal must hold every permission. ``step_up`` additionally requires a
    valid ``X-Step-Up-Token`` (see ``POST /auth/step-up``); API tokens can never satisfy it."""
    if not permissions:
        raise ValueError("require() needs at least one permission")

    def dep(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> AuthInfo:
        info = _authenticate(request, creds)
        if info.enrol_only:
            raise ApiError(403, "MFA enrolment required before using the API", code="mfa-enrolment-required")
        for p in permissions:
            if not info.principal.has(p):
                raise ApiError(403, f"permission {p!r} required", code="forbidden", permission=p)
        if step_up and not api_state(request).auth.check_step_up(info, request.headers.get("x-step-up-token")):
            raise ApiError(403, "re-authentication required: obtain a token from POST /auth/step-up and send it "
                                "as X-Step-Up-Token", code="step-up-required")
        return info
    setattr(dep, PERM_MARK, ",".join(permissions) + (" +step-up" if step_up else ""))
    return dep


def public() -> Callable[..., None]:
    def dep() -> None:
        return None
    setattr(dep, PUBLIC_MARK, True)
    return dep


@dataclass
class Page:
    limit: int
    offset: int


def pagination(limit: int = Query(DEFAULT_LIMIT, ge=1, le=MAX_LIMIT, description=f"page size (max {MAX_LIMIT})"),
               offset: int = Query(0, ge=0, le=10_000_000)) -> Page:
    return Page(limit, offset)


_SORT_RE = re.compile(r"^-?[a-z_]{1,40}$")


def parse_sort(sort: str | None, allowed: dict[str, Any], default: str) -> list[Any]:
    """``sort=-created_at,id`` -> SQLAlchemy order_by clauses (whitelisted columns only)."""
    out = []
    for part in [p.strip() for p in (sort or default).split(",") if p.strip()][:4]:
        if not _SORT_RE.match(part):
            raise ApiError(400, f"invalid sort expression {part!r}", code="invalid-sort")
        desc = part.startswith("-")
        name = part.lstrip("-")
        col = allowed.get(name)
        if col is None:
            raise ApiError(400, f"cannot sort by {name!r}; allowed: {', '.join(sorted(allowed))}", code="invalid-sort")
        out.append(col.desc() if desc else col.asc())
    return out


def actor(info: AuthInfo) -> str:
    p = info.principal
    return p.username if p.via != "token" else f"{p.username} (token {p.token_id})"

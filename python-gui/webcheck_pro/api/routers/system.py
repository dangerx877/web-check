"""/health (liveness), /ready (readiness incl. database), /metrics (Prometheus), /info."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy import text

from ..deps import _authenticate, _bearer, api_state, public, require
from ..errors import ApiError

router = APIRouter(tags=["system"])


@router.get("/health", dependencies=[Depends(public())], summary="Liveness probe")
def health() -> dict:
    return {"status": "ok"}


@router.get("/ready", dependencies=[Depends(public())], summary="Readiness probe (database reachable, schema migrated)")
def ready(request: Request) -> JSONResponse:
    st = api_state(request)
    checks: dict[str, str] = {}
    ok = True
    try:
        with st.platform.db.connect() as c:
            c.execute(text("SELECT 1"))
        checks["database"] = "ok"
    except Exception as e:  # noqa: BLE001
        ok = False
        checks["database"] = f"error: {type(e).__name__}"
    try:
        pending = st.platform.migrations.pending(st.platform.db.engine)
        checks["migrations"] = "ok" if not pending else f"{len(pending)} pending"
        ok = ok and not pending
    except Exception as e:  # noqa: BLE001
        ok = False
        checks["migrations"] = f"error: {type(e).__name__}"
    return JSONResponse({"status": "ready" if ok else "not_ready", "checks": checks}, status_code=200 if ok else 503)


def _metrics_access(request: Request, creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> None:
    st = api_state(request)
    if st.options.metrics_public:
        return None
    info = _authenticate(request, creds)
    if not info.principal.has("metrics:read"):
        raise ApiError(403, "permission 'metrics:read' required", code="forbidden", permission="metrics:read")
    return None


setattr(_metrics_access, "__wcp_permission__", "metrics:read")


@router.get("/metrics", response_class=PlainTextResponse, summary="Prometheus metrics (text format 0.0.4)")
def metrics(request: Request, _: None = Depends(_metrics_access)) -> PlainTextResponse:
    st = api_state(request)
    return PlainTextResponse(st.metrics.render(st.platform), media_type="text/plain; version=0.0.4; charset=utf-8")


@router.get("/info", summary="Version, loaded plugins and API options")
def info(request: Request, _: object = Depends(require("data:read"))) -> dict:
    st = api_state(request)
    p = st.platform
    return {"version": p.version, "api_base": st.options.base_path, "plugins": sorted(p.plugins),
            "plugin_errors": sorted(p.plugin_errors), "database": "postgresql" if p.db.is_postgres else "sqlite",
            "domains": {d: s for d, s in st.domain_status.items()}}

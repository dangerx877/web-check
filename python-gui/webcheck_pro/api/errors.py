"""RFC 7807 ``application/problem+json`` errors.

Every error response has ``type``, ``title``, ``status``, ``detail``, ``instance`` (request path) and
``request_id``; some add fields (``errors`` for validation problems, ``reason`` for auth failures,
``retry_after`` for rate limiting, ``position`` for query syntax errors).
"""

from __future__ import annotations

import logging
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger(__name__)

PROBLEM_JSON = "application/problem+json"
TYPE_BASE = "urn:webcheck-pro:problem:"


class ApiError(Exception):
    """Raise from endpoints for a problem response."""

    def __init__(self, status: int, detail: str = "", *, code: str | None = None, title: str | None = None,
                 headers: dict[str, str] | None = None, **extra: Any):
        self.status = int(status)
        self.code = code
        self.title = title or HTTPStatus(self.status).phrase
        self.detail = detail or self.title
        self.headers = headers or {}
        self.extra = extra
        super().__init__(self.detail)


def problem(request: Request | None, status: int, detail: str = "", *, code: str | None = None,
            title: str | None = None, headers: dict[str, str] | None = None, **extra: Any) -> JSONResponse:
    try:
        phrase = HTTPStatus(status).phrase
    except ValueError:
        phrase = "Error"
    body: dict[str, Any] = {
        "type": TYPE_BASE + code if code else "about:blank",
        "title": title or phrase,
        "status": status,
        "detail": detail or title or phrase,
    }
    if request is not None:
        body["instance"] = request.url.path
        rid = getattr(request.state, "request_id", None) if hasattr(request, "state") else None
        if rid:
            body["request_id"] = rid
    body.update({k: v for k, v in extra.items() if v is not None})
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON, headers=headers)


def not_found(what: str = "resource") -> ApiError:
    return ApiError(404, f"{what} not found", code="not-found")


def install_error_handlers(app: FastAPI) -> None:
    from webcheck_pro.platform.security import AuthenticationError, PasswordPolicyError, PermissionDenied

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
        return problem(request, exc.status, exc.detail, code=exc.code, title=exc.title, headers=exc.headers,
                       **exc.extra)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not-found", 405: "method-not-allowed", 401: "unauthorized", 403: "forbidden"}.get(exc.status_code)
        detail = exc.detail if isinstance(exc.detail, str) else ""
        return problem(request, exc.status_code, detail, code=code, headers=getattr(exc, "headers", None))

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = []
        for e in exc.errors():
            errors.append({"loc": [str(x) for x in e.get("loc", ())], "msg": str(e.get("msg", "")),
                           "type": str(e.get("type", ""))})
        return problem(request, 422, "request validation failed", code="validation-error", errors=errors)

    @app.exception_handler(PermissionDenied)
    async def _forbidden(request: Request, exc: PermissionDenied) -> JSONResponse:
        return problem(request, 403, str(exc), code="forbidden")

    @app.exception_handler(AuthenticationError)
    async def _auth(request: Request, exc: AuthenticationError) -> JSONResponse:
        status = 423 if exc.reason == "locked" else 401
        return problem(request, status, str(exc), code="authentication-failed", reason=exc.reason,
                       headers={"WWW-Authenticate": 'Bearer realm="webcheck-pro"'} if status == 401 else None)

    @app.exception_handler(PasswordPolicyError)
    async def _policy(request: Request, exc: PasswordPolicyError) -> JSONResponse:
        return problem(request, 422, str(exc), code="password-policy", problems=exc.problems)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        rid = getattr(request.state, "request_id", "-")
        log.exception("unhandled API error (request %s)", rid)
        return problem(request, 500, "internal server error (see server log for the request id)", code="internal")

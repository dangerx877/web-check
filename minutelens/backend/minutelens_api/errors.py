"""Contract §7 error envelope."""
from __future__ import annotations

from typing import Any

from fastapi.responses import JSONResponse

STATUS = {
    "unauthenticated": 401,
    "session_expired": 401,
    "forbidden": 403,
    "not_found": 404,
    "invalid_input": 400,
    "rate_limited": 429,
    "provider_unavailable": 503,
    "provider_not_configured": 503,
    "internal": 500,
}


class ApiError(Exception):
    def __init__(self, code: str, message: str, *, retryable: bool = False, provider: str | None = None,
                 retry_after_s: float | None = None, status: int | None = None):
        super().__init__(message)
        if code not in STATUS:
            code = "internal"
        self.code, self.message, self.retryable = code, message, retryable
        self.provider, self.retry_after_s = provider, retry_after_s
        self.status = status or STATUS[code]

    def body(self) -> dict[str, Any]:
        err: dict[str, Any] = {"code": self.code, "message": self.message, "retryable": self.retryable}
        if self.provider:
            err["provider"] = self.provider
        if self.retry_after_s is not None:
            err["retry_after_s"] = max(1, int(round(self.retry_after_s + 0.4999)))
        return {"error": err}

    def response(self) -> JSONResponse:
        headers = {}
        if self.retry_after_s is not None:
            headers["Retry-After"] = str(max(1, int(round(self.retry_after_s + 0.4999))))
        if self.status == 401:
            headers["WWW-Authenticate"] = 'Bearer realm="minutelens"'
        return JSONResponse(self.body(), status_code=self.status, headers=headers)


def invalid(message: str) -> ApiError:
    return ApiError("invalid_input", message)


def from_provider_error(e: Exception) -> ApiError:
    """Map a providers.base.ProviderError (duck-typed) to an ApiError without leaking internals."""
    code = getattr(e, "code", "provider_unavailable")
    if code not in ("provider_unavailable", "provider_not_configured", "rate_limited", "invalid_input", "not_found"):
        code = "provider_unavailable"
    provider = getattr(e, "provider", None)
    retryable = bool(getattr(e, "retryable", code in ("provider_unavailable", "rate_limited")))
    msg = {
        "provider_unavailable": "The data provider is unavailable right now.",
        "provider_not_configured": "This data provider is not configured on the server.",
        "rate_limited": "The data provider's quota is exhausted; try again later.",
        "invalid_input": "The data provider rejected the request.",
        "not_found": "Not found at the data provider.",
    }[code]
    # Upstream rate limiting is reported as provider_unavailable (503) so clients do not confuse it with their own
    # per-device limit; retry_after_s is preserved.
    status = 503 if code == "rate_limited" else None
    api_code = "provider_unavailable" if code == "rate_limited" else code
    return ApiError(api_code, msg, retryable=retryable, provider=provider,
                    retry_after_s=getattr(e, "retry_after_s", None), status=status)

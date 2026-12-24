"""Runtime options of the REST API.

Values come from (highest first): keyword overrides passed to ``create_app(platform, **overrides)``,
environment variables ``WCP_API_<NAME>`` (e.g. ``WCP_API_DOCS_ENABLED=false``), ``[api]`` settings in
config.toml (``platform.config.api``; fields the foundation config does not declare yet are read with
``getattr`` so adding them there later just works), then the defaults below.
"""

from __future__ import annotations

import dataclasses
import os
from dataclasses import dataclass, field
from typing import Any


def _coerce(value: Any, default: Any) -> Any:
    if isinstance(default, bool):
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    if isinstance(default, int) and not isinstance(default, bool):
        return int(value)
    if isinstance(default, float):
        return float(value)
    if isinstance(default, list):
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return list(value)
    return value


JWT_ALGORITHMS = ("HS256", "HS384", "HS512")


@dataclass
class ApiOptions:
    base_path: str = "/api/v1"
    docs_enabled: bool = True                 # /api/docs, /api/redoc, /api/openapi.json
    jwt_algorithm: str = "HS256"
    access_token_ttl: int = 900               # seconds
    refresh_token_ttl: int = 604800
    mfa_challenge_ttl: int = 300
    step_up_ttl: int = 300
    cors_origins: list[str] = field(default_factory=list)
    max_body_bytes: int = 2 * 1024 * 1024
    rate_limit_per_ip: float = 20.0           # requests / second (token bucket refill)
    rate_limit_burst: int = 60
    rate_limit_per_user: float = 30.0
    rate_limit_user_burst: int = 120
    login_rate_per_minute: float = 10.0       # per IP and per username
    trust_proxy_headers: bool = False         # honour X-Forwarded-For / X-Forwarded-Proto
    trusted_proxy_count: int = 1              # reverse proxies in front that append to X-Forwarded-For
    tls_cert: str = ""
    tls_key: str = ""
    allow_insecure_http: bool = False         # same as --insecure-http (containers behind a TLS proxy)
    behind_tls: bool = False                  # TLS terminated by a reverse proxy -> send HSTS
    hsts_max_age: int = 31536000
    metrics_public: bool = False              # /metrics without authentication (loopback scrapers)
    sse_max_seconds: int = 3600
    sse_max_streams_per_user: int = 5         # concurrent SSE streams per principal (0 = unlimited)
    sse_auth_recheck_seconds: int = 30        # re-validate the bearer of open SSE streams this often
    max_page_size: int = 500
    default_page_size: int = 50

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    @classmethod
    def from_platform(cls, platform: Any = None, env: dict[str, str] | None = None, **overrides: Any) -> "ApiOptions":
        env = os.environ if env is None else env
        api_cfg = getattr(getattr(platform, "config", None), "api", None)
        kw: dict[str, Any] = {}
        for f in dataclasses.fields(cls):
            default = f.default if f.default is not dataclasses.MISSING else f.default_factory()  # type: ignore[misc]
            value: Any = default
            if api_cfg is not None and hasattr(api_cfg, f.name):
                value = getattr(api_cfg, f.name)
            ev = env.get(f"WCP_API_{f.name.upper()}")
            if ev is not None and ev != "":
                value = ev
            if f.name in overrides:
                value = overrides.pop(f.name)
            try:
                kw[f.name] = _coerce(value, default)
            except (TypeError, ValueError):
                raise ValueError(f"invalid API option {f.name}={value!r}") from None
        if overrides:
            raise TypeError(f"unknown API options: {sorted(overrides)}")
        opts = cls(**kw)
        if not opts.base_path.startswith("/"):
            opts.base_path = "/" + opts.base_path
        opts.base_path = opts.base_path.rstrip("/") or "/api/v1"
        # the signing key is a shared secret: only HMAC algorithms make sense, and pinning the list here
        # rules out "none" and RSA/HMAC confusion (RFC 8725 section 3.1)
        opts.jwt_algorithm = str(opts.jwt_algorithm).strip().upper()
        if opts.jwt_algorithm not in JWT_ALGORITHMS:
            raise ValueError(f"invalid API option jwt_algorithm={opts.jwt_algorithm!r}; "
                             f"allowed: {', '.join(JWT_ALGORITHMS)}")
        for name in ("access_token_ttl", "refresh_token_ttl", "mfa_challenge_ttl", "step_up_ttl"):
            if getattr(opts, name) <= 0:
                raise ValueError(f"invalid API option {name}={getattr(opts, name)!r}; must be > 0")
        if opts.max_body_bytes <= 0:
            raise ValueError("invalid API option max_body_bytes; must be > 0")
        opts.trusted_proxy_count = max(1, opts.trusted_proxy_count)
        return opts

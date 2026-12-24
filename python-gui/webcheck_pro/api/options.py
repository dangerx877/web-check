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
    tls_cert: str = ""
    tls_key: str = ""
    allow_insecure_http: bool = False         # same as --insecure-http (containers behind a TLS proxy)
    behind_tls: bool = False                  # TLS terminated by a reverse proxy -> send HSTS
    hsts_max_age: int = 31536000
    metrics_public: bool = False              # /metrics without authentication (loopback scrapers)
    sse_max_seconds: int = 3600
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
        return opts

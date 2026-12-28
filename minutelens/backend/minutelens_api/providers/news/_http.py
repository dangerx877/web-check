"""Shared outbound-request helper for news adapters.

* Only https URLs whose host is in the adapter's declared `hosts` are requested (egress allow-list, contract §11).
* Redirects are not followed (httpx default); a 3xx is an error.
* Every failure becomes ProviderError. Adapters never fall back to sample data.
* Response bodies are size-capped.
"""
from __future__ import annotations

import asyncio
import json
import time
from email.utils import parsedate_to_datetime
from typing import Any, Mapping
from urllib.parse import urlsplit

import httpx

from ..base import ProviderError

MAX_BODY_BYTES = 10 * 1024 * 1024   # contract §12 SR-16: 10 MiB after decompression
DEFAULT_TIMEOUT = httpx.Timeout(15.0, connect=5.0)


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        import datetime as dt
        when = parsedate_to_datetime(value)
        return max(0.0, (when - dt.datetime.now(dt.timezone.utc)).total_seconds())
    except (TypeError, ValueError):
        return None


async def get_bytes(client: httpx.AsyncClient, url: str, *, provider: str, allowed_hosts: tuple[str, ...],
                    params: Mapping[str, Any] | None = None, headers: Mapping[str, str] | None = None,
                    timeout: httpx.Timeout | float = DEFAULT_TIMEOUT) -> bytes:
    parts = urlsplit(url)
    if parts.scheme != "https" or (parts.hostname or "").lower() not in allowed_hosts:
        raise ProviderError("invalid_input", f"refusing request to non-allow-listed URL host {parts.hostname!r}",
                            provider=provider)
    try:
        async with client.stream("GET", url, params=params, headers=headers, timeout=timeout,
                                 follow_redirects=False) as resp:
            status = resp.status_code
            if status == 429:
                raise ProviderError("rate_limited", f"{provider} rate limit (HTTP 429)", provider=provider,
                                    retryable=True, retry_after_s=_retry_after(resp.headers.get("retry-after")))
            if status in (401, 403):
                raise ProviderError("provider_not_configured",
                                    f"{provider} rejected the request (HTTP {status}); check credentials/User-Agent",
                                    provider=provider)
            if status >= 500:
                raise ProviderError("provider_unavailable", f"{provider} server error (HTTP {status})",
                                    provider=provider, retryable=True,
                                    retry_after_s=_retry_after(resp.headers.get("retry-after")))
            if status == 400 or status == 422:
                raise ProviderError("invalid_input", f"{provider} rejected the query (HTTP {status})",
                                    provider=provider)
            if status != 200:
                raise ProviderError("provider_unavailable", f"{provider} unexpected HTTP {status}",
                                    provider=provider, retryable=False)
            buf = bytearray()
            async for chunk in resp.aiter_bytes():
                buf += chunk
                if len(buf) > MAX_BODY_BYTES:
                    raise ProviderError("provider_unavailable", f"{provider} response too large", provider=provider)
            return bytes(buf)
    except ProviderError:
        raise
    except httpx.TimeoutException as e:
        phase = {httpx.ConnectTimeout: "connect/TLS", httpx.ReadTimeout: "read", httpx.WriteTimeout: "write",
                 httpx.PoolTimeout: "pool"}.get(type(e), "request")
        raise ProviderError("provider_unavailable", f"{provider} timed out ({phase} phase)", provider=provider,
                            retryable=True) from e
    except httpx.HTTPError as e:
        raise ProviderError("provider_unavailable", f"{provider} connection error: {type(e).__name__}",
                            provider=provider, retryable=True) from e


async def get_json(client: httpx.AsyncClient, url: str, **kw: Any) -> Any:
    body = await get_bytes(client, url, **kw)
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError) as e:
        raise ProviderError("provider_unavailable", f"{kw['provider']} returned non-JSON data",
                            provider=kw["provider"], retryable=True) from e


class RateGate:
    """Minimal async spacing limiter: at most one request per `interval` seconds per adapter instance."""

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self._lock = asyncio.Lock()
        self._last = 0.0

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            delay = self._last + self.interval - now
            if delay > 0:
                await asyncio.sleep(delay)
            self._last = time.monotonic()


class DropCounter:
    """Mixin: invalid provider records are dropped and counted, never repaired (contract §12 SR-16).

    `last_dropped` / `drop_reasons` describe the most recent fetch; the core can log/export them."""
    last_dropped: int = 0
    drop_reasons: dict[str, int]

    def _reset_drops(self) -> None:
        self.last_dropped = 0
        self.drop_reasons = {}

    def _drop(self, reason: str) -> None:
        self.last_dropped = getattr(self, "last_dropped", 0) + 1
        if not hasattr(self, "drop_reasons"):
            self.drop_reasons = {}
        self.drop_reasons[reason] = self.drop_reasons.get(reason, 0) + 1

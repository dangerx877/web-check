"""Retry with exponential backoff (+ jitter) for retryable provider errors, and a per-provider circuit breaker."""
from __future__ import annotations

import asyncio
import random
import time
from typing import Awaitable, Callable, TypeVar

T = TypeVar("T")

NON_RETRYABLE = ("provider_not_configured", "invalid_input", "not_found", "rate_limited")


class CircuitOpen(Exception):
    def __init__(self, provider: str, retry_after_s: float):
        super().__init__(f"circuit open for {provider}")
        self.code = "provider_unavailable"
        self.provider = provider
        self.retryable = True
        self.retry_after_s = max(1.0, retry_after_s)


class CircuitBreaker:
    """closed -> open after `failures` consecutive failures; half-open after `reset_s`; a success closes it,
    a failure while half-open re-opens it."""

    def __init__(self, provider: str, failures: int = 5, reset_s: float = 60.0,
                 clock: Callable[[], float] = time.monotonic):
        self.provider, self.max_failures, self.reset_s, self.clock = provider, failures, reset_s, clock
        self.failures = 0
        self.opened_at: float | None = None

    @property
    def state(self) -> str:
        if self.opened_at is None:
            return "closed"
        return "half_open" if self.clock() - self.opened_at >= self.reset_s else "open"

    def before(self) -> None:
        if self.state == "open":
            raise CircuitOpen(self.provider, self.reset_s - (self.clock() - (self.opened_at or 0)))

    def success(self) -> None:
        self.failures = 0
        self.opened_at = None

    def failure(self) -> None:
        self.failures += 1
        if self.state == "half_open" or self.failures >= self.max_failures:
            self.opened_at = self.clock()


def is_retryable(e: BaseException) -> bool:
    if isinstance(e, CircuitOpen):
        return False
    code = getattr(e, "code", None)
    if code in NON_RETRYABLE:
        return False          # rate_limited: respect quotas, never hammer
    if code is None:
        return True           # transport-level exception
    return bool(getattr(e, "retryable", False))


async def call_with_resilience(breaker: CircuitBreaker, fn: Callable[[], Awaitable[T]], *, attempts: int = 3,
                               base_s: float = 0.5, max_s: float = 8.0,
                               sleep: Callable[[float], Awaitable[None]] = asyncio.sleep) -> T:
    for i in range(max(1, attempts)):
        breaker.before()
        try:
            result = await fn()
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - classified below
            if getattr(e, "code", None) not in ("invalid_input", "not_found", "provider_not_configured") \
                    and not getattr(e, "breaker_neutral", False):   # our own limits are not provider failures
                breaker.failure()
            if not is_retryable(e) or i == attempts - 1:
                raise
            await sleep(min(max_s, base_s * (2 ** i)) * (0.5 + random.random() / 2))
            continue
        breaker.success()
        return result
    raise AssertionError("unreachable")

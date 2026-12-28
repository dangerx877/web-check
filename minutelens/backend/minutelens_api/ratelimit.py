"""Token-bucket rate limiter keyed by device id or client IP, and a per-device daily provider-call budget."""
from __future__ import annotations

import threading
import time
from typing import Callable


class TokenBuckets:
    def __init__(self, capacity: float, rate_per_s: float, clock: Callable[[], float] = time.monotonic,
                 max_keys: int = 50_000):
        self.capacity, self.rate, self.clock, self.max_keys = capacity, rate_per_s, clock, max_keys
        self._b: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def take(self, key: str, cost: float = 1.0) -> float:
        """Consume tokens. Returns 0 if allowed, else the seconds to wait before retrying."""
        now = self.clock()
        with self._lock:
            tokens, last = self._b.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.rate)
            if tokens >= cost:
                self._b[key] = (tokens - cost, now)
                if len(self._b) > self.max_keys:
                    self._evict(now)
                return 0.0
            self._b[key] = (tokens, now)
            return (cost - tokens) / self.rate if self.rate > 0 else 3600.0

    def _evict(self, now: float) -> None:
        for k in [k for k, (t, last) in self._b.items() if t + (now - last) * self.rate >= self.capacity]:
            del self._b[k]


class DailyBudget:
    """Counts provider calls caused by each device per UTC day (kept in memory only; SR-10/SR-17)."""

    def __init__(self, limit: int):
        self.limit = limit
        self._day: int | None = None
        self._used: dict[str, int] = {}
        self._lock = threading.Lock()

    def charge(self, device_id: str, now_ms: int, calls: int = 1) -> float:
        """Returns 0 if allowed, else seconds until the budget resets (next UTC midnight)."""
        day = now_ms // 86_400_000
        with self._lock:
            if day != self._day:
                self._day, self._used = day, {}
            used = self._used.get(device_id, 0)
            if used + calls > self.limit:
                return ((day + 1) * 86_400_000 - now_ms) / 1000
            self._used[device_id] = used + calls
            return 0.0

    def used(self, device_id: str) -> int:
        with self._lock:
            return self._used.get(device_id, 0)

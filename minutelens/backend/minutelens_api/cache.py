"""Small in-memory TTL cache (per endpoint/provider keys)."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Callable


class TTLCache:
    def __init__(self, max_items: int = 5000, clock: Callable[[], float] = time.monotonic):
        self._d: OrderedDict[Any, tuple[float, Any]] = OrderedDict()
        self.max_items, self.clock = max_items, clock
        self._lock = threading.Lock()

    def get(self, key: Any) -> Any | None:
        with self._lock:
            item = self._d.get(key)
            if item is None:
                return None
            exp, val = item
            if exp < self.clock():
                del self._d[key]
                return None
            self._d.move_to_end(key)
            return val

    def set(self, key: Any, value: Any, ttl_s: float) -> None:
        if ttl_s <= 0:
            return
        with self._lock:
            self._d[key] = (self.clock() + ttl_s, value)
            self._d.move_to_end(key)
            while len(self._d) > self.max_items:
                self._d.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._d.clear()

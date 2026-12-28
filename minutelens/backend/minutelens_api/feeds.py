"""Feed freshness (contract §5) and provider health tracking.

stale: no update for > 2 × the expected interval while the market is open. The server never sets offline or demo.
Market-open checks use minutelens_api.calendar (price-feed, exchange calendar) when importable; if it is not, a
weekday 09:30–16:00 America/New_York fallback is used *only* for the staleness decision (never for /v1/calendar)."""
from __future__ import annotations

import datetime as dt
import logging
from dataclasses import dataclass
from typing import Any, Callable
from zoneinfo import ZoneInfo

from . import timeutil

log = logging.getLogger("minutelens.feeds")
ET = ZoneInfo("America/New_York")


def _calendar_module():
    try:
        from . import calendar as cal  # type: ignore[attr-defined]
        return cal
    except Exception:  # noqa: BLE001 - optional dependency (exchange_calendars) or module absent
        return None


class MarketClock:
    def __init__(self) -> None:
        self.cal = _calendar_module()

    def session_at(self, t: dt.datetime) -> str:
        if self.cal is not None and hasattr(self.cal, "session_at"):
            try:
                return str(self.cal.session_at(t))
            except Exception:  # noqa: BLE001
                pass
        e = t.astimezone(ET)
        if e.weekday() >= 5:
            return "closed"
        hm = e.hour * 60 + e.minute
        if 4 * 60 <= hm < 9 * 60 + 30:
            return "pre"
        if 9 * 60 + 30 <= hm < 16 * 60:
            return "regular"
        if 16 * 60 <= hm < 20 * 60:
            return "post"
        return "closed"

    def regular_open(self, t: dt.datetime) -> bool:
        if self.cal is not None and hasattr(self.cal, "is_regular_open"):
            try:
                return bool(self.cal.is_regular_open(t))
            except Exception:  # noqa: BLE001
                pass
        return self.session_at(t) == "regular"


@dataclass
class Health:
    last_ok_ms: int | None = None
    last_as_of_ms: int | None = None
    outage_since_ms: int | None = None
    last_error: str | None = None


class FeedTracker:
    def __init__(self) -> None:
        self.h: dict[str, Health] = {}
        self.listeners: list[Callable[[str, bool], None]] = []

    def get(self, provider: str) -> Health:
        return self.h.setdefault(provider, Health())

    def ok(self, provider: str, now_ms: int, as_of_ms: int | None = None) -> None:
        h = self.get(provider)
        was_down = h.outage_since_ms is not None
        h.last_ok_ms = now_ms
        if as_of_ms is not None:
            h.last_as_of_ms = max(as_of_ms, h.last_as_of_ms or 0)
        h.outage_since_ms, h.last_error = None, None
        if was_down:
            self._notify(provider, True)

    def fail(self, provider: str, now_ms: int, message: str) -> None:
        h = self.get(provider)
        first = h.outage_since_ms is None
        if first:
            h.outage_since_ms = now_ms
        h.last_error = message[:200]
        if first:
            self._notify(provider, False)

    def outage(self, provider: str) -> dict[str, str] | None:
        h = self.get(provider)
        if h.outage_since_ms is None:
            return None
        return {"since": timeutil.fmt_ms(timeutil.from_ms(h.outage_since_ms)),
                "message": h.last_error or "provider unavailable", "provider": provider}

    def _notify(self, provider: str, healthy: bool) -> None:
        for fn in self.listeners:
            try:
                fn(provider, healthy)
            except Exception:  # noqa: BLE001
                log.exception("status listener failed")


def feed_dict(*, provider: str, adapter_feed: Any | None, now: dt.datetime, clock: MarketClock,
              tracker: FeedTracker, expected_interval_s: float = 60.0, coverage_note: str = "") -> dict[str, Any]:
    """Build the contract §5 feed object, applying the stale rule and attaching any current outage."""
    if adapter_feed is not None:
        mode = getattr(adapter_feed, "mode", "delayed")
        as_of = getattr(adapter_feed, "as_of", None)
        received = getattr(adapter_feed, "received_at", None) or now
        delay = int(getattr(adapter_feed, "delay_seconds", 0) or 0)
        note = getattr(adapter_feed, "coverage_note", "") or coverage_note
    else:
        h = tracker.get(provider)
        mode = "realtime"
        as_of = timeutil.from_ms(h.last_as_of_ms) if h.last_as_of_ms else None
        received = timeutil.from_ms(h.last_ok_ms) if h.last_ok_ms else now
        delay = 0
        note = coverage_note
    if mode not in ("realtime", "delayed", "stale", "closed"):
        mode = "stale"                       # never pass offline/demo through from the server
    open_now = clock.regular_open(now)
    if mode in ("realtime", "delayed") and open_now:
        ref = as_of or received
        if ref is None or (now - dt.timedelta(seconds=delay) - ref).total_seconds() > 2 * expected_interval_s:
            mode = "stale"
    outage = tracker.outage(provider)
    if outage is not None and mode in ("realtime", "delayed"):
        mode = "stale"
    out: dict[str, Any] = {"provider": provider, "mode": mode, "as_of": timeutil.fmt(as_of),
                           "received_at": timeutil.fmt_ms(received), "delay_seconds": delay,
                           "coverage_note": note}
    if outage is not None:
        out["outage"] = outage
    return out

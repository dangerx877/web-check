"""UTC time helpers. Wire format is RFC 3339 UTC with Z, keeping the source precision (contract §2)."""
from __future__ import annotations

import datetime as dt

UTC = dt.timezone.utc
EPOCH = dt.datetime(1970, 1, 1, tzinfo=UTC)


def utcnow() -> dt.datetime:
    return dt.datetime.now(UTC)


def to_ms(t: dt.datetime) -> int:
    if t.tzinfo is None:
        raise ValueError("naive datetime")
    return (t - EPOCH) // dt.timedelta(milliseconds=1)


def from_ms(ms: int) -> dt.datetime:
    return EPOCH + dt.timedelta(milliseconds=ms)


def fmt(t: dt.datetime | None, precision: str | None = None) -> str | None:
    """Format as RFC 3339 UTC 'Z'. Milliseconds are kept when present (or when precision == millisecond)."""
    if t is None:
        return None
    t = t.astimezone(UTC)
    if precision == "millisecond" or (precision is None and t.microsecond):
        return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
    if precision == "minute":
        return t.replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    if precision == "day":
        return t.replace(hour=0, minute=0, second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def fmt_ms(t: dt.datetime | None) -> str | None:
    return fmt(t, "millisecond")


def parse(value: str) -> dt.datetime:
    """Parse an RFC 3339 timestamp with an explicit offset (Z or ±hh:mm). A bare date YYYY-MM-DD is UTC midnight.
    Naive timestamps are rejected."""
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("bad timestamp")
    v = value.strip()
    if len(v) == 10:
        d = dt.date.fromisoformat(v)
        return dt.datetime(d.year, d.month, d.day, tzinfo=UTC)
    if v.endswith("z"):
        v = v[:-1] + "Z"
    t = dt.datetime.fromisoformat(v)
    if t.tzinfo is None:
        raise ValueError("timestamp needs Z or offset")
    return t.astimezone(UTC)

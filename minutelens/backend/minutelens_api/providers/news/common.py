"""Time parsing and kind classification shared by the news adapters."""
from __future__ import annotations

import datetime as dt
import re
from zoneinfo import ZoneInfo

from ..base import NewsKind, Stamp

UTC = dt.timezone.utc
EASTERN = ZoneInfo("America/New_York")

_RFC3339 = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?\s*(Z|z|[+-]\d{2}:?\d{2})?)?$")


def _tz(token: str | None, naive_zone: dt.tzinfo | None) -> dt.tzinfo | None:
    if token is None:
        return naive_zone
    if token in ("Z", "z"):
        return UTC
    sign = 1 if token[0] == "+" else -1
    digits = token[1:].replace(":", "")
    return dt.timezone(sign * dt.timedelta(hours=int(digits[:2]), minutes=int(digits[2:4])))


def parse_stamp(value: object, *, naive_zone: dt.tzinfo | None = None) -> Stamp | None:
    """Parse an ISO-8601/RFC 3339 string keeping its precision.

    Date-only -> precision "day" at 00:00:00Z of that calendar date (contract §2).
    A time without an offset is interpreted in `naive_zone`; if that is None the value is rejected (we never guess).
    """
    if not isinstance(value, str):
        return None
    m = _RFC3339.match(value.strip())
    if not m:
        return None
    y, mo, d, hh, mi, ss, frac, off = m.groups()
    try:
        if hh is None:
            return Stamp(dt.datetime(int(y), int(mo), int(d), tzinfo=UTC), "day")
        tz = _tz(off, naive_zone)
        if tz is None:
            return None
        micro = 0
        if ss is None:
            precision = "minute"
        elif frac is None:
            precision = "second"
        else:
            precision = "millisecond"
            micro = int((frac + "000000")[:6])
            if len(frac) <= 3:
                micro = int(frac.ljust(3, "0")) * 1000
        local = dt.datetime(int(y), int(mo), int(d), int(hh), int(mi), int(ss or 0), micro, tzinfo=tz)
        if isinstance(tz, ZoneInfo):
            local = _resolve_wall_time(local)
        return Stamp(local.astimezone(UTC), precision)  # type: ignore[arg-type]
    except ValueError:
        return None


def _resolve_wall_time(local: dt.datetime) -> dt.datetime:
    """Wall-clock times in a DST zone: a repeated hour (fall back) takes the first (fold=0, daylight) occurrence;
    a non-existent hour (spring forward) is shifted forward by the gap, like the zoneinfo default."""
    return local.replace(fold=0)


def stamp_from_unix(seconds: object) -> Stamp | None:
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds <= 0:
        return None
    try:
        return Stamp(dt.datetime.fromtimestamp(int(seconds), UTC), "second")
    except (OverflowError, OSError, ValueError):
        return None


def to_utc(value: object) -> dt.datetime | None:
    s = parse_stamp(value)
    return s.utc if s and s.precision != "day" else None


# --- kind classification ------------------------------------------------------------------------------------------
_EARNINGS = re.compile(r"\b(earnings|quarterly results|(?:first|second|third|fourth)[- ]quarter (?:\d{4} )?(?:results|"
                       r"earnings)|q[1-4] (?:\d{4} )?(?:results|earnings|eps)|fiscal (?:\d{4} )?results|eps\b|"
                       r"beats? estimates|misses? estimates|profit warning|guidance)", re.I)
_ECON = re.compile(r"\b(cpi|consumer price index|producer price index|ppi|nonfarm payrolls?|jobs report|"
                   r"employment situation|unemployment rate|jobless claims|gdp|gross domestic product|pce|"
                   r"personal income and outlays|retail sales|fomc|federal open market committee|"
                   r"interest rates?|rate (?:cut|hike)|federal reserve|ism manufacturing|housing starts)\b", re.I)
_WORLD = re.compile(r"\b(war|invasion|ceasefire|missile|airstrikes?|election|coup|sanctions?|earthquake|hurricane|"
                    r"typhoon|tsunami|wildfire|pandemic|outbreak|summit|terror(?:ist|ism)?|protests?|refugees?|"
                    r"opec|geopolitical|tariffs?)\b", re.I)
_CORP = re.compile(r"\b(announces?|announced|launch(?:es|ed)?|to acquire|acquires?|acquisition|merger|appoints?|"
                   r"names .{0,40}(?:ceo|cfo|chief)|dividend|buyback|share repurchase|partnership|recall|"
                   r"layoffs?|ipo|spin-?off|stock split)\b", re.I)


def classify_kind(headline: str, summary: str | None = None, *, default: NewsKind = "general") -> NewsKind:
    text = headline + " " + (summary or "")[:600]
    if _EARNINGS.search(headline):
        return "earnings"
    if _ECON.search(headline):
        return "economic_release"
    if _CORP.search(headline):
        return "company_announcement"
    if _WORLD.search(headline):
        return "world_event"
    if _EARNINGS.search(text):
        return "earnings"
    return default


def clamp01(x: object) -> float | None:
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return None
    return max(0.0, min(1.0, float(x)))

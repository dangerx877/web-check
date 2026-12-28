"""US equity market calendar and session classification (contract §3).

Owned by price-feed. Session boundaries come from the `exchange_calendars` XNYS calendar (holidays, early closes),
never from guessing. Extended-hours boundaries follow the NYSE Arca / Nasdaq published schedule:

- pre:     04:00 ET → regular open
- regular: regular open → regular close (13:00 ET on early-close days)
- post:    regular close → 20:00 ET, or regular close + 4 h on early-close days (17:00 ET)
- closed:  everything else, all of a holiday and all of a weekend

All inputs and outputs are timezone-aware UTC datetimes. DST is handled by converting ET wall-clock times with
`zoneinfo` for the specific date; the XNYS calendar already returns UTC opens/closes.

The core serves `calendar_days()` at GET /v1/calendar; adapters use `session_at()` to label bars.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass
from functools import lru_cache
from typing import Literal
from zoneinfo import ZoneInfo

import exchange_calendars as xcals
import pandas as pd

ET = ZoneInfo("America/New_York")
UTC = dt.timezone.utc
CALENDAR_CODE = "XNYS"              # NYSE calendar; Nasdaq, NYSE Arca, Cboe and NYSE American share its holidays
PRE_OPEN_ET = dt.time(4, 0)
POST_CLOSE_ET = dt.time(20, 0)
EARLY_CLOSE_POST_HOURS = 4          # 13:00 early close → post session ends 17:00 ET
MAX_RANGE_DAYS = 400                # input limit for calendar_days()

DayStatus = Literal["open", "holiday", "early_close", "weekend"]
Session = Literal["pre", "regular", "post", "closed"]


@dataclass(frozen=True)
class CalendarDay:
    """One calendar day. Contract §3: {date, status, regular_open_utc, regular_close_utc, pre_open_utc,
    post_close_utc}. Weekends and holidays have None for all times."""
    date: dt.date
    status: DayStatus
    regular_open_utc: dt.datetime | None
    regular_close_utc: dt.datetime | None
    pre_open_utc: dt.datetime | None
    post_close_utc: dt.datetime | None

    def to_dict(self) -> dict:
        def iso(t: dt.datetime | None) -> str | None:
            return None if t is None else t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"date": self.date.isoformat(), "status": self.status,
                "regular_open_utc": iso(self.regular_open_utc), "regular_close_utc": iso(self.regular_close_utc),
                "pre_open_utc": iso(self.pre_open_utc), "post_close_utc": iso(self.post_close_utc)}


class CalendarRangeError(ValueError):
    """Requested date is outside what the exchange calendar knows (about 20 years back to 1 year ahead)."""


@lru_cache(maxsize=1)
def _cal() -> xcals.ExchangeCalendar:
    return xcals.get_calendar(CALENDAR_CODE)


def _check_range(d: dt.date) -> None:
    cal = _cal()
    if not (cal.first_session.date() <= d <= cal.last_session.date()):
        raise CalendarRangeError(f"{d.isoformat()} is outside the {CALENDAR_CODE} calendar range "
                                 f"{cal.first_session.date()}..{cal.last_session.date()}")


def _et(d: dt.date, t: dt.time) -> dt.datetime:
    return dt.datetime.combine(d, t, tzinfo=ET).astimezone(UTC)


def _utc(ts: pd.Timestamp) -> dt.datetime:
    return ts.to_pydatetime().astimezone(UTC)


@lru_cache(maxsize=4096)
def trading_day(d: dt.date) -> CalendarDay:
    """The calendar entry for date `d` (an exchange-local date). Saturdays and Sundays are status "weekend";
    weekday non-sessions are "holiday"."""
    _check_range(d)
    cal = _cal()
    ts = pd.Timestamp(d)
    if not cal.is_session(ts):
        return CalendarDay(d, "weekend" if d.weekday() >= 5 else "holiday", None, None, None, None)
    open_utc, close_utc = _utc(cal.session_open(ts)), _utc(cal.session_close(ts))
    regular_close_et = close_utc.astimezone(ET).time()
    early = regular_close_et < dt.time(16, 0)
    if early:
        post_close = min(close_utc + dt.timedelta(hours=EARLY_CLOSE_POST_HOURS), _et(d, POST_CLOSE_ET))
    else:
        post_close = _et(d, POST_CLOSE_ET)
    return CalendarDay(d, "early_close" if early else "open", open_utc, close_utc, _et(d, PRE_OPEN_ET), post_close)


def calendar_days(start: dt.date, end: dt.date) -> list[CalendarDay]:
    """Every calendar day in [start, end] inclusive (exchange-local dates) for GET /v1/calendar.
    Raises ValueError on an inverted or too-long range and CalendarRangeError outside the calendar's span."""
    if end < start:
        raise ValueError("end before start")
    if (end - start).days > MAX_RANGE_DAYS:
        raise ValueError(f"range longer than {MAX_RANGE_DAYS} days")
    out: list[CalendarDay] = []
    d = start
    while d <= end:
        out.append(trading_day(d))
        d += dt.timedelta(days=1)
    return out


def _require_aware(t: dt.datetime) -> dt.datetime:
    if t.tzinfo is None:
        raise ValueError("naive datetime; pass timezone-aware UTC")
    return t.astimezone(UTC)


def session_at(t: dt.datetime) -> Session:
    """Session containing instant t. A bar [start, end) is classified by session_at(start)."""
    t = _require_aware(t)
    day = trading_day(t.astimezone(ET).date())
    if day.status in ("holiday", "weekend"):
        return "closed"
    assert day.pre_open_utc and day.regular_open_utc and day.regular_close_utc and day.post_close_utc
    if day.pre_open_utc <= t < day.regular_open_utc:
        return "pre"
    if day.regular_open_utc <= t < day.regular_close_utc:
        return "regular"
    if day.regular_close_utc <= t < day.post_close_utc:
        return "post"
    return "closed"


def is_regular_open(t: dt.datetime) -> bool:
    return session_at(t) == "regular"


def session_date(t: dt.datetime) -> dt.date | None:
    """The trading date whose extended-hours window [04:00 ET, post close) contains t, else None."""
    t = _require_aware(t)
    d = t.astimezone(ET).date()
    day = trading_day(d)
    if day.status not in ("holiday", "weekend") and day.pre_open_utc <= t < day.post_close_utc:  # type: ignore[operator]
        return d
    return None


def latest_trading_date(t: dt.datetime) -> dt.date:
    """The most recent trading date whose pre-market has started at instant t (the "current" trading day for
    day-volume and change calculations; after 20:00 ET it stays that day until the next 04:00 ET)."""
    t = _require_aware(t)
    d = t.astimezone(ET).date()
    for _ in range(15):
        day = trading_day(d)
        if day.status not in ("holiday", "weekend") and day.pre_open_utc <= t:  # type: ignore[operator]
            return d
        d -= dt.timedelta(days=1)
    raise CalendarRangeError("no trading day in the previous 15 days")


def previous_trading_date(d: dt.date) -> dt.date:
    """The trading date before d (skips weekends and holidays)."""
    p = d - dt.timedelta(days=1)
    for _ in range(15):
        if trading_day(p).status not in ("holiday", "weekend"):
            return p
        p -= dt.timedelta(days=1)
    raise CalendarRangeError("no trading day in the previous 15 days")

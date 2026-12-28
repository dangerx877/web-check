"""Exchange calendar and session classification (contract §3)."""
import datetime as dt

import pytest

from minutelens_api import calendar as cal
from prices_helpers import utc


def test_dst_spring_forward_sunday_2026_03_08_is_closed_and_sessions_shift():
    assert cal.trading_day(dt.date(2026, 3, 8)).status == "weekend"   # Sunday: no session
    assert cal.session_at(utc("2026-03-08T15:00:00Z")) == "closed"
    fri, mon = cal.trading_day(dt.date(2026, 3, 6)), cal.trading_day(dt.date(2026, 3, 9))
    assert fri.regular_open_utc == utc("2026-03-06T14:30:00Z")        # EST, UTC-5
    assert mon.regular_open_utc == utc("2026-03-09T13:30:00Z")        # EDT, UTC-4
    assert mon.pre_open_utc == utc("2026-03-09T08:00:00Z")
    assert mon.post_close_utc == utc("2026-03-10T00:00:00Z")
    assert cal.session_at(utc("2026-03-09T13:29:00Z")) == "pre"
    assert cal.session_at(utc("2026-03-09T13:30:00Z")) == "regular"
    assert cal.session_at(utc("2026-03-09T19:59:59Z")) == "regular"
    assert cal.session_at(utc("2026-03-09T20:00:00Z")) == "post"
    assert cal.session_at(utc("2026-03-10T00:00:00Z")) == "closed"


def test_dst_fall_back_sunday_2026_11_01_is_closed_and_sessions_shift():
    assert cal.trading_day(dt.date(2026, 11, 1)).status == "weekend"
    assert cal.trading_day(dt.date(2026, 10, 30)).regular_open_utc == utc("2026-10-30T13:30:00Z")
    mon = cal.trading_day(dt.date(2026, 11, 2))
    assert mon.regular_open_utc == utc("2026-11-02T14:30:00Z")
    assert mon.regular_close_utc == utc("2026-11-02T21:00:00Z")
    assert mon.pre_open_utc == utc("2026-11-02T09:00:00Z")
    assert cal.session_at(utc("2026-11-02T14:29:00Z")) == "pre"
    assert cal.session_at(utc("2026-11-02T14:30:00Z")) == "regular"
    assert cal.session_at(utc("2026-11-02T08:59:00Z")) == "closed"


def test_holidays_thanksgiving_and_observed_independence_day():
    for d in (dt.date(2026, 11, 26), dt.date(2026, 7, 3), dt.date(2026, 12, 25)):
        day = cal.trading_day(d)
        assert day.status == "holiday" and day.regular_open_utc is None
    assert cal.session_at(utc("2026-11-26T15:00:00Z")) == "closed"


def test_early_close_day_after_thanksgiving():
    day = cal.trading_day(dt.date(2026, 11, 27))
    assert day.status == "early_close"
    assert day.regular_close_utc == utc("2026-11-27T18:00:00Z")       # 13:00 EST
    assert day.post_close_utc == utc("2026-11-27T22:00:00Z")          # 17:00 EST
    assert cal.session_at(utc("2026-11-27T17:59:00Z")) == "regular"
    assert cal.session_at(utc("2026-11-27T18:00:00Z")) == "post"
    assert cal.session_at(utc("2026-11-27T21:59:00Z")) == "post"
    assert cal.session_at(utc("2026-11-27T22:00:00Z")) == "closed"


def test_calendar_days_returns_every_day_including_weekends():
    days = cal.calendar_days(dt.date(2026, 11, 25), dt.date(2026, 11, 30))
    assert [d.date.isoformat() for d in days] == ["2026-11-25", "2026-11-26", "2026-11-27", "2026-11-28",
                                                  "2026-11-29", "2026-11-30"]
    assert [d.status for d in days] == ["open", "holiday", "early_close", "weekend", "weekend", "open"]
    assert days[3].to_dict() == {"date": "2026-11-28", "status": "weekend", "regular_open_utc": None,
                                 "regular_close_utc": None, "pre_open_utc": None, "post_close_utc": None}
    dst = cal.calendar_days(dt.date(2026, 3, 7), dt.date(2026, 3, 9))
    assert [d.status for d in dst] == ["weekend", "weekend", "open"]
    assert days[2].to_dict() == {"date": "2026-11-27", "status": "early_close",
                                 "regular_open_utc": "2026-11-27T14:30:00Z", "regular_close_utc": "2026-11-27T18:00:00Z",
                                 "pre_open_utc": "2026-11-27T09:00:00Z", "post_close_utc": "2026-11-27T22:00:00Z"}
    assert days[1].to_dict()["regular_open_utc"] is None


def test_calendar_input_limits():
    with pytest.raises(ValueError):
        cal.calendar_days(dt.date(2026, 2, 1), dt.date(2026, 1, 1))
    with pytest.raises(ValueError):
        cal.calendar_days(dt.date(2020, 1, 1), dt.date(2026, 1, 1))
    with pytest.raises(cal.CalendarRangeError):
        cal.trading_day(dt.date(1990, 1, 2))
    with pytest.raises(ValueError):
        cal.session_at(dt.datetime(2026, 3, 9, 14, 0))                 # naive


def test_latest_and_previous_trading_date():
    # Monday 2026-11-30 03:00 ET (before pre-market): current trading day is still Friday 11-27.
    assert cal.latest_trading_date(utc("2026-11-30T08:00:00Z")) == dt.date(2026, 11, 27)
    assert cal.latest_trading_date(utc("2026-11-30T09:00:00Z")) == dt.date(2026, 11, 30)
    assert cal.previous_trading_date(dt.date(2026, 11, 27)) == dt.date(2026, 11, 25)   # skips Thanksgiving
    assert cal.session_date(utc("2026-11-27T21:30:00Z")) == dt.date(2026, 11, 27)
    assert cal.session_date(utc("2026-11-27T23:00:00Z")) is None

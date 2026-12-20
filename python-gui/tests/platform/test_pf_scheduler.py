import datetime as dt

import pytest

from webcheck_pro.platform.scheduler import CronError, CronExpr, Scheduler

UTC = dt.timezone.utc


def T(*a):
    return dt.datetime(*a, tzinfo=UTC)


@pytest.mark.parametrize("expr,after,expected", [
    ("*/15 * * * *", T(2024, 1, 1, 10, 7), T(2024, 1, 1, 10, 15)),
    ("*/15 * * * *", T(2024, 1, 1, 10, 45), T(2024, 1, 1, 11, 0)),
    ("0 0 * * *", T(2024, 12, 31, 23, 59), T(2025, 1, 1, 0, 0)),
    ("30 2 29 2 *", T(2023, 3, 1), T(2024, 2, 29, 2, 30)),           # leap day
    ("0 9 * * mon-fri", T(2024, 6, 7, 9, 0), T(2024, 6, 10, 9, 0)),  # Fri 09:00 -> Mon
    ("0 0 1,15 * *", T(2024, 1, 2), T(2024, 1, 15)),
    ("0 0 * * 7", T(2024, 6, 3), T(2024, 6, 9)),                     # 7 == Sunday
    ("0 12 13 * fri", T(2024, 9, 1), T(2024, 9, 6, 12)),            # Vixie OR: Friday or the 13th
    ("5-10/5 1 * jan,dec *", T(2024, 2, 1), T(2024, 12, 1, 1, 5)),
    ("@hourly", T(2024, 1, 1, 0, 0, 30), T(2024, 1, 1, 1, 0)),
    ("@weekly", T(2024, 1, 1), T(2024, 1, 7)),
    ("0 0 31 * *", T(2024, 4, 1), T(2024, 5, 31)),
])
def test_cron_next(expr, after, expected):
    assert CronExpr.parse(expr).next_after(after) == expected


@pytest.mark.parametrize("bad", ["", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *",
                                 "* * * * 8", "5-1 * * * *", "*/0 * * * *", "a b c d e", "0 0 30 2 *",
                                 "@sometimes", "1,,2 * * * *"])
def test_cron_invalid(bad):
    with pytest.raises(CronError):
        CronExpr.parse(bad)


def test_cron_timezone_and_dst():
    pytest.importorskip("zoneinfo")
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo("Europe/Berlin")
    except Exception:
        pytest.skip("tz database not available")
    c = CronExpr.parse("30 2 * * *")
    # 2024-03-31 02:30 does not exist in Berlin (DST gap) -> shifted, but still the next day handled
    nxt = c.next_after(T(2024, 3, 30, 12), tz)
    assert nxt > T(2024, 3, 30, 12) and nxt.tzinfo == UTC
    assert c.next_after(T(2024, 6, 1, 12), tz) == T(2024, 6, 2, 0, 30)   # CEST = UTC+2
    assert c.matches(T(2024, 6, 2, 0, 30), tz)


def test_cron_iter_between():
    c = CronExpr.parse("0 * * * *")
    assert len(list(c.iter_between(T(2024, 1, 1, 0, 0), T(2024, 1, 1, 5, 0)))) == 5


def _clear(s):
    for sch in s.list():            # drop the platform's built-in schedules
        s.remove(sch.name)


def test_schedule_fires_and_missed_policies(platform):
    s = platform.scheduler
    _clear(s)
    s.misfire_grace = 60
    base = T(2030, 1, 1, 0, 0)
    s.add("every-hour", "demo.tick", {"a": 1}, cron="0 * * * *", missed="run_once", now=base)
    s.add("skipper", "demo.tick", cron="0 * * * *", missed="skip", now=base)
    s.add("catchup", "demo.tick", cron="0 * * * *", missed="run_all", now=base)
    s.add("interval", "demo.tick", interval=600, now=base)
    assert s.get("every-hour").next_run_at == T(2030, 1, 1, 1, 0)
    early = s.tick(T(2030, 1, 1, 0, 30))                              # only the 10-minute interval is due
    assert [platform.jobs.get(j).created_by for j in early] == ["schedule:interval"]
    fired = s.tick(T(2030, 1, 1, 1, 0, 20))                          # on time: all fire once (+ interval x?)
    kinds = [platform.jobs.get(j).created_by for j in fired]
    assert kinds.count("schedule:every-hour") == 1 and kinds.count("schedule:skipper") == 1
    assert kinds.count("schedule:catchup") == 1
    assert any(platform.jobs.get(j).payload == {"a": 1} for j in fired)
    # machine off for 5 hours
    fired = s.tick(T(2030, 1, 1, 6, 30))
    by = [platform.jobs.get(j).created_by for j in fired]
    assert by.count("schedule:every-hour") == 1
    assert by.count("schedule:skipper") == 0
    assert by.count("schedule:catchup") == 5                         # 02:00 .. 06:00
    assert s.get("every-hour").next_run_at == T(2030, 1, 1, 7, 0)
    assert s.get("interval").next_run_at > T(2030, 1, 1, 6, 30)
    assert (s.get("interval").next_run_at - T(2030, 1, 1, 0, 0)).total_seconds() % 600 == 0


def test_ensure_does_not_override_and_enable(platform):
    s = platform.scheduler
    s.add("x", "demo.a", cron="0 3 * * *")
    s.set_enabled("x", False)
    s.ensure("x", "demo.b", cron="0 4 * * *")
    sch = s.get("x")
    assert sch.kind == "demo.a" and sch.enabled is False
    assert all(platform.jobs.get(j).kind != "demo.a" for j in s.tick(T(2099, 1, 2)))
    jid = s.run_now("x")
    assert platform.jobs.get(jid).kind == "demo.a"
    assert s.remove("x") and s.get("x") is None
    with pytest.raises(ValueError):
        s.add("bad", "k", cron="* * * * *", interval=5)
    with pytest.raises(ValueError):
        s.add("bad", "k")


def test_leader_election(platform):
    a = Scheduler(platform.db, platform.jobs, leader_ttl=30, node_id="node-a")
    b = Scheduler(platform.db, platform.jobs, leader_ttl=30, node_id="node-b")
    now = T(2030, 1, 1)
    assert a.try_acquire_leadership(now) is True
    assert b.try_acquire_leadership(now) is False
    assert a.try_acquire_leadership(now + dt.timedelta(seconds=10)) is True     # renew
    assert b.try_acquire_leadership(now + dt.timedelta(seconds=20)) is False
    assert b.try_acquire_leadership(now + dt.timedelta(seconds=41)) is True     # a's lease expired
    assert a.try_acquire_leadership(now + dt.timedelta(seconds=42)) is False
    b.release_leadership()
    assert a.try_acquire_leadership(now + dt.timedelta(seconds=43)) is True


def test_only_leader_fires(platform):
    a = Scheduler(platform.db, platform.jobs, node_id="a", leader_ttl=60)
    b = Scheduler(platform.db, platform.jobs, node_id="b", leader_ttl=60)
    base = T(2031, 1, 1)
    _clear(a)
    a.add("job", "demo.x", cron="* * * * *", now=base)
    t = base + dt.timedelta(minutes=1, seconds=5)
    fired_a = a.tick(t)
    fired_b = b.tick(t)
    assert len(fired_a) == 1 and fired_b == []

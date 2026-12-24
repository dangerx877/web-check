"""Persistent job scheduler with cluster-wide single-leader election (``platform.scheduler``).

Schedules are rows in ``schedules`` (cron expression *or* fixed interval) that enqueue jobs into the
:class:`~.jobs.JobQueue`. Any number of processes may run a scheduler loop; a lease row in
``scheduler_leader`` makes sure only one of them fires schedules at a time (the lease expires if the
leader dies, and another node takes over).

Domains register default schedules idempotently once the database is ready::

    platform.on_ready(lambda p: p.scheduler.ensure(
        "vulnintel.kev-sync", "vulnintel.sync_kev", cron="17 */6 * * *", missed="run_once"))

Missed-run policy (when a fire time passed by more than ``misfire_grace`` – e.g. the machine was off):
``skip`` (wait for the next regular time), ``run_once`` (fire once now; default), ``run_all``
(fire every missed occurrence, capped at 100).

:class:`CronExpr` implements standard 5-field cron syntax (``min hour dom month dow``) with lists,
ranges, steps, month/day names, ``@hourly/@daily/@weekly/@monthly/@yearly`` and Vixie-cron day
semantics (if both day-of-month and day-of-week are restricted, either may match).
"""

from __future__ import annotations

import datetime as _dt
import logging
import math
import threading
from dataclasses import dataclass
from typing import Any, Iterable

from sqlalchemy import Boolean, Float, Integer, String, Text, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, BigIntPK, Database, JSONType, UTCDateTime, utcnow
from .jobs import JobQueue
from .worker import default_worker_id

log = logging.getLogger(__name__)
UTC = _dt.timezone.utc


class CronError(ValueError):
    pass


# ================================================================== cron ==
_MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct",
                                       "nov", "dec"], 1)}
_DAYS = {d: i for i, d in enumerate(["sun", "mon", "tue", "wed", "thu", "fri", "sat"])}
_ALIASES = {"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *",
            "@weekly": "0 0 * * 0", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *"}
_FIELDS = [("minute", 0, 59, None), ("hour", 0, 23, None), ("day of month", 1, 31, None),
           ("month", 1, 12, _MONTHS), ("day of week", 0, 7, _DAYS)]


def _parse_value(tok: str, names: dict | None, fname: str) -> int:
    t = tok.strip().lower()
    if names and t in names:
        return names[t]
    if not t.isdigit():
        raise CronError(f"invalid {fname} value {tok!r}")
    return int(t)


def _parse_field(text: str, fname: str, lo: int, hi: int, names: dict | None) -> set[int]:
    out: set[int] = set()
    if not text:
        raise CronError(f"empty {fname} field")
    for item in text.split(","):
        if not item:
            raise CronError(f"empty list item in {fname} field")
        rng, _, step_s = item.partition("/")
        if _ and not step_s.isdigit():
            raise CronError(f"invalid step in {fname} field: {item!r}")
        step = int(step_s) if step_s else 1
        if step < 1:
            raise CronError(f"step must be >= 1 in {fname} field")
        if rng == "*":
            a, b = lo, hi
        elif "-" in rng:
            a_s, b_s = rng.split("-", 1)
            a, b = _parse_value(a_s, names, fname), _parse_value(b_s, names, fname)
            if a > b:
                raise CronError(f"range start after end in {fname} field: {item!r}")
        else:
            a = _parse_value(rng, names, fname)
            b = hi if step_s else a
        if not (lo <= a <= hi and lo <= b <= hi):
            raise CronError(f"{fname} value out of range {lo}-{hi}: {item!r}")
        out.update(range(a, b + 1, step))
    return out


@dataclass(frozen=True)
class CronExpr:
    expr: str
    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]     # 0 = Sunday
    dom_star: bool
    dow_star: bool
    #: minute or hour field starts with ``*``: such "frequent" jobs keep running through the repeated
    #: hour when DST ends (as in cronie/Vixie cron); fixed-time jobs fire only once that night.
    wildcard_time: bool = False

    @classmethod
    def parse(cls, expr: str) -> "CronExpr":
        if not isinstance(expr, str) or not expr.strip():
            raise CronError("empty cron expression")
        src = expr.strip()
        text = _ALIASES.get(src.lower(), src)
        if text.startswith("@"):
            raise CronError(f"unknown cron alias {src!r}")
        parts = text.split()
        if len(parts) != 5:
            raise CronError(f"cron expression needs 5 fields (minute hour day month weekday), got {len(parts)}")
        sets = [_parse_field(p, n, lo, hi, names) for p, (n, lo, hi, names) in zip(parts, _FIELDS)]
        dow = {d % 7 for d in sets[4]}
        c = cls(src, frozenset(sets[0]), frozenset(sets[1]), frozenset(sets[2]), frozenset(sets[3]),
                frozenset(dow), parts[2].startswith("*"), parts[4].startswith("*"),
                parts[0].startswith("*") or parts[1].startswith("*"))
        if c.next_after(_dt.datetime(2000, 1, 1, tzinfo=UTC), limit_years=8) is None:
            raise CronError(f"cron expression {src!r} never matches")
        return c

    def _day_ok(self, d: _dt.date) -> bool:
        dom_ok = d.day in self.days
        dow_ok = (d.isoweekday() % 7) in self.weekdays
        if self.dom_star and self.dow_star:
            return True
        if self.dom_star:
            return dow_ok
        if self.dow_star:
            return dom_ok
        return dom_ok or dow_ok

    def matches(self, when: _dt.datetime, tz: _dt.tzinfo = UTC) -> bool:
        w = when.astimezone(tz) if when.tzinfo else when
        return (w.minute in self.minutes and w.hour in self.hours and w.month in self.months
                and self._day_ok(w.date()))

    def next_after(self, after: _dt.datetime, tz: _dt.tzinfo = UTC, *, limit_years: int = 5) -> _dt.datetime | None:
        """First matching time strictly after ``after`` (aware; returned in UTC). ``None`` if no match
        within ``limit_years``. Wall-clock times are evaluated in ``tz``.

        DST: a wall time inside the spring-forward gap fires at the same offset after the gap (02:30 ->
        03:30); a time that occurs twice when DST ends fires once (first occurrence) for fixed-time
        jobs, while jobs with ``*`` in the minute or hour field also fire in the repeated hour."""
        if after.tzinfo is None:
            after = after.replace(tzinfo=UTC)
        aware_local = after.astimezone(tz)
        local = aware_local.replace(tzinfo=None, second=0, microsecond=0) + _dt.timedelta(minutes=1)
        if self.wildcard_time and tz is not UTC:
            # inside the first pass of a repeated hour, the second pass of earlier wall times is still
            # in the future: restart the wall-clock walk one DST shift earlier (at most ~60 extra steps)
            shift = _ambiguous_shift(aware_local.replace(tzinfo=None), tz)
            if shift and aware_local.fold == 0:
                local -= shift
        end = local + _dt.timedelta(days=366 * limit_years)
        mins, hours = sorted(self.minutes), sorted(self.hours)
        best: _dt.datetime | None = None      # second occurrence of a repeated wall time (fall back)
        while local < end:
            if best is not None and local.replace(tzinfo=tz).astimezone(UTC) >= best:
                return best
            if local.month not in self.months:
                y, m = (local.year + 1, 1) if local.month == 12 else (local.year, local.month + 1)
                local = _dt.datetime(y, m, 1)
                continue
            if not self._day_ok(local.date()):
                local = _dt.datetime(local.year, local.month, local.day) + _dt.timedelta(days=1)
                continue
            if local.hour not in self.hours:
                nh = next((h for h in hours if h > local.hour), None)
                if nh is None:
                    local = _dt.datetime(local.year, local.month, local.day) + _dt.timedelta(days=1)
                else:
                    local = local.replace(hour=nh, minute=0)
                continue
            if local.minute not in self.minutes:
                nm = next((m for m in mins if m > local.minute), None)
                if nm is None:
                    local = local.replace(minute=0) + _dt.timedelta(hours=1)
                else:
                    local = local.replace(minute=nm)
                continue
            result = local.replace(tzinfo=tz).astimezone(UTC)
            if result > after:
                return min(result, best) if best is not None else result
            if self.wildcard_time and best is None:
                second = local.replace(tzinfo=tz, fold=1).astimezone(UTC)
                if second != result and second > after:     # repeated hour: second occurrence
                    best = second
            local += _dt.timedelta(minutes=1)
        return best

    def iter_between(self, start: _dt.datetime, end: _dt.datetime, tz: _dt.tzinfo = UTC,
                     limit: int = 1000) -> Iterable[_dt.datetime]:
        """Fire times t with start < t <= end."""
        t = start
        for _ in range(limit):
            t = self.next_after(t, tz)
            if t is None or t > end:
                return
            yield t


def _ambiguous_shift(wall: _dt.datetime, tz: _dt.tzinfo) -> _dt.timedelta | None:
    """DST shift if the naive wall time ``wall`` occurs twice in ``tz`` (fall back), else None."""
    a = wall.replace(tzinfo=tz, fold=0).utcoffset()
    b = wall.replace(tzinfo=tz, fold=1).utcoffset()
    if a is None or b is None or a <= b:
        return None
    return a - b


def get_timezone(name: str | None) -> _dt.tzinfo:
    if not name or name.upper() == "UTC":
        return UTC
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception as e:  # ZoneInfoNotFoundError (e.g. Windows without the tzdata package)
        raise CronError(f"unknown time zone {name!r} ({e}); on Windows install 'tzdata' or use UTC") from None


# ================================================================ models ==
class Schedule(Base):
    __tablename__ = "schedules"

    id: Mapped[int] = mapped_column(BigIntPK, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    kind: Mapped[str] = mapped_column(String(100), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    cron: Mapped[str | None] = mapped_column(String(200), nullable=True)
    interval_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    missed_policy: Mapped[str] = mapped_column(String(16), nullable=False, default="run_once")
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int | None] = mapped_column(Integer, nullable=True)
    next_run_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_run_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_job_id: Mapped[int | None] = mapped_column(BigIntPK, nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(200), nullable=False, default="system")
    created_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow, onupdate=utcnow)


class SchedulerLeader(Base):
    __tablename__ = "scheduler_leader"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    holder: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    expires_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False)
    acquired_at: Mapped[_dt.datetime | None] = mapped_column(UTCDateTime(), nullable=True)


MISSED_POLICIES = ("skip", "run_once", "run_all")
RUN_ALL_CAP = 100


# ============================================================= scheduler ==
class Scheduler:
    def __init__(self, db: Database, jobs: JobQueue, *, tick_interval: float = 15.0, leader_ttl: float = 60.0,
                 misfire_grace: float = 300.0, default_timezone: str = "UTC", node_id: str | None = None,
                 audit: Any = None):
        self.db = db
        self.jobs = jobs
        self.tick_interval = tick_interval
        self.leader_ttl = leader_ttl
        self.misfire_grace = misfire_grace
        self.default_timezone = default_timezone
        self.node_id = node_id or default_worker_id()
        self._audit = audit
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.is_leader = False

    # ------------------------------------------------------- definitions --
    def _validate(self, cron: str | None, interval: float | None, tz: str, missed: str) -> None:
        if bool(cron) == bool(interval):
            raise ValueError("give exactly one of cron= or interval=")
        if cron:
            CronExpr.parse(cron)
        if interval is not None and interval < 1:
            raise ValueError("interval must be >= 1 second")
        get_timezone(tz)
        if missed not in MISSED_POLICIES:
            raise ValueError(f"missed must be one of {MISSED_POLICIES}")

    def compute_next(self, s: Schedule, after: _dt.datetime) -> _dt.datetime | None:
        if s.cron:
            return CronExpr.parse(s.cron).next_after(after, get_timezone(s.timezone))
        assert s.interval_seconds
        anchor = s.next_run_at
        if anchor is None or anchor > after + _dt.timedelta(seconds=s.interval_seconds):
            return after + _dt.timedelta(seconds=s.interval_seconds)
        k = max(1, math.floor((after - anchor).total_seconds() / s.interval_seconds) + 1)
        return anchor + _dt.timedelta(seconds=k * s.interval_seconds)

    def add(self, name: str, kind: str, payload: dict | None = None, *, cron: str | None = None,
            interval: float | None = None, timezone: str | None = None, missed: str = "run_once",
            enabled: bool = True, priority: int = 0, max_attempts: int | None = None, description: str = "",
            created_by: str = "system", now: _dt.datetime | None = None) -> Schedule:
        """Create or replace the schedule ``name``."""
        tz = timezone or self.default_timezone
        self._validate(cron, interval, tz, missed)
        now = now or utcnow()
        with self.db.session_scope() as s:
            sch = s.execute(select(Schedule).where(Schedule.name == name)).scalar_one_or_none()
            if sch is None:
                sch = Schedule(name=name, created_by=created_by)
                s.add(sch)
            sch.kind, sch.payload, sch.cron, sch.interval_seconds = kind, payload or {}, cron, interval
            sch.timezone, sch.missed_policy, sch.enabled, sch.priority = tz, missed, enabled, priority
            sch.max_attempts, sch.description = max_attempts, description
            sch.next_run_at = None
            sch.next_run_at = self.compute_next(sch, now)
            s.flush()
        if self._audit:
            self._audit(created_by, "schedule.save", "schedule", name, {"kind": kind, "cron": cron, "interval": interval})
        return sch

    def ensure(self, name: str, kind: str, payload: dict | None = None, **kw: Any) -> Schedule:
        """Create the schedule if it does not exist; never overwrite user changes."""
        existing = self.get(name)
        return existing if existing is not None else self.add(name, kind, payload, **kw)

    def get(self, name: str) -> Schedule | None:
        with self.db.session_scope(readonly=True) as s:
            return s.execute(select(Schedule).where(Schedule.name == name)).scalar_one_or_none()

    def list(self) -> list[Schedule]:
        with self.db.session_scope(readonly=True) as s:
            return list(s.execute(select(Schedule).order_by(Schedule.name)).scalars().all())

    def set_enabled(self, name: str, enabled: bool, *, actor: str = "system") -> bool:
        with self.db.session_scope() as s:
            sch = s.execute(select(Schedule).where(Schedule.name == name)).scalar_one_or_none()
            if sch is None:
                return False
            sch.enabled = enabled
            if enabled:
                sch.next_run_at = self.compute_next(sch, utcnow())
        if self._audit:
            self._audit(actor, "schedule.enable" if enabled else "schedule.disable", "schedule", name, {})
        return True

    def remove(self, name: str, *, actor: str = "system") -> bool:
        with self.db.session_scope() as s:
            sch = s.execute(select(Schedule).where(Schedule.name == name)).scalar_one_or_none()
            if sch is None:
                return False
            s.delete(sch)
        if self._audit:
            self._audit(actor, "schedule.remove", "schedule", name, {})
        return True

    def run_now(self, name: str, *, actor: str = "system") -> int:
        sch = self.get(name)
        if sch is None:
            raise KeyError(name)
        return self.jobs.enqueue(sch.kind, sch.payload, priority=sch.priority, max_attempts=sch.max_attempts,
                                 created_by=f"schedule:{name} ({actor})")

    # ------------------------------------------------------- leadership --
    def try_acquire_leadership(self, now: _dt.datetime | None = None) -> bool:
        now = now or utcnow()
        exp = now + _dt.timedelta(seconds=self.leader_ttl)
        with self.db.session_scope() as s:
            n = s.execute(update(SchedulerLeader).where(
                SchedulerLeader.id == 1,
                (SchedulerLeader.holder == self.node_id) | (SchedulerLeader.expires_at < now))
                .values(holder=self.node_id, expires_at=exp)).rowcount
            if n == 0 and s.get(SchedulerLeader, 1) is None:
                try:
                    with s.begin_nested():
                        s.add(SchedulerLeader(id=1, holder=self.node_id, expires_at=exp, acquired_at=now))
                    n = 1
                except IntegrityError:
                    n = 0
        was = self.is_leader
        self.is_leader = n == 1
        if self.is_leader and not was:
            log.info("scheduler %s became leader", self.node_id)
        return self.is_leader

    def release_leadership(self) -> None:
        with self.db.session_scope() as s:
            s.execute(update(SchedulerLeader).where(SchedulerLeader.id == 1, SchedulerLeader.holder == self.node_id)
                      .values(expires_at=_dt.datetime(1970, 1, 1, tzinfo=UTC)))
        self.is_leader = False

    def leader(self) -> tuple[str, _dt.datetime] | None:
        with self.db.session_scope(readonly=True) as s:
            row = s.get(SchedulerLeader, 1)
            return (row.holder, row.expires_at) if row else None

    # ------------------------------------------------------------- tick --
    def tick(self, now: _dt.datetime | None = None) -> list[int]:
        """Fire due schedules (only when this node holds the lease). Returns enqueued job ids."""
        now = now or utcnow()
        if not self.try_acquire_leadership(now):
            return []
        fired: list[int] = []
        with self.db.session_scope(readonly=True) as s:
            due = list(s.execute(select(Schedule).where(Schedule.enabled.is_(True), Schedule.next_run_at.isnot(None),
                                                        Schedule.next_run_at <= now)).scalars().all())
        for sch in due:
            try:
                fired.extend(self._fire(sch, now))
            except Exception:  # noqa: BLE001 - one broken schedule must not stop the others
                log.exception("schedule %s failed to fire", sch.name)
        return fired

    def _fire(self, sch: Schedule, now: _dt.datetime) -> list[int]:
        old_next = sch.next_run_at
        assert old_next is not None
        late = (now - old_next).total_seconds()
        if late <= self.misfire_grace:
            times = [old_next]
        elif sch.missed_policy == "skip":
            times = []
        elif sch.missed_policy == "run_once":
            times = [old_next]
        else:
            times = [old_next]
            if sch.cron:
                times += list(CronExpr.parse(sch.cron).iter_between(old_next, now, get_timezone(sch.timezone),
                                                                    limit=RUN_ALL_CAP - 1))
            else:
                t = old_next
                while len(times) < RUN_ALL_CAP:
                    t = t + _dt.timedelta(seconds=sch.interval_seconds or 0)
                    if t > now:
                        break
                    times.append(t)
        new_next = self.compute_next(sch, now)
        ids: list[int] = []
        with self.db.session_scope() as s:
            n = s.execute(update(Schedule).where(Schedule.id == sch.id, Schedule.next_run_at == old_next)
                          .values(next_run_at=new_next)).rowcount
            if n != 1:
                return []          # another node fired it
            for t in times:
                ids.append(self.jobs.enqueue(
                    sch.kind, sch.payload, priority=sch.priority, max_attempts=sch.max_attempts,
                    created_by=f"schedule:{sch.name}", dedupe_key=f"schedule:{sch.name}:{t.isoformat()}", session=s))
            if ids:
                s.execute(update(Schedule).where(Schedule.id == sch.id).values(last_run_at=now, last_job_id=ids[-1]))
        if ids:
            self.jobs.wakeup.set()
        if times == [] and late > self.misfire_grace:
            log.info("schedule %s: skipped missed run(s) since %s", sch.name, old_next)
        return ids

    # ------------------------------------------------------------- loop --
    def start(self) -> "Scheduler":
        if self._thread:
            return self
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="wcp-scheduler", daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
            self._thread = None
        try:
            self.release_leadership()
        except Exception:  # noqa: BLE001
            pass

    def run_forever(self) -> None:
        import signal
        if threading.current_thread() is threading.main_thread():
            for sig in ("SIGTERM", "SIGBREAK"):   # SIGBREAK: Ctrl+Break on Windows
                if hasattr(signal, sig):
                    try:
                        signal.signal(getattr(signal, sig), lambda *_a: self._stop.set())
                    except (ValueError, OSError):
                        pass
        try:
            self._loop()
        except KeyboardInterrupt:
            pass
        finally:
            self.release_leadership()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                log.exception("scheduler tick failed")
            self._stop.wait(self.tick_interval)

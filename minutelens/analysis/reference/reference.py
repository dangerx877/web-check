"""Independent reference implementation of MinuteLens analysis (CONTRACT.md §9, §10 + reference/SPEC.md).

Standard library only. Works on integer epoch milliseconds internally so boundary arithmetic is exact.
Written from the contract text and SPEC.md, not from the Kotlin sources.
"""
from __future__ import annotations

import math
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

NY = ZoneInfo("America/New_York")
MIN = 60_000  # one minute in ms
HORIZONS = (1, 5, 15, 30, 60)


# ---------- time helpers ----------

def parse_ts(s: str) -> int:
    """RFC 3339 UTC 'Z' string -> epoch milliseconds."""
    assert s.endswith("Z"), s
    body = s[:-1]
    if "." in body:
        main, frac = body.split(".")
        frac_ms = int((frac + "000")[:3])
    else:
        main, frac_ms = body, 0
    dt = datetime.strptime(main, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    return int(dt.timestamp()) * 1000 + frac_ms


def fmt_ts(ms: int) -> str:
    sec, rem = divmod(ms, 1000)
    base = datetime.fromtimestamp(sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{rem:03d}Z" if rem else base + "Z"


def ny_date(ms: int) -> str:
    return datetime.fromtimestamp(ms // 1000, tz=timezone.utc).astimezone(NY).date().isoformat()


def floor_min(ms: int) -> int:
    return (ms // MIN) * MIN


def ceil_min(ms: int) -> int:
    return -((-ms) // MIN) * MIN


def pct(a: float, b: float) -> float:
    return 100.0 * (b / a - 1.0)


# ---------- data ----------

class Bars:
    """Retained bars keyed by start (ms). Highest revision; tie: non-partial beats partial; tie: later wins."""

    def __init__(self, raw):
        self.by_start = {}
        for b in raw:
            start = parse_ts(b["start"])
            rec = {
                "start": start,
                "close": float(b["close"]),
                "volume": int(b.get("volume", 0)),
                "session": b["session"],
                "status": b["status"],
                "revision": int(b.get("revision", 0)),
            }
            old = self.by_start.get(start)
            if old is None:
                self.by_start[start] = rec
                continue
            if rec["revision"] > old["revision"]:
                self.by_start[start] = rec
            elif rec["revision"] == old["revision"]:
                new_ok = rec["status"] != "partial"
                old_ok = old["status"] != "partial"
                if new_ok or not old_ok:
                    self.by_start[start] = rec

    def close_state(self, boundary: int):
        bar = self.by_start.get(boundary - MIN)
        if bar is None:
            return "missing", None
        if bar["status"] == "partial":
            return "partial", None
        return "final", bar["close"]


class Calendar:
    def __init__(self, days):
        self.days = {}
        for d in days or []:
            self.days[d["date"]] = {
                "status": d["status"],
                "pre": parse_ts(d["pre_open_utc"]) if d.get("pre_open_utc") else None,
                "open": parse_ts(d["regular_open_utc"]) if d.get("regular_open_utc") else None,
                "close": parse_ts(d["regular_close_utc"]) if d.get("regular_close_utc") else None,
                "post": parse_ts(d["post_close_utc"]) if d.get("post_close_utc") else None,
            }

    def session(self, m: int):
        d = self.days.get(ny_date(m))
        if d is None:
            return None
        if d["status"] == "holiday":
            return "closed"
        if d["open"] is None or d["close"] is None:
            return None
        if d["open"] <= m < d["close"]:
            return "regular"
        if d["pre"] is not None and d["pre"] <= m < d["open"]:
            return "pre"
        if d["post"] is not None and d["close"] <= m < d["post"]:
            return "post"
        return "closed"


def minute_session(bars: Bars, cal: Calendar | None, m: int):
    bar = bars.by_start.get(m)
    if bar is not None:
        return bar["session"]
    if cal is not None:
        return cal.session(m)
    return None


def crossing(bars: Bars, cal, a: int, b: int):
    if ny_date(a - MIN) != ny_date(b - MIN):
        return "overnight"
    s0 = minute_session(bars, cal, a - MIN)
    if s0 == "closed":
        return "overnight"
    found = None
    m = a
    while m < b:
        s = minute_session(bars, cal, m)
        if s == "closed":
            return "overnight"
        if s is not None and s0 is not None and s != s0:
            found = "intraday"
        m += MIN
    return found


def interval(bars: Bars, cal, a: int, b: int, now: int) -> dict:
    sa, ca = bars.close_state(a)
    sb, cb = bars.close_state(b)
    inside = 0
    for m in range(a, b - MIN, MIN):
        if m not in bars.by_start and m + MIN <= now:
            inside += 1
    out = {"status": None, "return_pct": None, "crossing": None, "cross_return_pct": None, "missing_inside": inside}
    if now < b:
        out["status"] = "pending"
        return out
    c = crossing(bars, cal, a, b)
    if c is not None:
        out["status"] = "crosses_session"
        out["crossing"] = c
        if ca is not None and cb is not None:
            out["cross_return_pct"] = pct(ca, cb)
        return out
    if sa == "partial" or sb == "partial":
        out["status"] = "pending"
    elif ca is None or cb is None:
        out["status"] = "unavailable"
    else:
        out["status"] = "ok"
        out["return_pct"] = pct(ca, cb)
    return out


# ---------- event window ----------

def table_row(bars: Bars, bar_start: int, base, now: int, mixed_start):
    bar = bars.by_start.get(bar_start)
    end = bar_start + MIN
    if bar is None:
        status = "future" if now < end else "gap"
    elif bar["status"] == "partial":
        status = "partial"
    else:
        status = "ok"
    close = bar["close"] if status == "ok" else None
    return {
        "bar_start": fmt_ts(bar_start),
        "status": status,
        "close": close,
        "pct": pct(base, close) if (close is not None and base is not None) else None,
        "volume": bar["volume"] if status == "ok" else None,
        "mixed": mixed_start is not None and mixed_start == bar_start,
    }


def event_window(bars: Bars, t_str: str, precision: str, now_str: str, bench: Bars | None = None,
                 cal: Calendar | None = None, horizons=HORIZONS) -> dict:
    if precision == "day":
        return {"imprecise": True}
    now = parse_ts(now_str)
    t = parse_ts(t_str)
    within = precision == "minute"
    f = floor_min(t)
    if within:
        # "somewhere in [T, T+1m)": that minute is mixed, baseline at its end
        t = f
        on_boundary = False
        B = f + MIN
    else:
        on_boundary = f == t
        B = t if on_boundary else ceil_min(t)
    res = {"imprecise": False, "imprecise_within_minute": within, "on_boundary": on_boundary,
           "baseline_boundary": fmt_ts(B)}
    if on_boundary:
        res["mixed"] = None
    else:
        res["mixed"] = interval(bars, cal, f, B, now)
        res["mixed_bench"] = interval(bench, cal, f, B, now) if bench is not None else None
    st, base = bars.close_state(B)
    if now < B or st == "partial":
        res["baseline_status"] = "pending"
    elif st == "missing":
        res["baseline_status"] = "unavailable"
    else:
        res["baseline_status"] = "ok"
    res["base_close"] = base
    wins = {}
    for k in horizons:
        end = B + k * MIN
        w = interval(bars, cal, B, end, now)
        if bench is not None:
            bw = interval(bench, cal, B, end, now)
            w["bench_status"] = bw["status"]
            w["bench_return_pct"] = bw["return_pct"]
            w["excess"] = (w["return_pct"] - bw["return_pct"]
                           if w["return_pct"] is not None and bw["return_pct"] is not None else None)
        wins[str(k)] = w
    res["windows"] = wins
    pre_start = f - 30 * MIN
    res["pre_trend"] = interval(bars, cal, pre_start, f, now)
    res["pre_rows"] = [table_row(bars, pre_start + i * MIN, base, now, None) for i in range(30)]
    mixed_start = None if on_boundary else f
    rows = []
    for off in range(-30, 61):
        r = table_row(bars, B + off * MIN - MIN, base, now, mixed_start)
        r["offset"] = off
        rows.append(r)
    res["table"] = rows
    return res


def story_event(bars: Bars, story: dict, reference: str, now_str: str, bench=None, cal=None) -> dict:
    """Publication view: published_at with its own precision. Receipt view: first_received_at (ms, always precise)."""
    if reference == "publication":
        return event_window(bars, story["published_at"]["utc"], story["published_at"]["precision"], now_str, bench, cal)
    return event_window(bars, story["first_received_at"], "millisecond", now_str, bench, cal)


# ---------- news ----------

def cluster_times(stories, min_rel: float, drop_day: bool, as_of=None):
    times = {}
    for s in stories:
        rec = parse_ts(s["first_received_at"])
        if as_of is not None and rec > as_of:
            continue
        if float(s.get("relevance", 1.0)) < min_rel:
            continue
        if drop_day and s["published_at"]["precision"] == "day":
            continue
        cid = s["cluster_id"]
        if cid not in times or rec < times[cid]:
            times[cid] = rec
    return times


def live_counts(stories, from_str, to_str, as_of_str, min_rel=0.0):
    as_of = parse_ts(as_of_str)
    lo, hi = parse_ts(from_str), parse_ts(to_str)
    per_min = {}
    for t in cluster_times(stories, min_rel, drop_day=False, as_of=as_of).values():
        m = floor_min(t)
        per_min[m] = per_min.get(m, 0) + 1
    out = []
    m = floor_min(lo)
    while m < hi and m <= as_of:
        out.append({"start": fmt_ts(m), "count": per_min.get(m, 0), "complete": as_of >= m + MIN})
        m += MIN
    return out


# ---------- correlation ----------

def pearson(xs, ys):
    """Two-pass Pearson r. Returns (r, constant_x, constant_y)."""
    n = len(xs)
    if n == 0:
        return None, True, True
    cx = all(x == xs[0] for x in xs)
    cy = all(y == ys[0] for y in ys)
    if n < 2 or cx or cy:
        return None, cx, cy
    mx = sum(xs) / n
    my = sum(ys) / n
    sxy = sxx = syy = 0.0
    for x, y in zip(xs, ys):
        dx, dy = x - mx, y - my
        sxy += dx * dy
        sxx += dx * dx
        syy += dy * dy
    if sxx == 0.0 or syy == 0.0:
        return None, sxx == 0.0, syy == 0.0
    r = sxy / (math.sqrt(sxx) * math.sqrt(syy))
    return max(-1.0, min(1.0, r)), False, False


def covered(intervals, m: int) -> bool:
    return any(lo <= m and m + MIN <= hi for lo, hi in intervals)


def correlation(bars: Bars, stories, coverage, range_from, range_to, horizons=(1, 5, 15), min_rel=0.0,
                min_pairs=30, min_news=5, cal: Calendar | None = None) -> dict:
    cov = [(parse_ts(c["start"]), parse_ts(c["end"])) for c in coverage]
    counts = {}
    for t in cluster_times(stories, min_rel, drop_day=True).values():
        m = floor_min(t)
        counts[m] = counts.get(m, 0) + 1
    lo, hi = parse_ts(range_from), parse_ts(range_to)
    minutes = []
    m = ceil_min(lo)
    while m < hi:
        if minute_session(bars, cal, m) == "regular":
            minutes.append(m)
        m += MIN
    n_cov = sum(1 for m in minutes if covered(cov, m))
    out = {
        "regular_minutes": len(minutes),
        "covered_minutes": n_cov,
        "coverage_pct": (100.0 * n_cov / len(minutes)) if minutes else None,
        "horizons": {},
    }
    for h in horizons:
        xs, ys = [], []
        nc = sc = mp = 0
        for m in minutes:
            if not covered(cov, m):
                nc += 1
                continue
            a = m + MIN
            b = a + h * MIN
            if crossing(bars, cal, a, b) is not None:
                sc += 1
                continue
            _, ca = bars.close_state(a)
            _, cb = bars.close_state(b)
            if ca is None or cb is None:
                mp += 1
                continue
            xs.append(float(counts.get(m, 0)))
            ys.append(pct(ca, cb))
        news = sum(1 for x in xs if x > 0)
        r, kx, ky = pearson(xs, ys)
        reasons = []
        if len(xs) < min_pairs or len(xs) < 2:
            reasons.append("INSUFFICIENT_PAIRS")
        if news < min_news:
            reasons.append("INSUFFICIENT_NEWS_MINUTES")
        if len(xs) >= 2 and (kx or ky):
            reasons.append("CONSTANT_INPUT")
        out["horizons"][str(h)] = {
            "n": len(xs), "news_bearing": news, "r": None if reasons else r, "raw_r": r,
            "suppressed": reasons, "excluded_not_covered": nc, "excluded_session_crossing": sc,
            "excluded_missing_or_partial": mp, "_xs": xs, "_ys": ys,
        }
    return out

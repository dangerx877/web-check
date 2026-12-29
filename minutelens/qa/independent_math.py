#!/usr/bin/env python3
"""Independent implementation of MinuteLens contract §9 (event window) and §10 (correlation).

Written by release-qa from contract/CONTRACT.md only (analysis/src/main and analysis/reference NOT read).
Stdlib only. Usage:
    python3 qa/independent_math.py                       # run acceptance example + qa/fixtures/*.json
    python3 qa/independent_math.py path/to/fixture.json  # one file
Exit code 0 = every expectation matched.
"""
from __future__ import annotations
import json, math, sys, glob, os
from datetime import datetime, timedelta, timezone

MIN = timedelta(minutes=1)
HORIZONS = (1, 5, 15, 30, 60)


def parse(ts: str) -> datetime:
    ts = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(ts).astimezone(timezone.utc)


def fmt(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def floor_min(t: datetime) -> datetime:
    return t.replace(second=0, microsecond=0)


def ceil_min(t: datetime) -> datetime:
    f = floor_min(t)
    return f if f == t else f + MIN


class Bars:
    def __init__(self, bars):
        self.by_end = {}
        for b in bars:
            self.by_end[parse(b["end"])] = b

    def close_at(self, boundary: datetime):
        """('final', close) | ('partial', None) | ('missing', None)"""
        b = self.by_end.get(boundary)
        if b is None:
            return ("missing", None)
        if b.get("status", "final") == "partial":
            return ("partial", None)
        return ("final", float(b["close"]))

    def session_of_end(self, boundary: datetime):
        b = self.by_end.get(boundary)
        return None if b is None else b.get("session")


def pct(a, b):
    return 100.0 * (a / b - 1.0)


def event_window(bars: Bars, t: datetime, precision: str, now: datetime | None,
                 session_bounds=None):
    """Return dict per contract §9.

    precision: millisecond|second|minute|day.  session_bounds: optional list of
    (start_utc, end_utc, name) intervals; a window crosses the session if B and B+k
    are not inside the same [start,end] interval (B and B+k are boundaries, so the
    end boundary of a session is still inside it). If not supplied, the session of
    the bar ending at a boundary is used.
    """
    if precision == "day":
        return {"suppressed": "date_only"}
    imprecise = False
    if precision == "minute":
        # "somewhere in [T, T+1m)": mixed candle is [T, T+1m), B = T+1m
        T = floor_min(t)
        mixed = (T, T + MIN)
        B = T + MIN
        imprecise = True
    else:
        if floor_min(t) == t:
            mixed = None
            B = t
        else:
            mixed = (floor_min(t), ceil_min(t))
            B = ceil_min(t)
    out = {"baseline_boundary": fmt(B), "imprecise_within_minute": imprecise}
    if mixed:
        s1, c1 = bars.close_at(mixed[0])
        s2, c2 = bars.close_at(mixed[1])
        m = {"start": fmt(mixed[0]), "end": fmt(mixed[1])}
        if s1 == "final" and s2 == "final":
            m["return_pct"] = round(pct(c2, c1), 10)
            m["status"] = "ok"
        elif "partial" in (s1, s2) or (now is not None and mixed[1] > now):
            m["status"] = "pending"
        else:
            m["status"] = "unavailable"
        out["mixed"] = m
    else:
        out["mixed"] = None
    bs, base = bars.close_at(B)
    out["baseline_close"] = base
    out["baseline_status"] = bs

    def session_of(boundary):
        if session_bounds:
            for (a, b, name) in session_bounds:
                if a <= boundary <= b and a < boundary:
                    # boundary belongs to interval (a, b] i.e. the bar ending there is inside
                    return (a, b, name)
            return None
        return bars.session_of_end(boundary)

    sB = session_of(B)
    R = {}
    for k in HORIZONS:
        E = B + timedelta(minutes=k)
        if now is not None and E > now:
            R[str(k)] = {"status": "pending"}
            continue
        # crossing: any existing bar ending in (B, E] whose session differs from the baseline bar's
        # (QA rev 2, after comparing with Kotlin: a crossing evidenced by intermediate bars beats "unavailable")
        if session_bounds is None and sB is not None and any(
                bars.session_of_end(B + timedelta(minutes=i)) not in (None, sB) for i in range(1, k + 1)):
            R[str(k)] = {"status": "crosses_session"}
            continue
        if session_bounds is not None or bars.session_of_end(E) is not None:
            sE = session_of(E)
            if sE is not None and sB is not None and sE != sB:
                R[str(k)] = {"status": "crosses_session"}
                continue
            if session_bounds is not None and (sE is None or sB is None):
                R[str(k)] = {"status": "crosses_session"}
                continue
        es, ec = bars.close_at(E)
        if es == "partial":
            R[str(k)] = {"status": "pending"}
        elif es == "missing" or bs != "final":
            R[str(k)] = {"status": "pending" if bs == "partial" else "unavailable"}
        else:
            gaps = sum(1 for i in range(1, k) if bars.close_at(B + timedelta(minutes=i))[0] == "missing")
            R[str(k)] = {"status": "ok", "return_pct": round(pct(ec, base), 10), "gap_inside": gaps}
    out["R"] = R
    return out


def live_count(stories, minute_start: datetime, threshold=0.0, as_of: datetime | None = None):
    """Unique clusters whose FIRST receipt (earliest copy of the cluster) is in [s, s+60).
    REQUIREMENTS: "count of unique relevant stories first received in each minute"; a syndicated
    copy arriving in a later minute does not count again. Stories received after as_of are invisible."""
    first = {}
    for s in stories:
        if s.get("relevance", 1) < threshold:
            continue
        r = parse(s["first_received_at"])
        if as_of is not None and r > as_of:
            continue
        c = s["cluster_id"]
        if c not in first or r < first[c]:
            first[c] = r
    return sum(1 for r in first.values() if minute_start <= r < minute_start + MIN)


def pearson(xs, ys):
    n = len(xs)
    mx = sum(xs) / n; my = sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs); syy = sum((y - my) ** 2 for y in ys)
    if sxx == 0 or syy == 0:
        return None
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    return sxy / math.sqrt(sxx * syy)


def correlation(bars: Bars, stories, minutes, covered, h, threshold=0.0, min_pairs=30, min_news=5,
                session_end=None):
    """minutes: list of minute starts in the regular session. covered: set of covered minute starts.
    session_end: boundary after which the window crosses the session (e.g. 16:00 UTC equiv)."""
    xs, ys = [], []
    for s in minutes:
        if s not in covered:
            continue
        b0 = s + MIN
        b1 = b0 + timedelta(minutes=h)
        if session_end is not None and b1 > session_end:
            continue
        st0, c0 = bars.close_at(b0)
        st1, c1 = bars.close_at(b1)
        if st0 != "final" or st1 != "final":
            continue
        if session_end is None:
            if bars.session_of_end(b0) != bars.session_of_end(b1):
                continue
        xs.append(live_count(stories, s, threshold))
        ys.append(pct(c1, c0))
    n = len(xs)
    news = sum(1 for x in xs if x > 0)
    res = {"n": n, "news_minutes": news, "h": h}
    if n < min_pairs:
        res.update(r=None, suppressed="insufficient_pairs")
    elif news < min_news:
        res.update(r=None, suppressed="insufficient_news_minutes")
    else:
        r = pearson(xs, ys)
        if r is None:
            res.update(r=None, suppressed="constant_input")
        else:
            res["r"] = round(r, 10)
    return res


# ---------------------------------------------------------------- fixture runner
def check(actual, expected, path, errs):
    if isinstance(expected, dict):
        if not isinstance(actual, dict):
            errs.append(f"{path}: expected object, got {actual!r}"); return
        for k, v in expected.items():
            if k == "status" and v == "pending_or_unavailable":
                if actual.get("status") not in ("pending", "unavailable"):
                    errs.append(f"{path}.status: expected pending|unavailable, got {actual.get('status')!r}")
                continue
            check(actual.get(k), v, f"{path}.{k}", errs)
    elif isinstance(expected, float) or (isinstance(expected, int) and not isinstance(expected, bool)
                                         and isinstance(actual, float)):
        if actual is None or abs(float(actual) - float(expected)) > 1e-9:
            errs.append(f"{path}: expected {expected}, got {actual}")
    else:
        if actual != expected:
            errs.append(f"{path}: expected {expected!r}, got {actual!r}")


def run_fixture(fx):
    errs = []
    kind = fx.get("kind", "event_window")
    bars = Bars(fx["bars"])
    now = parse(fx["now"]) if fx.get("now") else None
    exp = fx["expected"]
    if kind == "event_window":
        st = fx["story"]
        actual = {}
        if "publication" in exp:
            p = st["published_at"]
            actual["publication"] = event_window(bars, parse(p["utc"]), p["precision"], now)
        if "receipt" in exp:
            actual["receipt"] = event_window(bars, parse(st["first_received_at"]), "millisecond", now)
        if "live_news_count" in exp:
            allst = [st] + fx.get("extra_stories", [])
            actual["live_news_count"] = {k: live_count(allst, parse(k)) for k in exp["live_news_count"]}
        check(actual, exp, "$", errs)
    elif kind == "correlation":
        mins = [parse(m) for m in fx["minutes"]]
        cov = set(parse(m) for m in fx.get("covered", fx["minutes"]))
        se = parse(fx["session_end"]) if fx.get("session_end") else None
        actual = {str(h): correlation(bars, fx["stories"], mins, cov, h, fx.get("threshold", 0.0),
                                      session_end=se)
                  for h in (1, 5, 15)}
        check(actual, exp, "$", errs)
    return actual, errs


def main(argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    files = argv[1:] or ([os.path.join(root, "contract/fixtures/acceptance_example.json")]
                         + sorted(glob.glob(os.path.join(root, "qa/fixtures/*.json"))))
    bad = 0
    dump = {}
    for f in files:
        with open(f) as fh:
            fx = json.load(fh)
        actual, errs = run_fixture(fx)
        name = os.path.relpath(f, root)
        dump[os.path.basename(f)] = actual
        if errs:
            bad += 1
            print(f"FAIL {name}")
            for e in errs:
                print("   ", e)
            print("    actual:", json.dumps(actual, default=str)[:2000])
        else:
            print(f"PASS {name}")
    print(f"{len(files) - bad}/{len(files)} fixtures passed")
    out = os.environ.get("QA_DUMP")
    if out:
        with open(out, "w") as fh:
            json.dump(dump, fh, indent=1, default=str)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

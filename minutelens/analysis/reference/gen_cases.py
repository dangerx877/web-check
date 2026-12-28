"""Deterministic generator of randomized analysis cases with expected outputs from reference.py.

Usage: python3 gen_cases.py [--seed 20261228] [--count 200] [--out cases/random_cases.json]

Each case holds inputs (bars, benchmark bars, calendar, now, event times, stories, coverage, ranges) and the outputs
of reference.py. The Kotlin test ReferenceAgreementTest replays every case and asserts agreement within 1e-9.
Pearson r from reference.py is also cross-checked against statistics.correlation here.
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import sys
from datetime import date, datetime, time, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference as ref  # noqa: E402

NY = ref.NY
MIN = ref.MIN


def ny_utc_ms(d: date, hh: int, mm: int) -> int:
    local = datetime.combine(d, time(hh, mm), tzinfo=NY)
    return int(local.astimezone(timezone.utc).timestamp()) * 1000


def calendar_days():
    days = []
    opens = [date(2026, 3, 5), date(2026, 3, 6), date(2026, 3, 9), date(2026, 3, 10),
             date(2026, 11, 2), date(2026, 11, 3), date(2026, 11, 25), date(2026, 11, 30)]
    for d in opens:
        days.append({"date": d.isoformat(), "status": "open",
                     "pre_open_utc": ref.fmt_ts(ny_utc_ms(d, 4, 0)),
                     "regular_open_utc": ref.fmt_ts(ny_utc_ms(d, 9, 30)),
                     "regular_close_utc": ref.fmt_ts(ny_utc_ms(d, 16, 0)),
                     "post_close_utc": ref.fmt_ts(ny_utc_ms(d, 20, 0))})
    d = date(2026, 11, 27)  # day after Thanksgiving: early close 13:00 ET, post until 17:00
    days.append({"date": d.isoformat(), "status": "early_close",
                 "pre_open_utc": ref.fmt_ts(ny_utc_ms(d, 4, 0)),
                 "regular_open_utc": ref.fmt_ts(ny_utc_ms(d, 9, 30)),
                 "regular_close_utc": ref.fmt_ts(ny_utc_ms(d, 13, 0)),
                 "post_close_utc": ref.fmt_ts(ny_utc_ms(d, 17, 0))})
    days.append({"date": "2026-11-26", "status": "holiday", "pre_open_utc": None, "regular_open_utc": None,
                 "regular_close_utc": None, "post_close_utc": None})
    return days


def make_bars(rng, cal, span_lo, span_hi, now, flat, presence):
    bars = []
    price = rng.uniform(20, 400)
    m = span_lo
    while m < span_hi:
        sess = cal.session(m)
        if sess in (None, "closed"):
            m += MIN
            continue
        if not flat:
            price *= 1.0 + rng.gauss(0, 0.0015)
        close = 50.0 if flat else price
        if m + MIN <= now:
            status = "partial" if rng.random() < 0.02 else "final"
        elif m <= now:
            status = "partial"
        else:
            m += MIN
            continue
        if rng.random() < presence or status == "partial":
            rec = {"start": ref.fmt_ts(m), "close": close, "volume": rng.randint(0, 50000), "session": sess,
                   "status": status, "revision": 0}
            extra = []
            u = rng.random()
            if status == "final" and u < 0.05:
                # late correction: revision 1 replaces revision 0
                old = dict(rec, close=close * (1 + rng.gauss(0, 0.002)))
                new = dict(rec, status="corrected", revision=1)
                extra = [old, new]
            elif status == "final" and u < 0.08:
                # tie on revision: partial copy must lose to the final one
                extra = [dict(rec, status="partial", close=close * 1.01), rec]
            else:
                extra = [rec]
            if len(extra) > 1:
                rng.shuffle(extra)
            bars.extend(extra)
        m += MIN
    return bars


def random_ts(rng, lo, hi, precision):
    t = rng.randint(lo, hi)
    if precision == "second":
        t -= t % 1000
    elif precision == "minute":
        t -= t % MIN
    elif precision == "day":
        d = datetime.fromtimestamp(t // 1000, tz=timezone.utc).date()
        t = int(datetime.combine(d, time(0, 0), tzinfo=timezone.utc).timestamp()) * 1000
    return t


def make_case(seed: int, i: int, cal_days):
    rng = random.Random(seed * 100_003 + i)
    cal = ref.Calendar(cal_days)
    day = date.fromisoformat(rng.choice([d["date"] for d in cal_days if d["status"] != "holiday"]))
    anchors = [ny_utc_ms(day, 9, 30), ny_utc_ms(day, 16, 0), ny_utc_ms(day, 13, 0), ny_utc_ms(day, 19, 30),
               ny_utc_ms(day, 4, 30), ny_utc_ms(day, 11, 0)]
    center = rng.choice(anchors) + rng.randint(-60, 60) * MIN
    span_lo, span_hi = center - 100 * MIN, center + 100 * MIN
    if rng.random() < 0.6:
        now = span_hi + 10 * MIN + rng.randint(0, 59_999)
    else:
        now = rng.randint(span_lo + 20 * MIN, span_hi)
    flat = rng.random() < 0.08
    presence = rng.choice([0.97, 0.92, 0.8])
    bars = make_bars(rng, cal, span_lo, span_hi, now, flat, presence)
    bench = make_bars(rng, cal, span_lo, span_hi, now, False, 0.97) if rng.random() < 0.5 else None
    use_cal = rng.random() < 0.7

    events = []
    for _ in range(4):
        prec = rng.choices(["millisecond", "second", "minute", "day"], [3, 4, 2, 1])[0]
        t = random_ts(rng, span_lo + 35 * MIN, span_hi - 10 * MIN, prec)
        events.append({"utc": ref.fmt_ts(t), "precision": prec})
    tb = random_ts(rng, span_lo + 35 * MIN, span_hi - 10 * MIN, "minute")
    events.append({"utc": ref.fmt_ts(tb), "precision": "second"})  # exactly on a boundary

    n_stories = rng.choice([0, 3, 20, 60, 120])
    pool = max(1, int(n_stories * 0.7))
    stories = []
    for j in range(n_stories):
        prec = "day" if rng.random() < 0.1 else rng.choice(["second", "millisecond", "minute"])
        rec = rng.randint(span_lo, span_hi)
        pub = random_ts(rng, rec - 30 * MIN, rec, prec)
        stories.append({"story_id": f"s{i}-{j}", "cluster_id": f"c{rng.randrange(pool)}",
                        "published_at": {"utc": ref.fmt_ts(pub), "precision": prec},
                        "first_received_at": ref.fmt_ts(rec), "relevance": round(rng.random(), 3)})

    coverage = []
    for _ in range(rng.choice([0, 1, 1, 2, 3])):
        a = rng.randint(span_lo - 30 * MIN, span_hi)
        b = a + rng.randint(5 * MIN, 200 * MIN)
        coverage.append({"start": ref.fmt_ts(a), "end": ref.fmt_ts(b)})
    if rng.random() < 0.4:
        coverage = [{"start": ref.fmt_ts(span_lo - MIN), "end": ref.fmt_ts(span_hi + 120 * MIN)}]

    corr_in = {
        "from": ref.fmt_ts(span_lo + rng.randint(0, 5 * MIN)),
        "to": ref.fmt_ts(span_hi - rng.randint(0, 5 * MIN)),
        "min_relevance": rng.choice([0.0, 0.3, 0.5]),
        "min_pairs": rng.choice([30, 30, 10, 100]),
        "min_news_minutes": rng.choice([5, 5, 2]),
    }
    live_from = rng.randint(span_lo, span_hi - 30 * MIN)
    live_in = {"from": ref.fmt_ts(live_from), "to": ref.fmt_ts(live_from + 30 * MIN),
               "as_of": ref.fmt_ts(rng.randint(live_from, live_from + 40 * MIN)),
               "min_relevance": rng.choice([0.0, 0.5])}

    rb = ref.Bars(bars)
    rbench = ref.Bars(bench) if bench is not None else None
    rcal = cal if use_cal else None
    now_s = ref.fmt_ts(now)
    exp_events = [ref.event_window(rb, e["utc"], e["precision"], now_s, rbench, rcal) for e in events]
    story_events = []
    if stories:
        picks = [rng.choice(stories) for _ in range(3)]
        day_only = [s for s in stories if s["published_at"]["precision"] == "day"]
        if day_only:
            picks.append(rng.choice(day_only))  # date-only: publication imprecise, receipt still computed
        for s in picks:
            for reference in ("publication", "receipt"):
                story_events.append({"story_id": s["story_id"], "reference": reference,
                                     "expected": ref.story_event(rb, s, reference, now_s, rbench, rcal)})
    corr = ref.correlation(rb, stories, coverage, corr_in["from"], corr_in["to"], (1, 5, 15),
                           corr_in["min_relevance"], corr_in["min_pairs"], corr_in["min_news_minutes"], rcal)
    live = ref.live_counts(stories, live_in["from"], live_in["to"], live_in["as_of"], live_in["min_relevance"])
    return {
        "id": i, "bars": bars, "bench_bars": bench, "calendar": cal_days if use_cal else None, "now": now_s,
        "events": events, "expected_events": exp_events, "story_events": story_events, "stories": stories, "coverage": coverage,
        "correlation_input": corr_in, "expected_correlation": corr, "live_input": live_in, "expected_live": live,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=20261228)
    ap.add_argument("--count", type=int, default=200)
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "cases" / "random_cases.json"))
    args = ap.parse_args()
    cal_days = calendar_days()
    cases = [make_case(args.seed, i, cal_days) for i in range(args.count)]

    # Cross-check two-pass Pearson against statistics.correlation, and tally coverage of statuses.
    max_diff, n_checked, n_shown = 0.0, 0, 0
    status_tally = {}
    for c in cases:
        for h in c["expected_correlation"]["horizons"].values():
            xs, ys = h.pop("_xs"), h.pop("_ys")
            if h["raw_r"] is not None:
                diff = abs(h["raw_r"] - statistics.correlation(xs, ys))
                max_diff = max(max_diff, diff)
                n_checked += 1
                assert diff < 1e-9, (c["id"], diff)
            if h["r"] is not None:
                n_shown += 1
            for reason in h["suppressed"]:
                status_tally["corr:" + reason] = status_tally.get("corr:" + reason, 0) + 1
            del h["raw_r"]
        for e in c["expected_events"]:
            if e.get("imprecise"):
                status_tally["event:imprecise"] = status_tally.get("event:imprecise", 0) + 1
                continue
            for w in e["windows"].values():
                key = "R:" + w["status"] + (":" + w["crossing"] if w["crossing"] else "")
                status_tally[key] = status_tally.get(key, 0) + 1
            if e["mixed"] is not None:
                key = "mixed:" + e["mixed"]["status"]
                status_tally[key] = status_tally.get(key, 0) + 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"seed": args.seed, "count": args.count, "cases": cases}, sort_keys=True))
    print(f"wrote {len(cases)} cases to {out}")
    print(f"pearson vs statistics.correlation: {n_checked} series checked, max |diff| = {max_diff:.3e}; "
          f"{n_shown} horizon scores shown (not suppressed)")
    for k in sorted(status_tally):
        print(f"  {k}: {status_tally[k]}")


if __name__ == "__main__":
    main()

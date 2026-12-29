#!/usr/bin/env python3
"""Writes qa/fixtures/*.json. Bars are laid out programmatically; every EXPECTED value is a
hand-computed literal (see comments). Date 2026-03-09 is EDT: 09:30 ET = 13:30Z, 16:00 ET = 20:00Z."""
import json, os
from datetime import datetime, timedelta, timezone
D = os.path.dirname(os.path.abspath(__file__))
def T(h, m): return datetime(2026, 3, 9, h, m, tzinfo=timezone.utc)
def z(d): return d.strftime("%Y-%m-%dT%H:%M:%SZ")
def sess(start):
    if T(13, 30) <= start < T(20, 0): return "regular"
    if start >= T(20, 0): return "post"
    return "pre"
def bars(start, closes, skip=(), partial=()):
    out = []
    for i, c in enumerate(closes):
        s = start + timedelta(minutes=i)
        if i in skip: continue
        out.append({"start": z(s), "end": z(s + timedelta(minutes=1)), "open": c, "high": c, "low": c,
                    "close": c, "volume": 100 + i, "session": sess(s),
                    "status": "partial" if i in partial else "final"})
    return out
def story(pub, prec, recv):
    return {"story_id": "q", "cluster_id": "q", "published_at": {"utc": pub, "precision": prec},
            "first_received_at": recv, "relevance": 1,
            "links": [{"instrument_id": "XNAS:TEST", "match": "direct", "reason": "qa", "confidence": 1}]}
def w(name, fx):
    fx.setdefault("instrument_id", "XNAS:TEST")
    with open(os.path.join(D, name + ".json"), "w") as f: json.dump(fx, f, indent=1)

# closes at boundaries 14:01..14:70 : bar i is [14:00+i, 14:01+i), close_at(14:01+i) = C[i]
# C = 100, 100, 100(14:03), 102(14:04), 103.02(14:05), 104(14:06), ... 100+i for i>=5
C = [100.0, 100.0, 100.0, 102.0, 103.02] + [100.0 + i for i in range(5, 75)]
# close_at(14:04)=102, close_at(14:05)=103.02, close_at(14:06)=105 (i=5), close_at(14:09)=108 (i=8)
# close_at(14:19)=118, close_at(14:34)=133, close_at(14:64=15:04)=163

# 1. boundary event: published exactly 14:04:00 (second precision) -> no mixed, B=14:04, base 102
#    R1 = 103.02/102-1 = +1 %, R5 = close_at(14:09)=108 -> 108/102-1 = 5.882352941176... %
w("boundary_event", {"bars": bars(T(14, 0), C), "story": story("2026-03-09T14:04:00Z", "second", "2026-03-09T14:04:00.000Z"),
  "expected": {"publication": {"mixed": None, "baseline_boundary": "2026-03-09T14:04:00Z", "baseline_close": 102.0,
     "imprecise_within_minute": False,
     "R": {"1": {"status": "ok", "return_pct": 1.0}, "5": {"status": "ok", "return_pct": 5.8823529412}}},
   "live_news_count": {"2026-03-09T14:03:00Z": 0, "2026-03-09T14:04:00Z": 1}}})

# 2. minute precision "14:03" -> mixed [14:03,14:04) = 102/100-1 = +2 %, B = 14:04, imprecise flag
w("minute_precision", {"bars": bars(T(14, 0), C), "story": story("2026-03-09T14:03:00Z", "minute", "2026-03-09T14:05:10.000Z"),
  "expected": {"publication": {"mixed": {"start": "2026-03-09T14:03:00Z", "end": "2026-03-09T14:04:00Z", "return_pct": 2.0},
     "baseline_boundary": "2026-03-09T14:04:00Z", "baseline_close": 102.0, "imprecise_within_minute": True,
     "R": {"1": {"status": "ok", "return_pct": 1.0}}}}})

# 3. date-only: publication suppressed; receipt 14:05:10 -> mixed [14:05,14:06) = 105/103.02-1, B=14:06 base 105
#    R1 = close_at(14:07)=106 -> 106/105-1 = 0.952380952381 %
w("date_only", {"bars": bars(T(14, 0), C), "story": story("2026-03-09T00:00:00Z", "day", "2026-03-09T14:05:10.000Z"),
  "expected": {"publication": {"suppressed": "date_only"},
   "receipt": {"mixed": {"start": "2026-03-09T14:05:00Z", "end": "2026-03-09T14:06:00Z", "return_pct": 1.9219569016},
     "baseline_boundary": "2026-03-09T14:06:00Z", "baseline_close": 105.0, "R": {"1": {"status": "ok", "return_pct": 0.9523809524}}}}})

# 4. missing end bar: bar [14:08,14:09) (index 8) absent -> R5 (needs close_at 14:09) unavailable; R1 ok.
#    bar [14:05,14:06) (index 5) absent too -> R15 still ok (gap inside, not filled): close_at(14:19)=118 -> 118/102-1
w("missing_end_bar", {"bars": bars(T(14, 0), C, skip={5, 8}), "story": story("2026-03-09T14:03:25Z", "second", "2026-03-09T14:05:10.000Z"),
  "expected": {"publication": {"baseline_close": 102.0,
     "R": {"1": {"status": "ok", "return_pct": 1.0}, "5": {"status": "unavailable"},
           "15": {"status": "ok", "return_pct": 15.6862745098}}}}})

# 5. partial bar: the bar ending at 14:05 is still partial ("now" = 14:05:01) -> R1 pending, never final
w("partial_bar", {"bars": bars(T(14, 0), C[:5], partial={4}), "now": "2026-03-09T14:05:01Z",
  "story": story("2026-03-09T14:03:25Z", "second", "2026-03-09T14:03:30.000Z"),
  "expected": {"publication": {"baseline_close": 102.0, "R": {"1": {"status": "pending"}, "5": {"status": "pending"}}}}})

# 6. window crossing 16:00 ET (20:00Z). Bars 19:50..20:10, close = 200 + i.
#    bar i = [19:50+i, 19:51+i) so close_at(19:59) = bar 8 = 208, close_at(20:00) = bar 9 = 209.
#    published 15:58:30 ET (19:58:30Z): mixed [19:58,19:59)=208/207-1, B=19:59 base 208
#    R1 -> close_at(20:00)=209 (bar [19:59,20:00) is regular) = 209/208-1 = 0.4807692308 %; R5 -> bar [20:03,20:04) is post -> crosses_session
C2 = [200.0 + i for i in range(21)]
w("cross_1600", {"bars": bars(T(19, 50), C2), "story": story("2026-03-09T19:58:30Z", "second", "2026-03-09T19:58:31.000Z"),
  "expected": {"publication": {"baseline_boundary": "2026-03-09T19:59:00Z", "baseline_close": 208.0,
     "R": {"1": {"status": "ok", "return_pct": 0.4807692308}, "5": {"status": "crosses_session"}}}}})
# 6b. story exactly at 16:00:00 ET -> B=20:00, base close_at(20:00)=209, R1 bar [20:00,20:01) is post -> crosses_session
w("at_1600_exact", {"bars": bars(T(19, 50), C2), "story": story("2026-03-09T20:00:00Z", "second", "2026-03-09T20:00:00.000Z"),
  "expected": {"publication": {"mixed": None, "baseline_boundary": "2026-03-09T20:00:00Z", "baseline_close": 209.0,
     "R": {"1": {"status": "crosses_session"}}}}})
# 6c. story exactly at 09:30:00 ET (13:30Z): baseline bar [13:29,13:30) is pre -> R1 crosses_session
C3 = [50.0 + i for i in range(10)]
w("at_0930_exact", {"bars": bars(T(13, 25), C3), "story": story("2026-03-09T13:30:00Z", "second", "2026-03-09T13:30:00.000Z"),
  "expected": {"publication": {"mixed": None, "baseline_boundary": "2026-03-09T13:30:00Z", "baseline_close": 54.0,
     "R": {"1": {"status": "crosses_session"}}}}})

# ---- correlation fixtures. Minutes m_j = 14:00+j (j=0..N-1). Pair needs close_at(s+60) and close_at(s+60+h).
def corr(name, n_minutes, news_js, closes, expected, uncovered=()):
    mins = [T(14, 0) + timedelta(minutes=j) for j in range(n_minutes)]
    st = [{"story_id": f"s{j}", "cluster_id": f"c{j}", "first_received_at": z(T(14, 0) + timedelta(minutes=j, seconds=20)),
           "relevance": 1, "published_at": {"utc": z(T(14, 0) + timedelta(minutes=j)), "precision": "second"}} for j in news_js]
    # duplicate syndicated copy in the same cluster must not double-count
    if news_js:
        j = news_js[0]
        st.append({"story_id": "dup", "cluster_id": f"c{j}", "first_received_at": z(T(14, 0) + timedelta(minutes=j, seconds=40)),
                   "relevance": 1, "published_at": {"utc": z(T(14, 0) + timedelta(minutes=j)), "precision": "second"}})
    w(name, {"kind": "correlation", "bars": bars(T(14, 0), closes), "stories": st, "minutes": [z(m) for m in mins],
             "covered": [z(m) for k, m in enumerate(mins) if k not in uncovered], "expected": expected})

# 7a. fewer than 30 pairs: 20 minutes, plenty of bars -> n=20 suppressed
corr("pearson_lt30", 20, [0, 3, 6, 9, 12, 15], [100.0 + 0.1 * i for i in range(60)],
     {"1": {"n": 20, "news_minutes": 6, "r": None, "suppressed": "insufficient_pairs"}})
# 7b. constant price: 40 minutes, 10 news minutes, every close 100 -> y constant -> suppressed
corr("pearson_constant_y", 40, list(range(0, 40, 4)), [100.0] * 80,
     {"1": {"n": 40, "news_minutes": 10, "r": None, "suppressed": "constant_input"},
      "15": {"n": 40, "r": None, "suppressed": "constant_input"}})
# 7c. constant x: news in every minute -> x constant (all 1) -> suppressed
corr("pearson_constant_x", 40, list(range(40)), [100.0 + 0.37 * (i % 7) for i in range(80)],
     {"1": {"n": 40, "news_minutes": 40, "r": None, "suppressed": "constant_input"}})
# 7d. perfect linear: y_m(1) = 1 % when news in m else 0 %, built by c[idx m+1] = c[idx m]*(1+0.01*x_m).
#     close_at(s+60) for minute j is bar index j; close_at(s+120) is index j+1. -> r(h=1) = 1 exactly.
#     5 minutes (35..39) uncovered -> n = 35.
news = [1, 2, 7, 11, 18, 23, 30, 34, 37]
cl = [100.0]
for j in range(79):
    cl.append(cl[-1] * (1.01 if j in news else 1.0))
corr("pearson_perfect", 40, news, cl,
     {"1": {"n": 35, "news_minutes": 8, "r": 1.0}}, uncovered=range(35, 40))
# 7e. fewer than 5 news minutes with >= 30 pairs -> suppressed (insufficient_news_minutes)
corr("pearson_lt5_news", 40, [3, 9, 20, 31], [100.0 + 0.1 * ((i * 7) % 5) for i in range(80)],
     {"1": {"n": 40, "news_minutes": 4, "r": None, "suppressed": "insufficient_news_minutes"}})


# 8. syndication across minutes: cluster c0 first received 14:00:20, a copy of the same cluster at 14:02:10,
#    and a separate cluster at 14:02:50. Counts: 14:00 -> 1, 14:01 -> 0, 14:02 -> 1 (copy not re-counted).
w("syndicated_late_copy", {"bars": bars(T(14, 0), C[:5]),
  "story": story("2026-03-09T14:00:00Z", "second", "2026-03-09T14:00:20.000Z"),
  "extra_stories": [
    {"story_id": "copy", "cluster_id": "q", "first_received_at": "2026-03-09T14:02:10.000Z", "relevance": 1,
     "published_at": {"utc": "2026-03-09T14:00:00Z", "precision": "second"}},
    {"story_id": "other", "cluster_id": "o", "first_received_at": "2026-03-09T14:02:50.000Z", "relevance": 1,
     "published_at": {"utc": "2026-03-09T14:02:00Z", "precision": "second"}}],
  "expected": {"live_news_count": {"2026-03-09T14:00:00Z": 1, "2026-03-09T14:01:00Z": 0, "2026-03-09T14:02:00Z": 1}}})
print("fixtures written to", D)

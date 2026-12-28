# Analysis algorithm specification (input for the independent reference)

This file pins down the details CONTRACT.md §2, §4, §9 and §10 leave open. `reference.py` is written from
CONTRACT.md plus this file only, not from the Kotlin code. Times are UTC; a minute boundary is a multiple of 60 s
since the epoch.

## Bars
- A bar is `[start, start+60)`. Duplicates with the same start: the highest `revision` wins; on a tie a non-partial bar
  beats a partial one; on a further tie the later one in input order wins.
- `close_at(B)` = close of the retained bar with `start == B − 60`, only if its status is `final` or `corrected`.
  Partial → "partial"; absent → "missing". Nothing is ever filled.

## Session of a minute
- The session of minute `[m, m+60)` is the session of its retained bar if present, else the calendar's answer if a
  calendar is supplied, else unknown. Calendar: on the minute's America/New_York date, `holiday` → closed;
  `[pre_open, regular_open)` pre, `[regular_open, regular_close)` regular, `[regular_close, post_close)` post, else closed;
  a date not in the calendar → unknown.

## Crossing of an interval close_at(a) → close_at(b), a < b
1. If the NY date of `a − 60` differs from the NY date of `b − 60` → `overnight`.
2. Let S0 = session of minute `a − 60` (the baseline bar). If S0 is closed → `overnight`.
3. For each minute m in a, a+60, …, b−60: if its session is closed → `overnight`; else if its session is known, S0 is
   known and they differ → `intraday` (keep scanning: a later closed minute still makes it `overnight`).
4. Otherwise no crossing.

## Interval status (precedence)
1. `pending` if now < b.
2. `crosses_session` if a crossing exists. The cross-session return is reported separately if both closes are final.
3. `pending` if either bar (ending at a, ending at b) is partial.
4. `unavailable` if either is missing.
5. `ok`, return = 100 × (close_at(b) / close_at(a) − 1).
- Every interval also reports `missing_inside`: the number of minutes m with a <= m < b − 60 (strictly between the
  baseline bar and the end bar), m + 60 <= now, and no bar at all (any status). It never changes the status; the UI
  shows "contains N missing minutes" (`gapInside = missing_inside > 0`).

## Event window at time t (precision ms/second/minute)
- Reference time: publication view uses published_at with its precision; receipt view uses first_received_at with
  millisecond precision, even when published_at is date-only (lead decision). Only a `day`-precision time used as the
  reference gives "imprecise, no windows".
- Minute precision: T = floor(t) means "somewhere in [T, T+1m)": the mixed candle is [T, T+1m) and B = T + 1m
  (even though T is a boundary), flagged imprecise within the minute. Pre-trend uses floor(t) = T.
- Otherwise, if t is a boundary: no mixed candle, B = t. Else mixed = interval(floor t, ceil t), B = ceil t.
- Baseline status: `pending` if now < B or the baseline bar is partial; `unavailable` if missing; else `ok`.
- R_k = interval(B, B + k min) for k in 1, 5, 15, 30, 60. Benchmark: the same intervals on the benchmark bars (same
  calendar); excess = R_k − R_k(bench) when both are ok.
- Pre-trend: rows for the 30 bars starting floor(t) − 30 min … floor(t) − 1 min, and interval(floor t − 30 min, floor t).
- Minute table: offsets −30 … +60; row k describes the bar ending at B + k min. Row status: `ok` (final/corrected
  bar), `partial`, `future` (no bar and now < bar end), `gap` (no bar, bar end <= now). Close and volume only for ok
  rows; pct = 100 × (close / base − 1) when both are known. A row is mixed when its bar is the mixed candle.

## Live news count (from, to, as_of, min_relevance)
- Keep stories with first_received_at <= as_of and relevance >= min_relevance. Each cluster's time is the earliest
  first_received_at among its kept copies; it is counted once, in that minute.
- Output one row per minute start m = floor(from), floor(from)+60, … while m < to and m <= as_of:
  `{start, count, complete = as_of >= m + 60}`.

## Correlation (range, horizons, min_relevance, min_pairs, min_news_minutes)
- Stories: drop copies with relevance < min_relevance or a `day`-precision published_at; cluster time = earliest
  first_received_at of the remaining copies; n_m = clusters whose time falls in minute m.
- Minutes: m = ceil(range.start), +60, … while m < range.end; keep m only if its session (rule above) is regular.
  regular_minutes = count kept; covered_minutes = kept minutes wholly inside a confirmed coverage interval;
  coverage_pct = 100 × covered / regular (null if regular = 0).
- For each h, for each kept m in order: skip as `not_covered` if not covered; else a = m + 60, b = a + 60h; skip as
  `session_crossing` if the interval a→b has a crossing; skip as `missing_or_partial` if close_at(a) or close_at(b) is
  not final; else pair (n_m, 100 × (close_at(b)/close_at(a) − 1)).
- news_bearing = pairs with n_m > 0. Suppression reasons, in this order: `INSUFFICIENT_PAIRS` if N < min_pairs;
  `INSUFFICIENT_NEWS_MINUTES` if news_bearing < min_news_minutes; `CONSTANT_INPUT` if N >= 2 and all x are exactly
  equal or all y are exactly equal. If N < 2, `INSUFFICIENT_PAIRS` is always present. r is reported only with no reasons.
- Pearson: two passes (means, then centred sums Sxy, Sxx, Syy), r = Sxy / (sqrt(Sxx)·sqrt(Syy)), clamped to [−1, 1].

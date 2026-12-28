# market-analysis — event windows and correlation (`analysis/`)

Agent: market-analysis. Edits limited to `analysis/**` and this file. Nothing committed.

## What was done
- Deleted the placeholder `analysis/src/main/kotlin/Init.kt`.
- Wrote a pure Kotlin/JVM library in package `minutelens.analysis` with no Android dependencies and no runtime
  dependencies beyond the Kotlin stdlib. It implements CONTRACT §2, §3, §4, §9 and §10.
- Wrote JUnit 5 tests: the contract acceptance fixture plus the edge cases on the list.
- Wrote an independent Python reference (`analysis/reference/reference.py`, stdlib only) and a seeded case generator
  (`analysis/reference/gen_cases.py`). A Kotlin test regenerates the cases and asserts agreement within 1e-9. The
  generator also cross-checks Pearson r against `statistics.correlation`.
- `analysis/reference/SPEC.md` fixes the details the contract leaves open (precedence rules, crossing rule, table
  layout). The Python was written from CONTRACT.md plus SPEC.md. Caveat: one agent wrote both implementations, so the
  "independence" is that of two separately written codebases built from one shared spec. It is not a different author.
- `analysis/build.gradle.kts`: added `kotlinx-serialization-json:1.9.0` as **testImplementation only**, used to parse
  JSON fixtures through the JsonElement API with no compiler plugin. Also added test system properties and test logging.

## Files
```
analysis/src/main/kotlin/minutelens/analysis/
  Models.kt       Bar, BarStatus, Session, Precision, Stamp, Story, Link, LinkMatch, EventReference
  Time.kt         floorMinute, ceilMinute, isMinuteBoundary, exchangeDate, NEW_YORK
  BarSeries.kt    BarSeries, CloseLookup
  Sessions.kt     SessionClock, MarketCalendar, CalendarDay, DayStatus, Crossing, (internal) detectCrossing
  EventWindow.kt  EventWindow, EventWindowResult, IntervalReturn, MixedCandle, WindowReturn, BenchmarkComparison,
                  WindowStatus, BaselineStatus, MinuteRow, RowStatus, PreTrend, intervalReturn()
  NewsCount.kt    newsCountByMinute(), MinuteNewsCount
  Coverage.kt     NewsCoverage, CoverageEntry, CoverageGap, CoverageStatus, TimeInterval
  Correlation.kt  Correlation, CorrelationResult, HorizonCorrelation, SuppressionReason, PearsonResult
analysis/src/test/kotlin/minutelens/analysis/
  AcceptanceFixtureTest.kt  EventWindowTest.kt  CorrelationTest.kt  NewsCountTest.kt  ReferenceAgreementTest.kt  TestSupport.kt
analysis/reference/SPEC.md  reference.py  gen_cases.py
```

## API for android-app (exact signatures)
All times are `java.time.Instant` (UTC). Percentages are plain doubles in percent (2.0 = +2 %). The enums map to
contract wire strings by lowercasing (`BarStatus.parse("final")`, `Session.parse("regular")`, `Precision.parse("second")`).

```kotlin
// Models
enum class BarStatus { FINAL, PARTIAL, CORRECTED; val isUsable: Boolean }
enum class Session { PRE, REGULAR, POST, CLOSED }
enum class Precision { MILLISECOND, SECOND, MINUTE, DAY }
data class Stamp(val utc: Instant, val precision: Precision) { val isImprecise: Boolean }
data class Bar(start: Instant, end: Instant, open: Double, high: Double, low: Double, close: Double, volume: Long,
               session: Session, status: BarStatus, revision: Int = 0, instrumentId: String = "")
               // init requires end == start + 60 s, start on a minute boundary, close finite and > 0
enum class LinkMatch { DIRECT, CONTEXT, AMBIGUOUS }
data class Link(instrumentId: String, match: LinkMatch, reason: String, confidence: Double)
data class Story(storyId: String, clusterId: String, publishedAt: Stamp, firstReceivedAt: Instant,
                 links: List<Link> = emptyList(), relevance: Double = 1.0)
enum class EventReference { PUBLICATION, RECEIPT }

// Bars
class BarSeries(bars: Iterable<Bar>) {
  val bars: List<Bar>; val size: Int
  fun barAt(start: Instant): Bar?
  fun barEndingAt(boundary: Instant): Bar?
  fun lookupClose(boundary: Instant): CloseLookup      // Final(bar) | Partial(bar) | Missing
  fun closeAt(boundary: Instant): Double?               // final/corrected only; null if missing or partial
}

// Sessions (optional; makes crossings detectable when bars are absent)
fun interface SessionClock { fun sessionAt(minuteStart: Instant): Session? }
data class CalendarDay(date: LocalDate, status: DayStatus, preOpenUtc: Instant?, regularOpenUtc: Instant?,
                       regularCloseUtc: Instant?, postCloseUtc: Instant?)   // one /v1/calendar day
class MarketCalendar(days: Iterable<CalendarDay>) : SessionClock
enum class Crossing { INTRADAY, OVERNIGHT }

// Event window (§9)
object EventWindow {
  val DEFAULT_HORIZONS = listOf(1, 5, 15, 30, 60)
  fun compute(series: BarSeries, story: Story, reference: EventReference, now: Instant,
              benchmark: BarSeries? = null, clock: SessionClock? = null,
              horizons: List<Int> = DEFAULT_HORIZONS): EventWindowResult
  fun computeAt(series: BarSeries, stamp: Stamp, now: Instant, benchmark: BarSeries? = null,
                clock: SessionClock? = null, horizons: List<Int> = DEFAULT_HORIZONS): EventWindowResult
}
fun intervalReturn(series: BarSeries, a: Instant, b: Instant, now: Instant, clock: SessionClock? = null): IntervalReturn

data class EventWindowResult(reference: EventReference?, storyId: String?, eventTime: Instant?, precision: Precision,
  imprecise: Boolean, impreciseWithinMinute: Boolean, onBoundary: Boolean, mixed: MixedCandle?,
  baselineBoundary: Instant?, baselineStatus: BaselineStatus?, baseClose: Double?, benchmarkBaseClose: Double?,
  windows: List<WindowReturn>, preTrend: PreTrend?, minuteTable: List<MinuteRow>, notes: List<String>)
enum class WindowStatus { OK, PENDING, UNAVAILABLE, CROSSES_SESSION }
enum class BaselineStatus { OK, PENDING, UNAVAILABLE }
data class IntervalReturn(from: Instant, to: Instant, status: WindowStatus, returnPct: Double? /* only when OK */,
  startClose: Double?, endClose: Double?, crossing: Crossing?, crossSessionReturnPct: Double? /* shown separately */,
  missingInside: Int /* ended intermediate minutes with no bar */) { val gapInside: Boolean /* missingInside > 0 */ }
data class MixedCandle(start: Instant, end: Instant, interval: IntervalReturn, benchmark: IntervalReturn?, volume: Long?)
data class WindowReturn(k: Int, end: Instant, interval: IntervalReturn, benchmark: BenchmarkComparison?)
  { val status: WindowStatus; val returnPct: Double?; val missingInside: Int; val gapInside: Boolean }
data class BenchmarkComparison(interval: IntervalReturn, excessPct: Double?)
enum class RowStatus { OK, GAP, PARTIAL, FUTURE }
data class MinuteRow(offset: Int, barStart: Instant, barEnd: Instant, status: RowStatus, close: Double?,
  pctVsBase: Double?, volume: Long?, session: Session?, mixed: Boolean)
data class PreTrend(rows: List<MinuteRow> /* 30 bars before floor(t) */, interval: IntervalReturn)

// Live news count
fun newsCountByMinute(stories: Iterable<Story>, from: Instant, to: Instant, asOf: Instant,
                      minRelevance: Double = 0.0): List<MinuteNewsCount>
data class MinuteNewsCount(start: Instant, count: Int, complete: Boolean)

// Coverage (§6)
data class TimeInterval(start: Instant, end: Instant)
data class CoverageEntry(provider: String, from: Instant, to: Instant, status: CoverageStatus, gaps: List<CoverageGap> = emptyList())
class NewsCoverage { fun isCovered(minuteStart: Instant): Boolean; val intervals: List<TimeInterval>
  companion object { val NONE; fun ofIntervals(intervals: Iterable<TimeInterval>): NewsCoverage
                     fun fromProviders(entries: List<CoverageEntry>, enabledProviders: Set<String>? = null): NewsCoverage } }

// Correlation (§10)
object Correlation {
  val DEFAULT_HORIZONS = listOf(1, 5, 15); const val DEFAULT_MIN_PAIRS = 30; const val DEFAULT_MIN_NEWS_MINUTES = 5
  const val LIMITATIONS: String
  fun compute(series: BarSeries, stories: Iterable<Story>, coverage: NewsCoverage, range: TimeInterval,
              horizons: List<Int> = DEFAULT_HORIZONS, minRelevance: Double = 0.0, minPairs: Int = 30,
              minNewsMinutes: Int = 5, clock: SessionClock? = null): CorrelationResult
  fun pearson(xs: List<Double>, ys: List<Double>): PearsonResult
}
data class CorrelationResult(range: TimeInterval, regularMinutes: Int, coveredMinutes: Int, coveragePct: Double?,
  minRelevance: Double, minPairs: Int, minNewsMinutes: Int, horizons: List<HorizonCorrelation>, limitations: String)
data class HorizonCorrelation(horizon: Int, n: Int, newsBearingMinutes: Int, r: Double? /* null when suppressed */,
  suppressed: List<SuppressionReason>, explanation: String, excludedNotCovered: Int, excludedSessionCrossing: Int,
  excludedMissingOrPartial: Int)
enum class SuppressionReason { INSUFFICIENT_PAIRS, INSUFFICIENT_NEWS_MINUTES, CONSTANT_INPUT }  // .explanation
```

Notes for the UI:
- Show `returnPct` only when `status == OK`. For `CROSSES_SESSION`, show `crossSessionReturnPct` in a separate,
  labelled place ("crosses into post-market" or "overnight", taken from `crossing`). Never show it as R_k.
- Show the mixed candle (`result.mixed`) separately, labelled "mixed". `minuteTable` marks its row with `mixed = true`.
- Feed `clock = MarketCalendar(days from /v1/calendar)` whenever possible. Without it, a window whose end bar is
  absent (for example because only regular-session bars were fetched) reports `UNAVAILABLE` instead of
  `CROSSES_SESSION`.
- `now` should be the feed `as_of` (or the device clock in live mode). `PENDING` means "not yet".
- `imprecise == true` → show "time unknown" with no windows (`notes[0]` has the text). This happens only in the
  publication view of a date-only story. The receipt view is always computed.
- `gapInside` / `missingInside` → "contains N missing minutes". The status stays OK.
- A minute-precision publication time T gives `impreciseWithinMinute = true`, a mixed candle [T, T+1m) and B = T+1m.
- The library has no buy or sell wording. `Correlation.LIMITATIONS` holds the limitations text.

## Update after the lead's decisions (re-run 2026-12-28)
Changes, made in SPEC.md, reference.py, gen_cases.py, the Kotlin code and the tests:
- (2) `IntervalReturn.missingInside` / `gapInside` added, also exposed on `WindowReturn`. They count intermediate
  minutes `a <= m < b−60s` that have ended (`m+60s <= now`) and have no bar. The status is unchanged.
- (4) Minute precision now uses the conservative reading: the minute [T, T+1m) is the mixed candle, B = T+1m,
  `onBoundary = false`, `impreciseWithinMinute = true`, and the pre-trend is the 30 bars before T.
- (5) The receipt view is computed from `first_received_at` (ms) even when `published_at` is date-only. Only the
  publication view returns `imprecise`.
- The generator now adds story-based events: 3 random stories plus 1 date-only story per case, in both views. Kotlin
  replays them through `EventWindow.compute`.
- New or updated unit tests:
  - `missing intermediate bars are counted but keep the status ok`
  - `date-only story - publication view imprecise, receipt view still computed`
  - `minute-precision time T is somewhere in T to T+1m - that minute is mixed and B = T+1m`

Result of `./gradlew --no-daemon :analysis:test`: exit 0, BUILD SUCCESSFUL, **29 tests, 0 failures, 0 skipped**.
```
[reference] 200 cases, 1170 story-based events, 5923 intervals with missing inside bars, 778150 statuses/numbers compared, tolerance 1.0E-9
pearson vs statistics.correlation: 164 series checked, max |diff| = 2.220e-16; 79 horizon scores shown (not suppressed)
R: ok 1950, pending 1578, unavailable 730, crosses_session intraday 149 / overnight 253
mixed: ok 389, pending 186, unavailable 111, crosses_session 39; event:imprecise 68
```
Sabotage checks, each applied temporarily and then reverted:
- `missingInside` counting range off by one in Kotlin → the agreement test failed.
- The old minute-precision rule restored in Kotlin → the agreement test failed.

The section below records the first run, before these changes.

## Commands and actual results (2026-12-28, JDK 21, Gradle 9.9.4 wrapper, Kotlin plugin 2.5.0)
The brief said to use `gradle --no-daemon :analysis:test` (/opt/gradle 8.14.3). That now fails before reaching
`analysis`: settings include `:android:app`, and AGP printed "Minimum supported Gradle version is 9.6.0. Current
version is 8.14.3." The repo's wrapper (9.9.4) works, so use that:

```
cd minutelens && ./gradlew --no-daemon :analysis:test
→ BUILD SUCCESSFUL; 28 tests, 0 failures, 0 skipped (from build/test-results XML)
  [reference] 200 cases, 373835 statuses/numbers compared, tolerance 1.0E-9
```
Generator output (from the same run, also `python3 analysis/reference/gen_cases.py --out /tmp/x.json`):
```
wrote 200 cases …
pearson vs statistics.correlation: 164 series checked, max |diff| = 2.220e-16; 79 horizon scores shown (not suppressed)
  R:crosses_session:intraday: 147   R:crosses_session:overnight: 253   R:ok: 1945   R:pending: 1583   R:unavailable: 732
  corr:CONSTANT_INPUT: 125   corr:INSUFFICIENT_NEWS_MINUTES: 482   corr:INSUFFICIENT_PAIRS: 414
  event:imprecise: 68   mixed:crosses_session: 30   mixed:ok: 302   mixed:pending: 149   mixed:unavailable: 84
```
The seeded cases cover:
- DST days: 2026-03-06 EST and 2026-03-09 EDT, and 2026-11-02 after the fall-back.
- An early close on 2026-11-27 and the 2026-11-26 holiday.
- Partial bars, corrected revisions, revision-tie partial copies, gaps, flat series, unaligned coverage, and duplicate
  clusters.

Sanity check that the agreement test can fail. Each sabotage was applied temporarily and then reverted:
- Revision-tie rule flipped in Kotlin `BarSeries` → the test failed.
- Kotlin Pearson r scaled by (1 + 1e-8) → the test failed.
- Tie rule flipped in the Python reference → the test failed.
- Python ȳ scaled by (1 + 1e-8) → the test still passed. Pearson r barely depends on a tiny mean shift, so this sabotage
  was too weak to be meaningful.

The cases file is regenerated on every test run into `analysis/build/reference-cases/random_cases.json` (about 24 MB,
git-ignored). The test needs `python3` on PATH. `MINUTELENS_SKIP_PY=1` skips it explicitly, and it then shows as
skipped, not passed.

Acceptance fixture (contract/fixtures/acceptance_example.json):
- Publication view: mixed [14:03Z, 14:04Z) = +2 %, B = 14:04Z, base = 102, R1 = +1 % OK. R5 is UNAVAILABLE with
  now = 15:00Z, because no 14:09 bar exists, and PENDING with now = 14:06:30Z.
- Receipt view: mixed [14:05Z, 14:06Z), B = 14:06Z, base = 103.3.
- Live count: 0, 0, 1 for the 14:03, 14:04 and 14:05 minutes. With asOf = 14:05:09.999Z every count is 0. With
  asOf = 14:05:10Z the story appears only in minute [14:05, 14:06).

## Contract ambiguities and how I resolved them (for the lead)
1. **"Session of B" for crossings.** I use the session of the baseline bar `[B−1m, B)`, i.e. the bar whose close is the
   base. A window crosses if any known minute in `[B, B+k)` has a different session or is closed, or if the baseline and
   end bars are on different New York dates (overnight). Consequences:
   - A story at exactly 09:30:00 ET has a pre-market baseline, so all its windows are `crosses_session`.
   - A story at exactly 16:00:00 ET: even R1 crosses.
   - A story at 09:30:20: the mixed candle crosses, the full windows are OK.

   This is deliberate: the baseline price really is a pre-market price.
2. **Which bars are "needed".** Only the two bars whose closes are used: the baseline bar and the end bar. A missing
   intermediate bar (for example during a halt) does not make R_k unavailable. It shows as a gap in the minute table.
   The lead agreed and added `missingInside` / `gapInside`.
3. **Status precedence:**
   1. pending if now < end;
   2. crosses_session;
   3. pending if a needed bar is partial;
   4. unavailable if a needed bar is missing;
   5. ok.

   Crossing beats missing. Without a calendar, a missing end bar outside the session can only be reported as
   unavailable, so pass a `MarketCalendar`.
4. **Overnight "reported separately"** is a separate `crossing = OVERNIGHT` label plus `crossSessionReturnPct`, filled
   only when both closes are final. With k ≤ 60 an overnight window normally ends while the market is closed, so that
   value is usually null.
5. **Minute-precision publication times.** RESOLVED by the lead: the conservative reading. [T, T+1m) is mixed and
   B = T+1m.
6. **Date-only stories with the RECEIPT reference.** RESOLVED by the lead: the receipt view is computed; only the
   publication view is imprecise.
7. **Clusters in counts.** Copies below the relevance threshold are dropped first (and, for correlation, copies with a
   date-only `published_at`). Each cluster is then counted once, in the minute of its earliest remaining
   `first_received_at`. A late syndicated copy never adds a count. Contract §10's wording ("cluster_ids whose
   first_received_at ∈ m") could be read as per copy, so please confirm.
8. **Revision ties.** The highest revision wins. On a tie, non-partial beats partial; otherwise the last one wins.
9. **Correlation denominator.** "Regular-session minutes" come from bars present with `session = regular`, or from the
   calendar when one is passed. Without a calendar, missing-bar minutes are invisible and coverage % is computed only
   over minutes that have bars. Exclusion order per minute is not covered → session crossing → missing/partial. All
   applicable suppression reasons are listed, not only the first.
10. **Constant detection.** All values exactly equal (not `Sxx == 0` after floating-point means), so that a repeated
    return such as 0.1 % is detected as constant.
11. **Correction to the brief.** In 2026, US DST started on **Sunday 2026-03-08**. 2026-03-09 is the first trading day
    on EDT (regular open 13:30Z, versus 14:30Z on Friday 2026-03-06). The DST test covers both days. The fixture's
    "EDT, UTC−4" description is correct.
12. **Coverage `partial`.** A provider entry with status `partial` covers its span minus its listed `gaps`. `outage` and
    `not_covered` never cover. A minute must be fully inside the covered span for every enabled provider.

## Open
- The library takes bars and stories as Kotlin objects. JSON → model mapping is the android-app's job; the test helper
  `TestSupport.kt` shows the mapping.
- Splits: the library uses whatever adjustment the bars carry. Mixing raw and split-adjusted bars in one series is
  the caller's responsibility to avoid. Each response declares `adjustment`.
- Halts are not modelled separately. They appear as gaps.

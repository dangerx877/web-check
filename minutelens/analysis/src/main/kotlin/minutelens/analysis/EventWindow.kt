package minutelens.analysis

import java.time.Instant

/** Contract §9 window status. */
enum class WindowStatus { OK, PENDING, UNAVAILABLE, CROSSES_SESSION }

/**
 * Return from close_at([from]) to close_at([to]).
 * [returnPct] is non-null only when [status] is OK. For CROSSES_SESSION, the cross-session value (if both closes are
 * final) is in [crossSessionReturnPct] so it can be shown separately, labelled with [crossing], never as a window return.
 */
data class IntervalReturn(
    val from: Instant,
    val to: Instant,
    val status: WindowStatus,
    val returnPct: Double?,
    val startClose: Double?,
    val endClose: Double?,
    val crossing: Crossing?,
    val crossSessionReturnPct: Double?,
    /**
     * Number of intermediate minutes `[m, m+60)` with `from <= m < to − 60s` (strictly between the baseline bar and the
     * end bar) that have already ended (`m + 60s <= now`) and have no bar at all. They do not change the status.
     */
    val missingInside: Int = 0,
) {
    /** True when the window contains missing minutes ("contains N missing minutes", N = [missingInside]). */
    val gapInside: Boolean get() = missingInside > 0
}

/** Mixed candle `[floor(t), ceil(t))`: contains trades from before and after the event. Never part of full windows. */
data class MixedCandle(
    val start: Instant,
    val end: Instant,
    val interval: IntervalReturn,
    val benchmark: IntervalReturn?,
    /** Volume of the mixed bar if present (any status). */
    val volume: Long?,
)

data class BenchmarkComparison(
    val interval: IntervalReturn,
    /** `R_k − R_k(bench)`; non-null only when both are OK. */
    val excessPct: Double?,
)

/** R_k for one horizon k (minutes). */
data class WindowReturn(
    val k: Int,
    val end: Instant,
    val interval: IntervalReturn,
    val benchmark: BenchmarkComparison?,
) {
    val status: WindowStatus get() = interval.status
    val returnPct: Double? get() = interval.returnPct
    val missingInside: Int get() = interval.missingInside
    val gapInside: Boolean get() = interval.gapInside
}

enum class BaselineStatus { OK, PENDING, UNAVAILABLE }

enum class RowStatus {
    /** Final or corrected bar present. */
    OK,
    /** Minute is in the past and no bar exists: an explicit gap, never filled. */
    GAP,
    /** Bar is still partial; not shown as final. */
    PARTIAL,
    /** Minute has not finished yet and no bar exists. */
    FUTURE,
}

/**
 * One row of the minute table / pre-trend. The row describes the bar `[barStart, barEnd)`; [close] is close_at(barEnd)
 * (null unless the bar is final/corrected), [pctVsBase] = 100 × (close / base − 1) when both are known.
 * [offset] = minutes from the baseline B to barEnd (row 0 is the baseline bar itself).
 */
data class MinuteRow(
    val offset: Int,
    val barStart: Instant,
    val barEnd: Instant,
    val status: RowStatus,
    val close: Double?,
    val pctVsBase: Double?,
    val volume: Long?,
    val session: Session?,
    val mixed: Boolean,
)

/** 30 bars before floor(t), and the return close_at(floor t − 30 min) → close_at(floor t). */
data class PreTrend(
    val rows: List<MinuteRow>,
    val interval: IntervalReturn,
)

data class EventWindowResult(
    val reference: EventReference?,
    val storyId: String?,
    /** The event time used (null when imprecise). Minute-precision times are the start of that minute. */
    val eventTime: Instant?,
    val precision: Precision,
    /** Date-only time: no windows are computed ("time unknown"). */
    val imprecise: Boolean,
    /** Source time only known to the minute; t is treated as the start of that minute. */
    val impreciseWithinMinute: Boolean,
    /** t exactly on a minute boundary: no mixed candle, B = t. */
    val onBoundary: Boolean,
    val mixed: MixedCandle?,
    val baselineBoundary: Instant?,
    val baselineStatus: BaselineStatus?,
    val baseClose: Double?,
    val benchmarkBaseClose: Double?,
    val windows: List<WindowReturn>,
    val preTrend: PreTrend?,
    val minuteTable: List<MinuteRow>,
    val notes: List<String>,
)

object EventWindow {
    val DEFAULT_HORIZONS: List<Int> = listOf(1, 5, 15, 30, 60)
    const val PRE_TREND_BARS: Int = 30
    const val TABLE_FROM: Int = -30
    const val TABLE_TO: Int = 60

    /** Event window for [story] anchored at its publication or first-receipt time (contract §9). */
    fun compute(
        series: BarSeries,
        story: Story,
        reference: EventReference,
        now: Instant,
        benchmark: BarSeries? = null,
        clock: SessionClock? = null,
        horizons: List<Int> = DEFAULT_HORIZONS,
    ): EventWindowResult {
        val stamp = when (reference) {
            EventReference.PUBLICATION -> story.publishedAt
            EventReference.RECEIPT -> Stamp(story.firstReceivedAt, Precision.MILLISECOND)
        }
        // Only the publication view depends on the publisher's time. first_received_at is our own ms timestamp, so the
        // receipt view is computed even when published_at is date-only.
        if (stamp.isImprecise) {
            return impreciseResult(reference, story.storyId, stamp.precision)
        }
        return computeAt(series, stamp, now, benchmark, clock, horizons).copy(reference = reference, storyId = story.storyId)
    }

    /** Event window at an arbitrary stamp (e.g. a tapped minute). */
    fun computeAt(
        series: BarSeries,
        stamp: Stamp,
        now: Instant,
        benchmark: BarSeries? = null,
        clock: SessionClock? = null,
        horizons: List<Int> = DEFAULT_HORIZONS,
    ): EventWindowResult {
        if (stamp.isImprecise) return impreciseResult(null, null, stamp.precision)
        require(horizons.all { it > 0 }) { "horizons must be positive" }
        val notes = mutableListOf<String>()
        val withinMinute = stamp.precision == Precision.MINUTE
        val t = if (withinMinute) floorMinute(stamp.utc) else stamp.utc
        if (withinMinute) {
            notes += "Source time is only known to the minute: the event happened somewhere in that minute, so its " +
                "candle is treated as mixed and the baseline is the close at the end of that minute."
        }

        // Minute precision: T means "somewhere in [T, T+1m)" -> that minute is the mixed candle and B = T + 1m.
        val floorT = floorMinute(t)
        val onBoundary = !withinMinute && floorT == t
        val b = if (withinMinute) floorT.plusSeconds(60) else ceilMinute(t)

        val mixed = if (onBoundary) null else {
            val bar = series.barAt(floorT)
            MixedCandle(
                start = floorT, end = b,
                interval = intervalReturn(series, floorT, b, now, clock),
                benchmark = benchmark?.let { intervalReturn(it, floorT, b, now, clock) },
                volume = bar?.volume,
            )
        }

        val baseLookup = series.lookupClose(b)
        val baseClose = (baseLookup as? CloseLookup.Final)?.close
        val baselineStatus = when {
            now < b -> BaselineStatus.PENDING
            baseLookup is CloseLookup.Partial -> BaselineStatus.PENDING
            baseLookup is CloseLookup.Missing -> BaselineStatus.UNAVAILABLE
            else -> BaselineStatus.OK
        }
        val benchBase = benchmark?.closeAt(b)

        val windows = horizons.map { k ->
            val end = b.plusSeconds(60L * k)
            val iv = intervalReturn(series, b, end, now, clock)
            val bc = benchmark?.let {
                val biv = intervalReturn(it, b, end, now, clock)
                val excess = if (iv.returnPct != null && biv.returnPct != null) iv.returnPct - biv.returnPct else null
                BenchmarkComparison(biv, excess)
            }
            WindowReturn(k, end, iv, bc)
        }

        val preStart = floorT.minusSeconds(60L * PRE_TREND_BARS)
        val preRows = (0 until PRE_TREND_BARS).map { i ->
            val start = preStart.plusSeconds(60L * i)
            row(series, start, b, baseClose, now, mixedStart = null)
        }
        val preTrend = PreTrend(preRows, intervalReturn(series, preStart, floorT, now, clock))

        val table = (TABLE_FROM..TABLE_TO).map { off ->
            val barEnd = b.plusSeconds(60L * off)
            row(series, barEnd.minusSeconds(60), b, baseClose, now, mixedStart = mixed?.start)
        }

        if (windows.any { it.status == WindowStatus.CROSSES_SESSION }) {
            notes += "Some windows leave the session of the baseline; they are shown separately and not as returns."
        }
        return EventWindowResult(
            reference = null, storyId = null, eventTime = t, precision = stamp.precision,
            imprecise = false, impreciseWithinMinute = withinMinute, onBoundary = onBoundary,
            mixed = mixed, baselineBoundary = b, baselineStatus = baselineStatus, baseClose = baseClose,
            benchmarkBaseClose = benchBase, windows = windows, preTrend = preTrend, minuteTable = table, notes = notes,
        )
    }

    private fun impreciseResult(reference: EventReference?, storyId: String?, precision: Precision) = EventWindowResult(
        reference = reference, storyId = storyId, eventTime = null, precision = precision, imprecise = true,
        impreciseWithinMinute = false, onBoundary = false, mixed = null, baselineBoundary = null,
        baselineStatus = null, baseClose = null, benchmarkBaseClose = null, windows = emptyList(), preTrend = null,
        minuteTable = emptyList(),
        notes = listOf("Time unknown: the story has a date-only timestamp, so no minute windows are computed."),
    )

    private fun row(series: BarSeries, start: Instant, b: Instant, base: Double?, now: Instant, mixedStart: Instant?): MinuteRow {
        val end = start.plusSeconds(60)
        val bar = series.barAt(start)
        val status = when {
            bar == null -> if (now < end) RowStatus.FUTURE else RowStatus.GAP
            !bar.status.isUsable -> RowStatus.PARTIAL
            else -> RowStatus.OK
        }
        val close = if (status == RowStatus.OK) bar!!.close else null
        val offset = Math.floorDiv(end.epochSecond - b.epochSecond, 60L).toInt()
        return MinuteRow(
            offset = offset, barStart = start, barEnd = end, status = status, close = close,
            pctVsBase = if (close != null && base != null) pctReturn(base, close) else null,
            volume = if (status == RowStatus.OK) bar!!.volume else null,
            session = bar?.session, mixed = mixedStart == start,
        )
    }
}

/**
 * Return from close_at([a]) to close_at([b]) with the contract §9 status, in this precedence:
 * 1. PENDING if now < b (the end bar has not finished);
 * 2. CROSSES_SESSION if the window leaves the baseline bar's session ([detectCrossing]);
 * 3. PENDING if either needed bar is partial;
 * 4. UNAVAILABLE if either needed bar is missing;
 * 5. OK.
 */
fun intervalReturn(series: BarSeries, a: Instant, b: Instant, now: Instant, clock: SessionClock? = null): IntervalReturn {
    require(a < b) { "interval must have a < b" }
    val sl = series.lookupClose(a)
    val el = series.lookupClose(b)
    val s = (sl as? CloseLookup.Final)?.close
    val e = (el as? CloseLookup.Final)?.close
    var missingInside = 0
    var m = a
    val lastInside = b.minusSeconds(60)
    while (m < lastInside) {
        if (series.barAt(m) == null && !now.isBefore(m.plusSeconds(60))) missingInside++
        m = m.plusSeconds(60)
    }
    fun result(st: WindowStatus, crossing: Crossing? = null, cross: Double? = null) = IntervalReturn(
        a, b, st, if (st == WindowStatus.OK) pctReturn(s!!, e!!) else null,
        s, if (now < b) null else e, crossing, cross, missingInside,
    )
    if (now < b) return result(WindowStatus.PENDING)
    val crossing = detectCrossing(series, a, b, clock)
    if (crossing != null) {
        return result(WindowStatus.CROSSES_SESSION, crossing, if (s != null && e != null) pctReturn(s, e) else null)
    }
    if (sl is CloseLookup.Partial || el is CloseLookup.Partial) return result(WindowStatus.PENDING)
    if (s == null || e == null) return result(WindowStatus.UNAVAILABLE)
    return result(WindowStatus.OK)
}

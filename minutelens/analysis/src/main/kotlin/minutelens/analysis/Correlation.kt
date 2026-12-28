package minutelens.analysis

import java.time.Instant
import kotlin.math.sqrt

enum class SuppressionReason(val explanation: String) {
    INSUFFICIENT_PAIRS("Fewer valid minute pairs than the documented minimum."),
    INSUFFICIENT_NEWS_MINUTES("Fewer news-bearing minutes than the documented minimum."),
    CONSTANT_INPUT("News counts or returns are constant, so a correlation is undefined."),
}

data class HorizonCorrelation(
    /** Horizon h in minutes. */
    val horizon: Int,
    /** Number of valid (count, return) pairs. */
    val n: Int,
    /** Valid pairs whose count > 0. */
    val newsBearingMinutes: Int,
    /** Pearson r, or null when suppressed. */
    val r: Double?,
    /** Empty when r is shown; otherwise every reason that applies, in enum order. */
    val suppressed: List<SuppressionReason>,
    val explanation: String,
    val excludedNotCovered: Int,
    val excludedSessionCrossing: Int,
    val excludedMissingOrPartial: Int,
)

data class CorrelationResult(
    val range: TimeInterval,
    /** Regular-session minutes considered (from bars present, or the calendar when given). */
    val regularMinutes: Int,
    /** Regular-session minutes that were confirmed covered. */
    val coveredMinutes: Int,
    /** 100 × coveredMinutes / regularMinutes, or null if there are no regular minutes. */
    val coveragePct: Double?,
    val minRelevance: Double,
    val minPairs: Int,
    val minNewsMinutes: Int,
    val horizons: List<HorizonCorrelation>,
    val limitations: String,
)

/** Pearson r with suppression info. */
data class PearsonResult(val r: Double?, val constantX: Boolean, val constantY: Boolean)

object Correlation {
    val DEFAULT_HORIZONS: List<Int> = listOf(1, 5, 15)
    const val DEFAULT_MIN_PAIRS: Int = 30
    const val DEFAULT_MIN_NEWS_MINUTES: Int = 5

    const val LIMITATIONS: String =
        "Each pair compares the number of newly received stories in one minute with the price change over the " +
            "following minutes. Windows of neighbouring minutes overlap, so samples are autocorrelated and this is " +
            "not a significance test. Correlation describes co-occurrence only: it does not show that news caused a " +
            "price change, and it is not a trading signal. Minutes without confirmed news coverage, missing or " +
            "partial bars, and windows that leave the regular session are excluded."

    /**
     * Contract §10. For each regular-session minute m = [s, s+60) with s in [range.start, range.end):
     * n_m = unique cluster_ids (relevance >= [minRelevance], non-date-only publication time) first received in m;
     * r_m(h) = 100 × (close_at(s+60+h) / close_at(s+60) − 1).
     * A minute is excluded (in this order) if it is not confirmed covered, if the window crosses the session
     * ([detectCrossing]), or if a needed bar (the bar m itself or the bar ending at s+60+h) is missing or partial.
     */
    fun compute(
        series: BarSeries,
        stories: Iterable<Story>,
        coverage: NewsCoverage,
        range: TimeInterval,
        horizons: List<Int> = DEFAULT_HORIZONS,
        minRelevance: Double = 0.0,
        minPairs: Int = DEFAULT_MIN_PAIRS,
        minNewsMinutes: Int = DEFAULT_MIN_NEWS_MINUTES,
        clock: SessionClock? = null,
    ): CorrelationResult {
        require(horizons.all { it > 0 }) { "horizons must be positive" }
        val counts = HashMap<Instant, Int>()
        for ((_, t) in clusterFirstReceipt(stories, minRelevance) { !it.publishedAt.isImprecise }) {
            val m = floorMinute(t)
            counts[m] = (counts[m] ?: 0) + 1
        }

        val regular = ArrayList<Instant>()
        var s = ceilMinute(range.start)
        while (s < range.end) {
            val sess = series.barAt(s)?.session ?: clock?.sessionAt(s)
            if (sess == Session.REGULAR) regular += s
            s = s.plusSeconds(60)
        }
        val covered = regular.count { coverage.isCovered(it) }

        val results = horizons.map { h ->
            val xs = ArrayList<Double>(); val ys = ArrayList<Double>()
            var notCovered = 0; var crossing = 0; var missing = 0; var news = 0
            for (m in regular) {
                if (!coverage.isCovered(m)) { notCovered++; continue }
                val a = m.plusSeconds(60)
                val b = a.plusSeconds(60L * h)
                if (detectCrossing(series, a, b, clock) != null) { crossing++; continue }
                val c0 = series.closeAt(a); val c1 = series.closeAt(b)
                if (c0 == null || c1 == null) { missing++; continue }
                val n = counts[m] ?: 0
                if (n > 0) news++
                xs += n.toDouble(); ys += pctReturn(c0, c1)
            }
            val reasons = ArrayList<SuppressionReason>()
            if (xs.size < minPairs) reasons += SuppressionReason.INSUFFICIENT_PAIRS
            if (news < minNewsMinutes) reasons += SuppressionReason.INSUFFICIENT_NEWS_MINUTES
            val p = pearson(xs, ys)
            if (xs.size >= 2 && (p.constantX || p.constantY)) reasons += SuppressionReason.CONSTANT_INPUT
            if (xs.size < 2 && SuppressionReason.INSUFFICIENT_PAIRS !in reasons) reasons += SuppressionReason.INSUFFICIENT_PAIRS
            val explanation = if (reasons.isEmpty()) {
                "Pearson r over $news news-bearing minutes among ${xs.size} valid pairs, horizon $h min."
            } else buildString {
                append("Score suppressed: ")
                append(reasons.joinToString(" ") { r ->
                    when (r) {
                        SuppressionReason.INSUFFICIENT_PAIRS -> "Only ${xs.size} valid pairs (minimum $minPairs)."
                        SuppressionReason.INSUFFICIENT_NEWS_MINUTES -> "Only $news news-bearing minutes (minimum $minNewsMinutes)."
                        SuppressionReason.CONSTANT_INPUT -> when {
                            p.constantX && p.constantY -> "News counts and returns are both constant."
                            p.constantX -> "News counts are constant."
                            else -> "Returns are constant."
                        }
                    }
                })
            }
            HorizonCorrelation(
                horizon = h, n = xs.size, newsBearingMinutes = news,
                r = if (reasons.isEmpty()) p.r else null, suppressed = reasons, explanation = explanation,
                excludedNotCovered = notCovered, excludedSessionCrossing = crossing, excludedMissingOrPartial = missing,
            )
        }
        return CorrelationResult(
            range = range, regularMinutes = regular.size, coveredMinutes = covered,
            coveragePct = if (regular.isEmpty()) null else 100.0 * covered / regular.size,
            minRelevance = minRelevance, minPairs = minPairs, minNewsMinutes = minNewsMinutes,
            horizons = results, limitations = LIMITATIONS,
        )
    }

    /**
     * Pearson r with a two-pass algorithm (means first, then centred sums), which avoids the cancellation of the
     * one-pass Σxy − n·x̄·ȳ form. A series is constant when all values are exactly equal; r is then null.
     * The result is clamped to [−1, 1].
     */
    fun pearson(xs: List<Double>, ys: List<Double>): PearsonResult {
        require(xs.size == ys.size) { "length mismatch" }
        val n = xs.size
        if (n == 0) return PearsonResult(null, constantX = true, constantY = true)
        val cx = xs.all { it == xs[0] }
        val cy = ys.all { it == ys[0] }
        if (n < 2 || cx || cy) return PearsonResult(null, cx, cy)
        var mx = 0.0; var my = 0.0
        for (i in 0 until n) { mx += xs[i]; my += ys[i] }
        mx /= n; my /= n
        var sxy = 0.0; var sxx = 0.0; var syy = 0.0
        for (i in 0 until n) {
            val dx = xs[i] - mx; val dy = ys[i] - my
            sxy += dx * dy; sxx += dx * dx; syy += dy * dy
        }
        if (sxx == 0.0 || syy == 0.0) return PearsonResult(null, sxx == 0.0, syy == 0.0)
        val r = sxy / (sqrt(sxx) * sqrt(syy))
        return PearsonResult(r.coerceIn(-1.0, 1.0), constantX = false, constantY = false)
    }
}

package minutelens.analysis

import java.time.Instant

enum class CoverageStatus { COVERED, PARTIAL, OUTAGE, NOT_COVERED;
    companion object { fun parse(s: String): CoverageStatus = valueOf(s.trim().uppercase()) }
}

data class CoverageGap(val start: Instant, val end: Instant, val reason: String = "")

/** One entry of contract §6 `/v1/coverage` (news kind). */
data class CoverageEntry(
    val provider: String,
    val from: Instant,
    val to: Instant,
    val status: CoverageStatus,
    val gaps: List<CoverageGap> = emptyList(),
)

data class TimeInterval(val start: Instant, val end: Instant) {
    init { require(!end.isBefore(start)) { "end before start" } }
}

/**
 * Which minutes are "confirmed covered" (contract §6): a minute `[s, s+60)` is covered only if it lies wholly inside
 * the confirmed intervals.
 */
class NewsCoverage private constructor(private val merged: List<TimeInterval>) {

    fun isCovered(minuteStart: Instant): Boolean {
        val end = minuteStart.plusSeconds(60)
        return merged.any { it.start <= minuteStart && end <= it.end }
    }

    val intervals: List<TimeInterval> get() = merged

    companion object {
        /** Nothing confirmed covered. */
        val NONE: NewsCoverage get() = NewsCoverage(emptyList())

        /** Coverage from already-confirmed intervals. */
        fun ofIntervals(intervals: Iterable<TimeInterval>): NewsCoverage = NewsCoverage(merge(intervals))

        /**
         * Coverage from `/v1/coverage` news entries. A minute is covered only if, for **every** provider in
         * [enabledProviders] (default: every provider that appears in [entries]), some entry with status `covered` or
         * `partial` contains the whole minute and none of that entry's gaps overlaps it. `outage` and `not_covered`
         * never cover.
         */
        fun fromProviders(entries: List<CoverageEntry>, enabledProviders: Set<String>? = null): NewsCoverage {
            val providers = enabledProviders ?: entries.map { it.provider }.toSet()
            if (providers.isEmpty()) return NewsCoverage(emptyList())
            var acc: List<TimeInterval>? = null
            for (p in providers) {
                val pIntervals = merge(entries.filter {
                    it.provider == p && (it.status == CoverageStatus.COVERED || it.status == CoverageStatus.PARTIAL)
                }.flatMap { subtractGaps(TimeInterval(it.from, it.to), it.gaps) })
                acc = if (acc == null) pIntervals else intersect(acc, pIntervals)
            }
            return NewsCoverage(acc ?: emptyList())
        }

        private fun merge(intervals: Iterable<TimeInterval>): List<TimeInterval> {
            val sorted = intervals.filter { it.end > it.start }.sortedBy { it.start }
            val out = ArrayList<TimeInterval>()
            for (iv in sorted) {
                val last = out.lastOrNull()
                if (last != null && iv.start <= last.end) {
                    if (iv.end > last.end) out[out.size - 1] = TimeInterval(last.start, iv.end)
                } else out += iv
            }
            return out
        }

        private fun subtractGaps(iv: TimeInterval, gaps: List<CoverageGap>): List<TimeInterval> {
            var pieces = listOf(iv)
            for (g in gaps) {
                pieces = pieces.flatMap { p ->
                    if (g.end <= p.start || g.start >= p.end) listOf(p)
                    else listOfNotNull(
                        if (g.start > p.start) TimeInterval(p.start, g.start) else null,
                        if (g.end < p.end) TimeInterval(g.end, p.end) else null,
                    )
                }
            }
            return pieces
        }

        private fun intersect(a: List<TimeInterval>, b: List<TimeInterval>): List<TimeInterval> {
            val out = ArrayList<TimeInterval>()
            for (x in a) for (y in b) {
                val s = maxOf(x.start, y.start); val e = minOf(x.end, y.end)
                if (e > s) out += TimeInterval(s, e)
            }
            return merge(out)
        }
    }
}

package minutelens.analysis

import java.time.Instant

/** What [BarSeries.closeAt] found for a boundary, so callers can tell missing from partial. */
sealed interface CloseLookup {
    data class Final(val bar: Bar) : CloseLookup {
        val close: Double get() = bar.close
    }
    data class Partial(val bar: Bar) : CloseLookup
    data object Missing : CloseLookup
}

/**
 * One instrument's 1-minute bars indexed by start.
 *
 * Duplicates (same start): the highest `revision` wins. On a revision tie a non-partial bar beats a partial bar;
 * otherwise the later bar in input order wins. Missing minutes stay missing — there is no filling of any kind.
 */
class BarSeries(bars: Iterable<Bar>) {
    private val byStart: java.util.TreeMap<Instant, Bar> = java.util.TreeMap()

    init {
        for (b in bars) {
            val cur = byStart[b.start]
            if (cur == null || wins(b, cur)) byStart[b.start] = b
        }
    }

    private fun wins(candidate: Bar, current: Bar): Boolean = when {
        candidate.revision != current.revision -> candidate.revision > current.revision
        candidate.status.isUsable != current.status.isUsable -> candidate.status.isUsable
        else -> true
    }

    /** All retained bars in start order. */
    val bars: List<Bar> get() = byStart.values.toList()

    val size: Int get() = byStart.size

    /** The retained bar labelled [start] (any status), or null if absent. */
    fun barAt(start: Instant): Bar? = byStart[start]

    /** The retained bar whose `end == boundary` (any status), or null. */
    fun barEndingAt(boundary: Instant): Bar? = byStart[boundary.minusSeconds(60)]

    /** Contract §2 close_at with the reason when unusable. */
    fun lookupClose(boundary: Instant): CloseLookup {
        val b = barEndingAt(boundary) ?: return CloseLookup.Missing
        return if (b.status.isUsable) CloseLookup.Final(b) else CloseLookup.Partial(b)
    }

    /**
     * close_at(B): close of the bar whose end == [boundary], only if that bar is final or corrected.
     * Returns null for a missing or partial bar.
     */
    fun closeAt(boundary: Instant): Double? = (lookupClose(boundary) as? CloseLookup.Final)?.close

    companion object {
        val EMPTY = BarSeries(emptyList())
    }
}

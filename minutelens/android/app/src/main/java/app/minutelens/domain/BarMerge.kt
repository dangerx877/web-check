package app.minutelens.domain

import app.minutelens.data.WireBar
import java.time.Instant

/**
 * Merges bar updates (stream, backfill, corrections) into a sorted list. Same start: a higher revision wins; on a
 * tie a final/corrected bar replaces a partial one. Missing minutes stay missing — nothing is ever filled.
 */
object BarMerge {
    fun merge(existing: List<WireBar>, incoming: List<WireBar>): List<WireBar> {
        val map = java.util.TreeMap<Instant, WireBar>()
        existing.forEach { map[it.start] = it }
        incoming.forEach { b ->
            val cur = map[b.start]
            if (cur == null || wins(b, cur)) map[b.start] = b
        }
        return map.values.toList()
    }

    private fun wins(c: WireBar, cur: WireBar): Boolean = when {
        c.revision != cur.revision -> c.revision > cur.revision
        (c.status == "partial") != (cur.status == "partial") -> c.status != "partial"
        else -> true
    }

    /** Start of the backfill window after a reconnect: the last final bar's start (re-fetch it and everything after). */
    fun backfillFrom(bars: List<WireBar>, fallback: Instant): Instant =
        bars.lastOrNull { it.status != "partial" }?.start ?: fallback
}

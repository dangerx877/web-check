package app.minutelens.domain

import app.minutelens.data.WireBar
import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.Instant

class BarMergeTest {
    private fun bar(min: Int, close: Double, status: String = "final", rev: Int = 0): WireBar {
        val s = Instant.parse("2026-03-09T14:00:00Z").plusSeconds(60L * min)
        return WireBar("X", s, s.plusSeconds(60), close, close, close, close, 1, status = status, revision = rev)
    }

    @Test fun finalReplacesPartialAndHigherRevisionWins() {
        val merged = BarMerge.merge(listOf(bar(0, 1.0), bar(1, 2.0, "partial")), listOf(bar(1, 2.5), bar(0, 0.9, "corrected", 1), bar(0, 5.0, "final", 0)))
        assertEquals(listOf(0.9, 2.5), merged.map { it.close })
    }

    @Test fun gapsStayGaps() {
        val merged = BarMerge.merge(listOf(bar(0, 1.0)), listOf(bar(3, 2.0)))
        assertEquals(2, merged.size)
    }

    @Test fun backfillStartsAtLastFinalBar() {
        assertEquals(bar(1, 1.0).start, BarMerge.backfillFrom(listOf(bar(0, 1.0), bar(1, 1.0), bar(2, 1.0, "partial")), Instant.EPOCH))
    }
}

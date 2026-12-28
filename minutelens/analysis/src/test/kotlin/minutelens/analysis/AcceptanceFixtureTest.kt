package minutelens.analysis

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

/** Contract §9 acceptance example, read from contract/fixtures/acceptance_example.json. */
class AcceptanceFixtureTest {
    private val fixture = readJson(File(analysisDir(), "../contract/fixtures/acceptance_example.json").canonicalFile)
    private val series = BarSeries(fixture["bars"]!!.arr().map(::barFromJson))
    private val story = storyFromJson(fixture["story"]!!)
    private val expected = fixture["expected"]!!
    private val eps = 1e-9

    @Test
    fun `closes at the boundaries are 100, 102, 103_02`() {
        assertEquals(100.0, series.closeAt(inst("2026-03-09T14:03:00Z")))
        assertEquals(102.0, series.closeAt(inst("2026-03-09T14:04:00Z")))
        assertEquals(103.02, series.closeAt(inst("2026-03-09T14:05:00Z")))
    }

    @Test
    fun `publication view - mixed candle +2 percent and R1 +1 percent`() {
        val exp = expected["publication"]!!
        // Long after the last bar: R5 needs the 14:09 close, which is absent -> unavailable.
        val r = EventWindow.compute(series, story, EventReference.PUBLICATION, now = inst("2026-03-09T15:00:00Z"))
        val mixed = assertNotNull(r.mixed).let { r.mixed!! }
        assertEquals(inst(exp["mixed"]!!["start"]!!.str()), mixed.start)
        assertEquals(inst(exp["mixed"]!!["end"]!!.str()), mixed.end)
        assertEquals(WindowStatus.OK, mixed.interval.status)
        assertEquals(exp["mixed"]!!["return_pct"].dbl()!!, mixed.interval.returnPct!!, eps)
        assertEquals(inst(exp["baseline_boundary"]!!.str()), r.baselineBoundary)
        assertEquals(exp["baseline_close"].dbl()!!, r.baseClose!!, 0.0)
        val r1 = r.windows.first { it.k == 1 }
        assertEquals(WindowStatus.OK, r1.status)
        assertEquals(exp["R"]!!["1"]!!["return_pct"].dbl()!!, r1.returnPct!!, eps)
        val r5 = r.windows.first { it.k == 5 }
        assertEquals(WindowStatus.UNAVAILABLE, r5.status)
        assertNull(r5.returnPct)
        // The mixed candle is not one of the full windows and is flagged in the minute table.
        assertTrue(r.windows.none { it.interval.from == mixed.start })
        val mixedRow = r.minuteTable.single { it.mixed }
        assertEquals(mixed.start, mixedRow.barStart)
        assertEquals(0, mixedRow.offset)
        assertEquals(false, r.imprecise)
        assertEquals(false, r.onBoundary)
    }

    @Test
    fun `publication view - R5 is pending while 14_09 is in the future`() {
        val r = EventWindow.compute(series, story, EventReference.PUBLICATION, now = inst("2026-03-09T14:06:30Z"))
        assertEquals(WindowStatus.PENDING, r.windows.first { it.k == 5 }.status)
        assertEquals(WindowStatus.OK, r.windows.first { it.k == 1 }.status)
    }

    @Test
    fun `receipt view - mixed 10_05-10_06 and baseline is the 10_06 close`() {
        val exp = expected["receipt"]!!
        val r = EventWindow.compute(series, story, EventReference.RECEIPT, now = inst("2026-03-09T16:00:00Z"))
        val mixed = r.mixed!!
        assertEquals(inst(exp["mixed"]!!["start"]!!.str()), mixed.start)
        assertEquals(inst(exp["mixed"]!!["end"]!!.str()), mixed.end)
        assertEquals(100.0 * (103.3 / 103.02 - 1.0), mixed.interval.returnPct!!, eps)
        assertEquals(inst(exp["baseline_boundary"]!!.str()), r.baselineBoundary)
        assertEquals(exp["baseline_close"].dbl()!!, r.baseClose!!, 0.0)
        assertEquals(BaselineStatus.OK, r.baselineStatus)
        // No bar after 14:06 in the fixture: every full window is unavailable, never filled.
        assertTrue(r.windows.all { it.status == WindowStatus.UNAVAILABLE })
    }

    @Test
    fun `live news count - not before 10_05`() {
        val exp = expected["live_news_count"]!!.obj()
        val from = inst("2026-03-09T14:03:00Z"); val to = inst("2026-03-09T14:06:00Z")
        val later = newsCountByMinute(listOf(story), from, to, asOf = inst("2026-03-09T14:30:00Z"))
        for ((minute, count) in exp) {
            assertEquals(count.lng().toInt(), later.single { it.start == inst(minute) }.count, minute)
        }
        // Just before receipt (10:05:09.999 ET) the story is not counted anywhere.
        val before = newsCountByMinute(listOf(story), from, to, asOf = inst("2026-03-09T14:05:09.999Z"))
        assertTrue(before.all { it.count == 0 })
        assertEquals(false, before.last().complete)
        // At the receipt instant it appears in [10:05, 10:06) only.
        val at = newsCountByMinute(listOf(story), from, to, asOf = inst("2026-03-09T14:05:10Z"))
        assertEquals(listOf(0, 0, 1), at.map { it.count })
    }
}

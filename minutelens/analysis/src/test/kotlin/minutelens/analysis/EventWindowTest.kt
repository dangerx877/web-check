package minutelens.analysis

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.LocalDate

class EventWindowTest {
    private val eps = 1e-9
    private val late = inst("2026-03-10T12:00:00Z")

    private fun story(utc: String, precision: Precision = Precision.SECOND, received: String = utc) =
        Story("s", "c", Stamp(inst(utc), precision), inst(received))

    private fun linear(from: String, n: Int, start: Double = 100.0, step: Double = 1.0, session: Session = Session.REGULAR) =
        BarBuilder().run(from, *DoubleArray(n) { start + it * step }, session = session)

    @Test
    fun `event exactly on a boundary has no mixed candle and B = t`() {
        val s = linear("14:00", 20).series()
        val r = EventWindow.compute(s, story("2026-03-09T14:04:00Z"), EventReference.PUBLICATION, late)
        assertTrue(r.onBoundary)
        assertNull(r.mixed)
        assertEquals(inst("2026-03-09T14:04:00Z"), r.baselineBoundary)
        assertEquals(103.0, r.baseClose) // close of [14:03, 14:04)
        assertEquals(100.0 * (104.0 / 103.0 - 1), r.windows[0].returnPct!!, eps)
        assertTrue(r.minuteTable.none { it.mixed })
        // Pre-trend = 30 bars before floor(t) = t.
        assertEquals(inst("2026-03-09T13:34:00Z"), r.preTrend!!.rows.first().barStart)
        assertEquals(inst("2026-03-09T14:03:00Z"), r.preTrend!!.rows.last().barStart)
    }

    @Test
    fun `missing bar makes the window unavailable and the table shows a gap`() {
        val b = linear("14:00", 20)
        b.bars.removeIf { it.start == inst("2026-03-09T14:05:00Z") }
        val r = EventWindow.compute(b.series(), story("2026-03-09T14:00:30Z"), EventReference.PUBLICATION, late)
        assertEquals(inst("2026-03-09T14:01:00Z"), r.baselineBoundary)
        assertEquals(WindowStatus.OK, r.windows.first { it.k == 1 }.status)
        val r5 = r.windows.first { it.k == 5 } // needs close_at(14:06) = bar [14:05, 14:06)
        assertEquals(WindowStatus.UNAVAILABLE, r5.status)
        assertNull(r5.returnPct)
        val gap = r.minuteTable.single { it.barStart == inst("2026-03-09T14:05:00Z") }
        assertEquals(RowStatus.GAP, gap.status)
        assertNull(gap.close); assertNull(gap.pctVsBase); assertNull(gap.volume)
    }

    @Test
    fun `missing intermediate bars are counted but keep the status ok`() {
        val b = linear("14:00", 70)
        b.bars.removeIf { it.start == inst("2026-03-09T14:03:00Z") || it.start == inst("2026-03-09T14:20:00Z") }
        val r = EventWindow.compute(b.series(), story("2026-03-09T14:00:30Z"), EventReference.PUBLICATION, late)
        // B = 14:01; R5 = close_at(14:06) / close_at(14:01): intermediate bars start 14:01..14:04
        val r5 = r.windows.first { it.k == 5 }
        assertEquals(WindowStatus.OK, r5.status)
        assertEquals(1, r5.missingInside)
        assertTrue(r5.gapInside)
        val r1 = r.windows.first { it.k == 1 }
        assertEquals(0, r1.missingInside); assertFalse(r1.gapInside)
        assertEquals(2, r.windows.first { it.k == 30 }.missingInside)
        assertEquals(WindowStatus.OK, r.windows.first { it.k == 30 }.status)
        // A missing end bar is not "inside": it makes the window unavailable instead.
        val r3 = intervalReturn(b.series(), inst("2026-03-09T14:01:00Z"), inst("2026-03-09T14:04:00Z"), late)
        assertEquals(WindowStatus.UNAVAILABLE, r3.status)
        assertEquals(0, r3.missingInside)
        // Minutes that have not ended yet are not counted as missing.
        val early = intervalReturn(b.series(), inst("2026-03-09T14:01:00Z"), inst("2026-03-09T15:01:00Z"), inst("2026-03-09T14:10:00Z"))
        assertEquals(WindowStatus.PENDING, early.status)
        assertEquals(1, early.missingInside)
    }

    @Test
    fun `future window is pending`() {
        val s = linear("14:00", 4).series() // bars through [14:03, 14:04)
        val r = EventWindow.compute(s, story("2026-03-09T14:00:30Z"), EventReference.PUBLICATION, inst("2026-03-09T14:04:10Z"))
        assertEquals(WindowStatus.OK, r.windows.first { it.k == 1 }.status)
        assertEquals(WindowStatus.PENDING, r.windows.first { it.k == 5 }.status)
        assertEquals(WindowStatus.PENDING, r.windows.first { it.k == 60 }.status)
        val future = r.minuteTable.single { it.barStart == inst("2026-03-09T14:10:00Z") }
        assertEquals(RowStatus.FUTURE, future.status)
        // Baseline itself pending when the event has just happened.
        val r2 = EventWindow.compute(s, story("2026-03-09T14:04:05Z"), EventReference.PUBLICATION, inst("2026-03-09T14:04:10Z"))
        assertEquals(BaselineStatus.PENDING, r2.baselineStatus)
        assertEquals(WindowStatus.PENDING, r2.mixed!!.interval.status)
    }

    @Test
    fun `partial bar is never used as final`() {
        val b = linear("14:00", 3)
        b.bar("14:03", 999.0, status = BarStatus.PARTIAL)
        val s = b.series()
        assertNull(s.closeAt(inst("2026-03-09T14:04:00Z")))
        assertTrue(s.lookupClose(inst("2026-03-09T14:04:00Z")) is CloseLookup.Partial)
        val now = inst("2026-03-09T14:04:30Z") // even after the minute ended, a partial bar stays pending
        val r = EventWindow.compute(s, story("2026-03-09T14:02:30Z"), EventReference.PUBLICATION, now)
        assertEquals(WindowStatus.PENDING, r.windows.first { it.k == 1 }.status)
        val row = r.minuteTable.single { it.barStart == inst("2026-03-09T14:03:00Z") }
        assertEquals(RowStatus.PARTIAL, row.status)
        assertNull(row.close)
        // Same revision: the final copy beats the partial copy in either input order.
        val f = Bar(inst("2026-03-09T14:03:00Z"), inst("2026-03-09T14:04:00Z"), 1.0, 1.0, 1.0, 103.0, 5, Session.REGULAR, BarStatus.FINAL)
        val p = f.copy(close = 999.0, status = BarStatus.PARTIAL)
        assertEquals(103.0, BarSeries(listOf(f, p)).closeAt(inst("2026-03-09T14:04:00Z")))
        assertEquals(103.0, BarSeries(listOf(p, f)).closeAt(inst("2026-03-09T14:04:00Z")))
    }

    @Test
    fun `corrected bar with higher revision wins regardless of order`() {
        val orig = Bar(inst("2026-03-09T14:03:00Z"), inst("2026-03-09T14:04:00Z"), 1.0, 1.0, 1.0, 101.0, 5, Session.REGULAR, BarStatus.FINAL, 0)
        val corr = orig.copy(close = 105.0, status = BarStatus.CORRECTED, revision = 1)
        val b = inst("2026-03-09T14:04:00Z")
        assertEquals(105.0, BarSeries(listOf(orig, corr)).closeAt(b))
        assertEquals(105.0, BarSeries(listOf(corr, orig)).closeAt(b))
        assertEquals(1, BarSeries(listOf(corr, orig)).size)
    }

    @Test
    fun `window crossing 16_00 ET is crosses_session and reported separately`() {
        // 2026-03-09 is EDT: 16:00 ET = 20:00Z.
        val b = linear("19:30", 30, session = Session.REGULAR)
        b.run("20:00", *DoubleArray(30) { 200.0 + it }, session = Session.POST)
        val s = b.series()
        val r = EventWindow.compute(s, story("2026-03-09T19:58:30Z"), EventReference.PUBLICATION, late)
        assertEquals(inst("2026-03-09T19:59:00Z"), r.baselineBoundary)
        assertEquals(WindowStatus.OK, r.windows.first { it.k == 1 }.status) // [19:59,20:00) still regular
        val r5 = r.windows.first { it.k == 5 }
        assertEquals(WindowStatus.CROSSES_SESSION, r5.status)
        assertEquals(Crossing.INTRADAY, r5.interval.crossing)
        assertNull(r5.returnPct)
        assertEquals(100.0 * (203.0 / 128.0 - 1), r5.interval.crossSessionReturnPct!!, eps)
        // Event exactly at 16:00: baseline bar is the last regular bar, so even R1 crosses.
        val atClose = EventWindow.compute(s, story("2026-03-09T20:00:00Z"), EventReference.PUBLICATION, late)
        assertTrue(atClose.windows.all { it.status == WindowStatus.CROSSES_SESSION })
    }

    @Test
    fun `crossing detected from the calendar when post-market bars are absent`() {
        val s = linear("19:30", 30).series()
        val cal = MarketCalendar(listOf(day(LocalDate.of(2026, 3, 9), edt = true)))
        val noCal = EventWindow.compute(s, story("2026-03-09T19:58:30Z"), EventReference.PUBLICATION, late)
        assertEquals(WindowStatus.UNAVAILABLE, noCal.windows.first { it.k == 5 }.status)
        val withCal = EventWindow.compute(s, story("2026-03-09T19:58:30Z"), EventReference.PUBLICATION, late, clock = cal)
        assertEquals(WindowStatus.CROSSES_SESSION, withCal.windows.first { it.k == 5 }.status)
        assertNull(withCal.windows.first { it.k == 5 }.interval.crossSessionReturnPct)
    }

    @Test
    fun `DST - regular open is 14_30Z on 2026-03-06 (EST) and 13_30Z on 2026-03-09 (EDT)`() {
        val cal = MarketCalendar(listOf(day(LocalDate.of(2026, 3, 6), edt = false), day(LocalDate.of(2026, 3, 9), edt = true)))
        assertEquals(Session.PRE, cal.sessionAt(inst("2026-03-06T14:29:00Z")))
        assertEquals(Session.REGULAR, cal.sessionAt(inst("2026-03-06T14:30:00Z")))
        assertEquals(Session.PRE, cal.sessionAt(inst("2026-03-09T13:29:00Z")))
        assertEquals(Session.REGULAR, cal.sessionAt(inst("2026-03-09T13:30:00Z")))
        assertEquals(Session.REGULAR, cal.sessionAt(inst("2026-03-09T19:59:00Z")))
        assertEquals(Session.POST, cal.sessionAt(inst("2026-03-09T20:00:00Z")))
        assertEquals(Session.CLOSED, cal.sessionAt(inst("2026-03-10T00:00:00Z"))) // 20:00 EDT
        assertNull(cal.sessionAt(inst("2026-03-07T15:00:00Z"))) // Saturday: not in the calendar -> unknown
        // 13:30Z is an EDT 09:30 open: a story at 09:30:20 ET has its mixed candle crossing from pre-market.
        val b = BarBuilder().run("13:00", *DoubleArray(30) { 100.0 }, session = Session.PRE)
            .run("13:30", *DoubleArray(30) { 101.0 + it })
        val r = EventWindow.compute(b.series(), story("2026-03-09T13:30:20Z"), EventReference.PUBLICATION, late, clock = cal)
        assertEquals(WindowStatus.CROSSES_SESSION, r.mixed!!.interval.status)
        assertEquals(WindowStatus.OK, r.windows.first { it.k == 5 }.status)
        assertEquals(LocalDate.of(2026, 3, 9), exchangeDate(inst("2026-03-10T03:59:00Z")))
    }

    @Test
    fun `overnight comparisons are flagged OVERNIGHT`() {
        val cal = MarketCalendar(listOf(day(LocalDate.of(2026, 3, 9), edt = true), day(LocalDate.of(2026, 3, 10), edt = true)))
        // Post-market 23:30Z..23:59Z (19:30..19:59 EDT), then next-day pre-market from 08:00Z (04:00 EDT).
        val b = BarBuilder().run("23:30", *DoubleArray(30) { 50.0 + it * 0.1 }, session = Session.POST)
        BarBuilder("2026-03-10").run("08:00", *DoubleArray(30) { 60.0 }, session = Session.PRE).bars.let { b.bars += it }
        val s = b.series()
        val r = EventWindow.compute(s, story("2026-03-09T23:40:15Z"), EventReference.PUBLICATION, late, clock = cal)
        val r30 = r.windows.first { it.k == 30 } // ends 00:11Z = 20:11 EDT: market closed
        assertEquals(WindowStatus.CROSSES_SESSION, r30.status)
        assertEquals(Crossing.OVERNIGHT, r30.interval.crossing)
        assertEquals(WindowStatus.OK, r.windows.first { it.k == 15 }.status)
        // Close 19:59 EDT -> 04:00 EDT next day: different exchange dates -> overnight even without a calendar.
        val iv = intervalReturn(s, inst("2026-03-10T00:00:00Z"), inst("2026-03-10T08:01:00Z"), late)
        assertEquals(WindowStatus.CROSSES_SESSION, iv.status)
        assertEquals(Crossing.OVERNIGHT, iv.crossing)
        assertEquals(100.0 * (60.0 / 52.9 - 1), iv.crossSessionReturnPct!!, eps)
    }

    @Test
    fun `benchmark returns over identical intervals and excess`() {
        val s = linear("14:00", 70).series()
        val bench = linear("14:00", 70, start = 200.0, step = 1.0).series()
        val r = EventWindow.compute(s, story("2026-03-09T14:00:30Z"), EventReference.PUBLICATION, late, benchmark = bench)
        assertEquals(200.0, r.benchmarkBaseClose)
        for (w in r.windows) {
            val own = 100.0 * ((100.0 + w.k) / 100.0 - 1)
            val bm = 100.0 * ((200.0 + w.k) / 200.0 - 1)
            assertEquals(own, w.returnPct!!, eps)
            assertEquals(bm, w.benchmark!!.interval.returnPct!!, eps)
            assertEquals(own - bm, w.benchmark!!.excessPct!!, eps)
            assertEquals(w.interval.from, w.benchmark!!.interval.from)
            assertEquals(w.interval.to, w.benchmark!!.interval.to)
        }
        // Benchmark gap -> no excess, own return still shown.
        val gappy = BarSeries(bench.bars.filter { it.start != inst("2026-03-09T14:05:00Z") })
        val r2 = EventWindow.compute(s, story("2026-03-09T14:00:30Z"), EventReference.PUBLICATION, late, benchmark = gappy)
        val w5 = r2.windows.first { it.k == 5 }
        assertNotNull(w5.returnPct)
        assertEquals(WindowStatus.UNAVAILABLE, w5.benchmark!!.interval.status)
        assertNull(w5.benchmark!!.excessPct)
    }

    @Test
    fun `date-only story - publication view imprecise, receipt view still computed`() {
        val s = linear("14:00", 20).series()
        val st = story("2026-03-09T00:00:00Z", Precision.DAY, received = "2026-03-09T14:05:10Z")
        val pub = EventWindow.compute(s, st, EventReference.PUBLICATION, late)
        assertTrue(pub.imprecise)
        assertTrue(pub.windows.isEmpty())
        assertNull(pub.mixed); assertNull(pub.baselineBoundary)
        assertTrue(pub.notes.single().startsWith("Time unknown"))
        // first_received_at is our own ms timestamp: always precise.
        val rec = EventWindow.compute(s, st, EventReference.RECEIPT, late)
        assertFalse(rec.imprecise)
        assertFalse(rec.impreciseWithinMinute)
        assertEquals(inst("2026-03-09T14:05:00Z"), rec.mixed!!.start)
        assertEquals(inst("2026-03-09T14:06:00Z"), rec.baselineBoundary)
        assertEquals(105.0, rec.baseClose)
        assertEquals(100.0 * (106.0 / 105.0 - 1), rec.windows.first { it.k == 1 }.returnPct!!, eps)
    }

    @Test
    fun `minute-precision time T is somewhere in T to T+1m - that minute is mixed and B = T+1m`() {
        val s = linear("14:00", 20).series()
        val r = EventWindow.compute(s, story("2026-03-09T14:03:00Z", Precision.MINUTE), EventReference.PUBLICATION, late)
        assertTrue(r.impreciseWithinMinute)
        assertFalse(r.onBoundary)
        assertEquals(inst("2026-03-09T14:03:00Z"), r.eventTime)
        val mixed = r.mixed!!
        assertEquals(inst("2026-03-09T14:03:00Z"), mixed.start)
        assertEquals(inst("2026-03-09T14:04:00Z"), mixed.end)
        assertEquals(100.0 * (103.0 / 102.0 - 1), mixed.interval.returnPct!!, eps)
        assertEquals(inst("2026-03-09T14:04:00Z"), r.baselineBoundary)
        assertEquals(103.0, r.baseClose)
        assertEquals(inst("2026-03-09T14:02:00Z"), r.preTrend!!.rows.last().barStart) // 30 bars before T
        assertTrue(r.minuteTable.single { it.mixed }.barStart == mixed.start)
        // Receipt time is always ms-precise.
        val rr = EventWindow.compute(s, story("2026-03-09T14:03:00Z", Precision.MINUTE, "2026-03-09T14:05:10.250Z"), EventReference.RECEIPT, late)
        assertFalse(rr.impreciseWithinMinute)
        assertEquals(inst("2026-03-09T14:06:00Z"), rr.baselineBoundary)
    }

    @Test
    fun `minute table spans -30 to +60 relative to B with pct vs base`() {
        val s = linear("13:00", 150).series()
        val r = EventWindow.compute(s, story("2026-03-09T14:00:30Z"), EventReference.PUBLICATION, late)
        assertEquals(91, r.minuteTable.size)
        assertEquals(-30, r.minuteTable.first().offset)
        assertEquals(60, r.minuteTable.last().offset)
        val base = r.baseClose!!
        val row0 = r.minuteTable.single { it.offset == 0 }
        assertEquals(0.0, row0.pctVsBase!!, 0.0)
        assertEquals(r.baselineBoundary, row0.barEnd)
        val row60 = r.minuteTable.last()
        assertEquals(100.0 * (row60.close!! / base - 1), row60.pctVsBase!!, eps)
        assertEquals(r.windows.first { it.k == 60 }.returnPct!!, row60.pctVsBase!!, eps)
        assertEquals(30, r.preTrend!!.rows.size)
        assertEquals(WindowStatus.OK, r.preTrend!!.interval.status)
        assertEquals(100.0 * (159.0 / 129.0 - 1), r.preTrend!!.interval.returnPct!!, eps)
    }

    companion object {
        fun day(d: LocalDate, edt: Boolean): CalendarDay {
            val off = if (edt) 4L else 5L
            fun at(h: Int, m: Int) = d.atTime(h, m).toInstant(java.time.ZoneOffset.ofHours(-off.toInt()))
            return CalendarDay(d, DayStatus.OPEN, at(4, 0), at(9, 30), at(16, 0), at(20, 0))
        }
    }
}

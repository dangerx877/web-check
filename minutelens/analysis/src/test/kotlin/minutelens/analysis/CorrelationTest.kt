package minutelens.analysis

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.time.Instant
import kotlin.math.sqrt

class CorrelationTest {
    private fun t(hhmm: String) = inst("2026-03-09T$hhmm:00Z")
    private val allDay = NewsCoverage.ofIntervals(listOf(TimeInterval(t("00:00"), inst("2026-03-10T00:00:00Z"))))

    /** Bars from 14:00Z (10:00 EDT): close 100 on even minutes, 101 on odd minutes. */
    private fun alternating(n: Int = 70): BarSeries =
        BarBuilder().run("14:00", *DoubleArray(n) { if (it % 2 == 0) 100.0 else 101.0 }).series()

    private fun st(id: String, cluster: String, received: Instant, rel: Double = 1.0, precision: Precision = Precision.SECOND) =
        Story(id, cluster, Stamp(received.minusSeconds(20), precision), received, relevance = rel)

    /** One story per even minute in [14:00, 14:50), plus noise that must not be counted. */
    private fun stories(): List<Story> {
        val out = mutableListOf<Story>()
        for (i in 0 until 50 step 2) {
            val m = t("14:00").plusSeconds(60L * i)
            out += st("a$i", "c$i", m.plusSeconds(30))
            out += st("b$i", "c$i", m.plusSeconds(95)) // syndicated copy, next (odd) minute: same cluster -> not counted again
            out += st("d$i", "day$i", m.plusSeconds(70), precision = Precision.DAY) // date-only: excluded
            out += st("l$i", "low$i", m.plusSeconds(80), rel = 0.1) // below threshold
        }
        return out
    }

    @Test
    fun `pearson two-pass on a hand-computed example`() {
        // x̄ = 3, ȳ = 4; Sxy = 6, Sxx = 10, Syy = 6 -> r = 6 / sqrt(60)
        val p = Correlation.pearson(listOf(1.0, 2.0, 3.0, 4.0, 5.0), listOf(2.0, 4.0, 5.0, 4.0, 5.0))
        assertEquals(6.0 / sqrt(60.0), p.r!!, 1e-15)
        // Large offset: the one-pass formula loses everything here; two-pass does not.
        val off = 1e9
        val p2 = Correlation.pearson(listOf(1.0, 2.0, 3.0, 4.0, 5.0).map { it + off }, listOf(2.0, 4.0, 5.0, 4.0, 5.0).map { it + off })
        assertEquals(6.0 / sqrt(60.0), p2.r!!, 1e-6)
        assertNull(Correlation.pearson(listOf(1.0, 1.0, 1.0), listOf(1.0, 2.0, 3.0)).r)
    }

    @Test
    fun `hand-computable correlation is exactly 1 for every horizon`() {
        val res = Correlation.compute(alternating(), stories(), allDay, TimeInterval(t("14:00"), t("14:50")), minRelevance = 0.5)
        assertEquals(50, res.regularMinutes)
        assertEquals(50, res.coveredMinutes)
        assertEquals(100.0, res.coveragePct!!, 0.0)
        for (h in res.horizons) {
            // x = 1 on even minutes, 0 on odd; y = +1 % on even, (100/101 − 1)·100 on odd (h is odd)
            assertEquals(50, h.n, "h=${h.horizon}")
            assertEquals(25, h.newsBearingMinutes)
            assertTrue(h.suppressed.isEmpty(), h.explanation)
            assertEquals(1.0, h.r!!, 1e-12)
        }
        assertTrue(res.limitations.contains("autocorrelated"))
        assertTrue(res.limitations.contains("not a trading signal"))
        val lower = res.limitations.lowercase()
        assertFalse(Regex("\\bbuy\\b|\\bsell\\b").containsMatchIn(lower))
    }

    @Test
    fun `constant series is suppressed`() {
        val flat = BarBuilder().run("14:00", *DoubleArray(70) { 100.0 }).series()
        val res = Correlation.compute(flat, stories(), allDay, TimeInterval(t("14:00"), t("14:50")), minRelevance = 0.5)
        for (h in res.horizons) {
            assertEquals(listOf(SuppressionReason.CONSTANT_INPUT), h.suppressed)
            assertNull(h.r)
            assertTrue(h.explanation.contains("Returns are constant"))
        }
        val noNews = Correlation.compute(alternating(), emptyList(), allDay, TimeInterval(t("14:00"), t("14:50")))
        assertEquals(listOf(SuppressionReason.INSUFFICIENT_NEWS_MINUTES, SuppressionReason.CONSTANT_INPUT), noNews.horizons[0].suppressed)
    }

    @Test
    fun `fewer than 30 pairs is suppressed`() {
        val res = Correlation.compute(alternating(), stories(), allDay, TimeInterval(t("14:00"), t("14:20")), minRelevance = 0.5)
        for (h in res.horizons) {
            assertEquals(20, h.n)
            assertEquals(listOf(SuppressionReason.INSUFFICIENT_PAIRS), h.suppressed)
            assertNull(h.r)
            assertTrue(h.explanation.contains("Only 20 valid pairs (minimum 30)"))
        }
    }

    @Test
    fun `fewer than 5 news-bearing minutes is suppressed`() {
        val few = stories().filter { it.storyId in setOf("a0", "a2", "a4", "a6") }
        val res = Correlation.compute(alternating(), few, allDay, TimeInterval(t("14:00"), t("14:50")))
        assertEquals(4, res.horizons[0].newsBearingMinutes)
        assertEquals(listOf(SuppressionReason.INSUFFICIENT_NEWS_MINUTES), res.horizons[0].suppressed)
    }

    @Test
    fun `zero-news minutes outside confirmed coverage are excluded`() {
        val cov = NewsCoverage.ofIntervals(listOf(TimeInterval(t("14:00"), t("14:40"))))
        val res = Correlation.compute(alternating(), stories(), cov, TimeInterval(t("14:00"), t("14:50")), minRelevance = 0.5)
        assertEquals(50, res.regularMinutes)
        assertEquals(40, res.coveredMinutes)
        assertEquals(80.0, res.coveragePct!!, 1e-12)
        val h1 = res.horizons.first { it.horizon == 1 }
        assertEquals(40, h1.n)
        assertEquals(10, h1.excludedNotCovered)
        assertEquals(20, h1.newsBearingMinutes)
    }

    @Test
    fun `coverage requires every enabled provider`() {
        val entries = listOf(
            CoverageEntry("a", t("14:00"), t("15:00"), CoverageStatus.COVERED),
            CoverageEntry("b", t("14:00"), t("15:00"), CoverageStatus.PARTIAL, listOf(CoverageGap(t("14:10"), t("14:12")))),
            CoverageEntry("c", t("14:00"), t("15:00"), CoverageStatus.OUTAGE),
        )
        val ab = NewsCoverage.fromProviders(entries, setOf("a", "b"))
        assertTrue(ab.isCovered(t("14:09")))
        assertFalse(ab.isCovered(t("14:10")))
        assertFalse(ab.isCovered(t("14:11")))
        assertTrue(ab.isCovered(t("14:12")))
        assertFalse(NewsCoverage.fromProviders(entries).isCovered(t("14:30"))) // provider c in outage
        // A minute only partly inside an interval is not confirmed covered.
        val part = NewsCoverage.ofIntervals(listOf(TimeInterval(t("14:00").plusSeconds(30), t("14:10"))))
        assertFalse(part.isCovered(t("14:00")))
        assertTrue(part.isCovered(t("14:01")))
    }

    @Test
    fun `gaps and session crossings are excluded`() {
        val b = BarBuilder().run("19:00", *DoubleArray(60) { if (it % 2 == 0) 100.0 else 101.0 })
            .run("20:00", *DoubleArray(20) { 101.0 }, session = Session.POST)
        b.bars.removeIf { it.start == t("19:10") }
        val res = Correlation.compute(b.series(), emptyList(), allDay, TimeInterval(t("19:00"), t("20:10")))
        assertEquals(59, res.regularMinutes) // post minutes are not regular; 19:10 has no bar and no calendar
        val h1 = res.horizons.first { it.horizon == 1 }
        assertEquals(1, h1.excludedSessionCrossing) // 19:59 -> close_at(20:01) is post-market
        assertEquals(1, h1.excludedMissingOrPartial) // 19:09 needs bar [19:10, 19:11), which is missing
        val h15 = res.horizons.first { it.horizon == 15 }
        assertEquals(15, h15.excludedSessionCrossing)
        // With a calendar, 19:10 counts as a regular minute and is excluded for its missing bar.
        val cal = MarketCalendar(listOf(EventWindowTest.day(java.time.LocalDate.of(2026, 3, 9), edt = true)))
        val withCal = Correlation.compute(b.series(), emptyList(), allDay, TimeInterval(t("19:00"), t("20:10")), clock = cal)
        assertEquals(60, withCal.regularMinutes)
    }
}

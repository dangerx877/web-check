package app.minutelens.domain

import app.minutelens.data.Feed
import app.minutelens.data.Outage
import app.minutelens.data.Problem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class FeedStatusMapperTest {
    private val now = Instant.parse("2026-03-09T15:00:00Z")
    private fun feed(mode: String, ageS: Long = 5, delay: Int = 0) =
        Feed("alpaca", mode, now.minusSeconds(ageS + delay), now.minusSeconds(ageS), delay, "IEX only")

    @Test fun mapsEveryMode() {
        assertEquals(BadgeKind.REALTIME, FeedStatusMapper.badge(feed("realtime"), null, false, now).kind)
        val d = FeedStatusMapper.badge(feed("delayed", delay = 900), null, false, now)
        assertEquals(BadgeKind.DELAYED, d.kind); assertEquals("Delayed 15m", d.label)
        assertEquals("Stale", FeedStatusMapper.badge(feed("stale"), null, false, now).label)
        assertEquals("Closed", FeedStatusMapper.badge(feed("closed"), null, false, now).label)
        assertEquals("Offline", FeedStatusMapper.badge(null, Problem.Offline("x"), false, now).label)
        assertEquals("DEMO", FeedStatusMapper.badge(null, null, true, now).label)
    }

    @Test fun realtimeWithoutUpdatesForOverTwoMinutesIsStale() {
        assertEquals(BadgeKind.STALE, FeedStatusMapper.badge(feed("realtime", ageS = 121), null, false, now).kind)
        assertEquals(BadgeKind.REALTIME, FeedStatusMapper.badge(feed("realtime", ageS = 119), null, false, now).kind)
        assertEquals(BadgeKind.STALE, FeedStatusMapper.badge(feed("delayed", ageS = 125, delay = 900), null, false, now).kind)
    }

    @Test fun liveFeedClaimingDemoIsRejected() {
        // The backend never returns demo data; a live response labelled demo is not trusted.
        assertEquals(BadgeKind.OFFLINE, FeedStatusMapper.badge(feed("demo"), null, false, now).kind)
    }

    @Test fun problemsWinOverStaleFeedAndOutagesAreShown() {
        assertEquals(BadgeKind.OFFLINE, FeedStatusMapper.badge(feed("realtime"), Problem.SessionExpired, false, now).kind)
        val o = FeedStatusMapper.badge(feed("realtime").copy(outage = Outage(now.minusSeconds(600), "down", "benzinga")), null, false, now)
        assertTrue(o.outage!!.startsWith("Source benzinga unavailable since"))
    }
}

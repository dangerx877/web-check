package app.minutelens.data

import app.minutelens.domain.AnalysisAdapters
import app.minutelens.domain.FeedStatusMapper
import app.minutelens.domain.BadgeKind
import app.minutelens.ui.screens.LinkedSeries
import app.minutelens.ui.screens.StoryState
import kotlinx.coroutines.runBlocking
import minutelens.analysis.EventReference
import minutelens.analysis.WindowStatus
import minutelens.analysis.newsCountByMinute
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant

/** The bundled demo data drives every screen and reproduces the contract §9 acceptance example. */
class DemoRepositoryTest {
    private val repo = DemoRepository { File("src/main/assets/demo/demo.json").readText() }

    @Test fun demoIsLabelledAndUsesDemoFeed() = runBlocking {
        assertTrue(repo.isDemo)
        val q = (repo.quotes(listOf("XNAS:TEST")) as Outcome.Ok)
        assertEquals("demo", q.feed!!.mode)
        assertEquals(BadgeKind.DEMO, FeedStatusMapper.badge(q.feed, null, true, repo.now()).kind)
        assertTrue(q.feed!!.coverageNote.contains("DEMO"))
    }

    @Test fun acceptanceExampleThroughTheAppPath() = runBlocking {
        val story = (repo.story("demo-test-1") as Outcome.Ok).value
        assertEquals(Instant.parse("2026-03-09T14:03:25Z"), story.publishedAt.utc)
        assertEquals(Instant.parse("2026-03-09T14:05:10Z"), story.firstReceivedAt)
        val bars = (repo.bars("XNAS:TEST", Instant.parse("2026-03-09T13:00:00Z"), Instant.parse("2026-03-09T16:00:00Z"), MarketRepository.ALL_SESSIONS) as Outcome.Ok).value.bars
        val cal = AnalysisAdapters.calendar((repo.calendar(java.time.LocalDate.of(2026, 3, 9), java.time.LocalDate.of(2026, 3, 9)) as Outcome.Ok).value)
        val st = StoryState("demo-test-1", loading = false, story = story, now = repo.now(), calendar = cal,
            linked = listOf(LinkedSeries(story.links.single(), AnalysisAdapters.series(bars), null)))

        val pub = st.window("XNAS:TEST", EventReference.PUBLICATION)!!
        assertEquals(Instant.parse("2026-03-09T14:03:00Z"), pub.mixed!!.start)
        assertEquals(2.0, pub.mixed!!.interval.returnPct!!, 1e-9)
        assertEquals(Instant.parse("2026-03-09T14:04:00Z"), pub.baselineBoundary)
        assertEquals(102.0, pub.baseClose!!, 1e-9)
        val r1 = pub.windows.first { it.k == 1 }
        assertEquals(WindowStatus.OK, r1.status); assertEquals(1.0, r1.returnPct!!, 1e-9)

        val rec = st.window("XNAS:TEST", EventReference.RECEIPT)!!
        assertEquals(Instant.parse("2026-03-09T14:05:00Z"), rec.mixed!!.start)
        assertEquals(Instant.parse("2026-03-09T14:06:00Z"), rec.baselineBoundary)
        assertEquals(103.3, rec.baseClose!!, 1e-9)

        val counts = newsCountByMinute(listOfNotNull(AnalysisAdapters.story(story)), Instant.parse("2026-03-09T14:03:00Z"),
            Instant.parse("2026-03-09T14:06:00Z"), repo.now()).associate { it.start to it.count }
        assertEquals(0, counts[Instant.parse("2026-03-09T14:03:00Z")])
        assertEquals(0, counts[Instant.parse("2026-03-09T14:04:00Z")])
        assertEquals(1, counts[Instant.parse("2026-03-09T14:05:00Z")])
    }

    @Test fun demoDataExercisesEdgeCases() = runBlocking {
        val bars = (repo.bars("XNAS:GRDN", Instant.parse("2026-03-09T12:00:00Z"), Instant.parse("2026-03-09T20:00:00Z")) as Outcome.Ok).value.bars
        assertTrue("last candle partial", bars.last().status == "partial")
        assertTrue("halt gap present", bars.zipWithNext().any { (a, b) -> b.start.epochSecond - a.end.epochSecond >= 600 })
        val acme = (repo.bars("XNYS:ACME", Instant.parse("2026-03-09T12:00:00Z"), Instant.parse("2026-03-09T20:00:00Z")) as Outcome.Ok).value.bars
        assertTrue(acme.any { it.status == "corrected" && it.revision == 1 })
        val news = (repo.searchNews(NewsQuery()) as Outcome.Ok).value
        assertTrue(news.outages.isNotEmpty())
        assertTrue(news.stories.any { it.publishedAt.precision == "day" })
        assertTrue(news.stories.any { s -> s.links.any { it.match == "ambiguous" } })
        assertTrue(news.stories.any { s -> s.links.any { it.match == "context" } })
        assertTrue(news.stories.any { it.syndicated.size >= 2 })
        assertTrue(news.stories.any { it.updatedAt.isNotEmpty() })
        assertTrue(news.stories.all { it.firstReceivedAt <= repo.now() })
        val empty = (repo.searchNews(NewsQuery(q = "no-such-topic-xyz")) as Outcome.Ok).value
        assertTrue(empty.stories.isEmpty())
    }

    @Test fun correlationHasEnoughDataForNovaAndSuppressesTest() = runBlocking {
        val from = Instant.parse("2026-03-09T13:30:00Z"); val to = repo.now()
        val cov = minutelens.analysis.NewsCoverage.fromProviders(AnalysisAdapters.coverage((repo.coverage(from, to) as Outcome.Ok).value))
        val cal = AnalysisAdapters.calendar((repo.calendar(java.time.LocalDate.of(2026, 3, 9), java.time.LocalDate.of(2026, 3, 9)) as Outcome.Ok).value)
        suspend fun run(id: String): minutelens.analysis.CorrelationResult {
            val bars = (repo.bars(id, from, to, MarketRepository.REGULAR_ONLY) as Outcome.Ok).value.bars
            val stories = (repo.searchNews(NewsQuery(ids = listOf(id))) as Outcome.Ok).value.stories.mapNotNull { AnalysisAdapters.story(it) }
            return minutelens.analysis.Correlation.compute(AnalysisAdapters.series(bars), stories, cov, minutelens.analysis.TimeInterval(from, to), clock = cal)
        }
        val nova = run("XNAS:NOVA")
        assertNotNull(nova.horizons.first { it.horizon == 1 }.r)
        val test = run("XNAS:TEST")
        assertTrue(test.horizons.all { it.r == null && it.suppressed.isNotEmpty() })
        assertFalse(nova.limitations.contains("buy", ignoreCase = true))
    }
}

package minutelens.analysis

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class NewsCountTest {
    private fun s(id: String, cluster: String, received: String, rel: Double = 1.0) =
        Story(id, cluster, Stamp(inst(received), Precision.SECOND), inst(received), relevance = rel)

    @Test
    fun `cluster counted once in the minute of its earliest copy, late copies ignored`() {
        val stories = listOf(
            s("a", "c1", "2026-03-09T14:05:10Z"),
            s("b", "c1", "2026-03-09T14:05:50Z"), // same cluster, same minute
            s("c", "c1", "2026-03-09T14:07:00Z"), // late syndicated copy: not a new story
            s("d", "c2", "2026-03-09T14:07:59.999Z"),
            s("e", "c3", "2026-03-09T14:06:00Z", rel = 0.2),
        )
        val all = newsCountByMinute(stories, inst("2026-03-09T14:05:00Z"), inst("2026-03-09T14:09:00Z"), inst("2026-03-09T15:00:00Z"))
        assertEquals(listOf(1, 1, 1, 0), all.map { it.count })
        val relevant = newsCountByMinute(stories, inst("2026-03-09T14:05:00Z"), inst("2026-03-09T14:09:00Z"), inst("2026-03-09T15:00:00Z"), minRelevance = 0.5)
        assertEquals(listOf(1, 0, 1, 0), relevant.map { it.count })
        // Minutes after asOf are not reported; the current minute is marked incomplete.
        val live = newsCountByMinute(stories, inst("2026-03-09T14:05:00Z"), inst("2026-03-09T14:09:00Z"), inst("2026-03-09T14:07:30Z"))
        assertEquals(3, live.size)
        assertEquals(listOf(true, true, false), live.map { it.complete })
        assertEquals(listOf(1, 1, 0), live.map { it.count })
    }
}

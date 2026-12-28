package app.minutelens.domain

import app.minutelens.data.CalendarDayW
import app.minutelens.data.CoverageW
import app.minutelens.data.Story
import app.minutelens.data.WireBar
import minutelens.analysis.Bar
import minutelens.analysis.BarSeries
import minutelens.analysis.BarStatus
import minutelens.analysis.CalendarDay
import minutelens.analysis.CoverageEntry
import minutelens.analysis.CoverageGap
import minutelens.analysis.CoverageStatus
import minutelens.analysis.DayStatus
import minutelens.analysis.Link
import minutelens.analysis.LinkMatch
import minutelens.analysis.MarketCalendar
import minutelens.analysis.Precision
import minutelens.analysis.Session
import minutelens.analysis.Stamp
import java.time.LocalDate

/** Maps contract wire models to the :analysis types. Invalid records are dropped, never repaired. */
object AnalysisAdapters {
    fun bar(w: WireBar): Bar? = try {
        Bar(
            start = w.start, end = w.end, open = w.open, high = w.high, low = w.low, close = w.close,
            volume = w.volume, session = Session.parse(w.session), status = BarStatus.parse(w.status),
            revision = w.revision, instrumentId = w.instrumentId,
        )
    } catch (e: IllegalArgumentException) { null }

    fun series(bars: List<WireBar>): BarSeries = BarSeries(bars.mapNotNull { bar(it) })

    fun story(s: Story): minutelens.analysis.Story? = try {
        minutelens.analysis.Story(
            storyId = s.storyId,
            clusterId = s.clusterId.ifBlank { s.storyId },
            publishedAt = Stamp(s.publishedAt.utc, Precision.parse(s.publishedAt.precision)),
            firstReceivedAt = s.firstReceivedAt,
            links = s.links.mapNotNull { l ->
                runCatching { Link(l.instrumentId, LinkMatch.valueOf(l.match.uppercase()), l.reason, l.confidence) }.getOrNull()
            },
            relevance = s.relevance,
        )
    } catch (e: IllegalArgumentException) { null }

    fun calendar(days: List<CalendarDayW>): MarketCalendar = MarketCalendar(days.mapNotNull { d ->
        runCatching {
            CalendarDay(LocalDate.parse(d.date), DayStatus.parse(d.status), d.preOpenUtc, d.regularOpenUtc, d.regularCloseUtc, d.postCloseUtc)
        }.getOrNull()
    })

    fun coverage(entries: List<CoverageW>): List<CoverageEntry> = entries.filter { it.kind == "news" }.mapNotNull { c ->
        runCatching {
            CoverageEntry(c.provider, c.from, c.to, CoverageStatus.parse(c.status), c.gaps.map { CoverageGap(it.start, it.end, it.reason) })
        }.getOrNull()
    }
}

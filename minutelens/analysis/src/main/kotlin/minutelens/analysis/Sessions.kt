package minutelens.analysis

import java.time.Instant
import java.time.LocalDate

/**
 * Tells which session a minute belongs to when no bar is present to say so.
 * Implementations must come from the exchange calendar (contract §3 `/v1/calendar`), never from guessing.
 */
fun interface SessionClock {
    /** Session of the minute `[minuteStart, minuteStart+60s)`, or null if unknown. */
    fun sessionAt(minuteStart: Instant): Session?
}

enum class DayStatus { OPEN, HOLIDAY, EARLY_CLOSE;
    companion object { fun parse(s: String): DayStatus = valueOf(s.trim().uppercase()) }
}

/** One day of contract §3 `/v1/calendar`. Times are null on holidays. */
data class CalendarDay(
    val date: LocalDate,
    val status: DayStatus,
    val preOpenUtc: Instant?,
    val regularOpenUtc: Instant?,
    val regularCloseUtc: Instant?,
    val postCloseUtc: Instant?,
)

/** [SessionClock] backed by calendar days from the backend. Dates not in the list are unknown (null). */
class MarketCalendar(days: Iterable<CalendarDay>) : SessionClock {
    private val byDate: Map<LocalDate, CalendarDay> = days.associateBy { it.date }

    override fun sessionAt(minuteStart: Instant): Session? {
        val day = byDate[exchangeDate(minuteStart)] ?: return null
        if (day.status == DayStatus.HOLIDAY) return Session.CLOSED
        val pre = day.preOpenUtc; val open = day.regularOpenUtc
        val close = day.regularCloseUtc; val post = day.postCloseUtc
        if (open == null || close == null) return null
        return when {
            minuteStart >= open && minuteStart < close -> Session.REGULAR
            pre != null && minuteStart >= pre && minuteStart < open -> Session.PRE
            post != null && minuteStart >= close && minuteStart < post -> Session.POST
            else -> Session.CLOSED
        }
    }
}

/** Kind of session crossing. Overnight comparisons are reported separately from intraday ones. */
enum class Crossing { INTRADAY, OVERNIGHT }

/**
 * Whether the return from close_at([a]) to close_at([b]) leaves the session of the baseline bar `[a−60s, a)`.
 *
 * - OVERNIGHT if the baseline bar and the end bar `[b−60s, b)` fall on different exchange dates, or any known
 *   minute in the window is CLOSED.
 * - INTRADAY if any known minute `[m, m+60)` for m in [a, b) has a session different from the baseline bar's.
 * - null if no crossing is known. A minute's session comes from its bar if present, else from [clock], else unknown.
 */
internal fun detectCrossing(series: BarSeries, a: Instant, b: Instant, clock: SessionClock?): Crossing? {
    val baseStart = a.minusSeconds(60)
    if (exchangeDate(baseStart) != exchangeDate(b.minusSeconds(60))) return Crossing.OVERNIGHT
    val baseSession = series.barAt(baseStart)?.session ?: clock?.sessionAt(baseStart)
    if (baseSession == Session.CLOSED) return Crossing.OVERNIGHT
    var result: Crossing? = null
    var m = a
    while (m < b) {
        val s = series.barAt(m)?.session ?: clock?.sessionAt(m)
        if (s == Session.CLOSED) return Crossing.OVERNIGHT
        if (s != null && baseSession != null && s != baseSession) result = Crossing.INTRADAY
        m = m.plusSeconds(60)
    }
    return result
}

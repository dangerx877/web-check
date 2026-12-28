package minutelens.analysis

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId

/** Exchange zone used only to label the trading date of a bar (a fact, not a calendar guess). */
val NEW_YORK: ZoneId = ZoneId.of("America/New_York")

/** Largest minute boundary <= t. */
fun floorMinute(t: Instant): Instant {
    val s = Math.floorDiv(t.epochSecond, 60L) * 60L
    return Instant.ofEpochSecond(s)
}

/** Smallest minute boundary >= t. Equal to t when t is exactly on a boundary. */
fun ceilMinute(t: Instant): Instant {
    val f = floorMinute(t)
    return if (f == t) f else f.plusSeconds(60)
}

fun isMinuteBoundary(t: Instant): Boolean = floorMinute(t) == t

/** The exchange-local (America/New_York) date the minute starting at [t] belongs to. */
fun exchangeDate(t: Instant): LocalDate = t.atZone(NEW_YORK).toLocalDate()

/** 100 × (end / start − 1). */
internal fun pctReturn(start: Double, end: Double): Double = 100.0 * (end / start - 1.0)

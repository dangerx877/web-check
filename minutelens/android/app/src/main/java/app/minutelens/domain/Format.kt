package app.minutelens.domain

import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlin.math.abs

enum class Direction { UP, DOWN, FLAT, UNKNOWN }

/** A change shown with sign, arrow, word label AND colour (colour chosen by the UI from [direction]). */
data class ChangeDisplay(val text: String, val label: String, val direction: Direction, val contentDescription: String)

object NumberFormat {
    const val MINUS = "\u2212"

    fun price(v: Double?, currency: String = "USD"): String {
        if (v == null || !v.isFinite()) return "—"
        val s = if (abs(v) < 1.0) String.format(Locale.US, "%.4f", v) else String.format(Locale.US, "%,.2f", v)
        return if (currency == "USD") "$$s" else "$s $currency"
    }

    fun signed(v: Double, decimals: Int = 2): String {
        val r = String.format(Locale.US, "%.${decimals}f", abs(v))
        val zero = r.all { it == '0' || it == '.' }
        return when {
            zero -> r
            v > 0 -> "+$r"
            else -> "$MINUS$r"
        }
    }

    fun signedPct(v: Double?, decimals: Int = 2): String =
        if (v == null || !v.isFinite()) "—" else signed(v, decimals) + "%"

    fun direction(v: Double?, decimals: Int = 2): Direction {
        if (v == null || !v.isFinite()) return Direction.UNKNOWN
        val zero = String.format(Locale.US, "%.${decimals}f", abs(v)).all { it == '0' || it == '.' }
        return when { zero -> Direction.FLAT; v > 0 -> Direction.UP; else -> Direction.DOWN }
    }

    fun arrow(d: Direction) = when (d) { Direction.UP -> "▲"; Direction.DOWN -> "▼"; Direction.FLAT -> "■"; Direction.UNKNOWN -> "" }
    fun word(d: Direction) = when (d) { Direction.UP -> "up"; Direction.DOWN -> "down"; Direction.FLAT -> "unchanged"; Direction.UNKNOWN -> "no data" }

    /** "▲ +1.23 (+0.45%) up" for a price change vs previous close. */
    fun change(abs: Double?, pct: Double?): ChangeDisplay {
        val d = direction(pct ?: abs)
        if (d == Direction.UNKNOWN) return ChangeDisplay("— no change data", "no data", d, "Change not available")
        val absTxt = abs?.let { signed(it) } ?: "—"
        val pctTxt = signedPct(pct)
        val text = "${arrow(d)} $absTxt ($pctTxt)"
        val cd = "${word(d)} ${abs?.let { String.format(Locale.US, "%.2f", kotlin.math.abs(it)) } ?: ""} dollars, " +
            "${pct?.let { String.format(Locale.US, "%.2f", kotlin.math.abs(it)) } ?: ""} percent"
        return ChangeDisplay(text, word(d), d, cd)
    }

    /** "▲ +1.00%" with word label, for returns. */
    fun pctChange(pct: Double?): ChangeDisplay {
        val d = direction(pct)
        if (d == Direction.UNKNOWN) return ChangeDisplay("—", "no data", d, "not available")
        val txt = "${arrow(d)} ${signedPct(pct)}"
        return ChangeDisplay(txt, word(d), d, "${word(d)} ${String.format(Locale.US, "%.2f", abs(pct!!))} percent")
    }

    fun volume(v: Long?): String = when {
        v == null -> "—"
        v >= 1_000_000_000 -> String.format(Locale.US, "%.2fB", v / 1e9)
        v >= 1_000_000 -> String.format(Locale.US, "%.2fM", v / 1e6)
        v >= 10_000 -> String.format(Locale.US, "%.1fK", v / 1e3)
        else -> String.format(Locale.US, "%,d", v)
    }
}

/** All times are stored as UTC [Instant] and displayed with an explicit zone abbreviation. */
object TimeFormat {
    val EXCHANGE_ZONE: ZoneId = ZoneId.of("America/New_York")

    /** Zone used for display; set from Settings (exchange ET or device local). */
    @Volatile var displayZone: ZoneId = EXCHANGE_ZONE

    private fun fmt(p: String) = DateTimeFormatter.ofPattern(p, Locale.US)
    private val TIME_S = fmt("HH:mm:ss zzz")
    private val TIME_M = fmt("HH:mm zzz")
    private val TIME_MS = fmt("HH:mm:ss.SSS zzz")
    private val DATE_TIME = fmt("MMM d, HH:mm:ss zzz")
    private val DATE_TIME_M = fmt("MMM d, HH:mm zzz")
    private val DATE = fmt("MMM d, yyyy")
    private val DATE_SHORT = fmt("MMM d")

    fun time(t: Instant, zone: ZoneId = displayZone): String = TIME_S.format(t.atZone(zone))
    fun timeMinute(t: Instant, zone: ZoneId = displayZone): String = TIME_M.format(t.atZone(zone))
    fun dateTime(t: Instant, zone: ZoneId = displayZone): String = DATE_TIME.format(t.atZone(zone))
    fun dateTimeMinute(t: Instant, zone: ZoneId = displayZone): String = DATE_TIME_M.format(t.atZone(zone))
    fun date(t: Instant, zone: ZoneId = displayZone): String = DATE.format(t.atZone(zone))
    fun dateShort(t: Instant, zone: ZoneId = displayZone): String = DATE_SHORT.format(t.atZone(zone))

    /** A source timestamp shown with its original precision; date-only = "time unknown". */
    fun stamp(utc: Instant, precision: String, zone: ZoneId = displayZone): String = when (precision.lowercase()) {
        // A date-only stamp is a calendar date, not an instant: show it as the UTC date it names.
        "day" -> "${DATE.format(utc.atZone(ZoneId.of("UTC")))} (time unknown)"
        "minute" -> "${DATE_SHORT.format(utc.atZone(zone))}, ${TIME_M.format(utc.atZone(zone))}"
        "millisecond" -> "${DATE_SHORT.format(utc.atZone(zone))}, ${TIME_MS.format(utc.atZone(zone))}"
        else -> "${DATE_SHORT.format(utc.atZone(zone))}, ${TIME_S.format(utc.atZone(zone))}"
    }

    /** "10:03–10:04 EDT" for a bar [start, end). */
    fun barRange(start: Instant, end: Instant, zone: ZoneId = displayZone): String =
        "${fmt("HH:mm").format(start.atZone(zone))}–${TIME_M.format(end.atZone(zone))}"
}

object Labels {
    /** Publication time labelled by its basis (contract §6 time_basis), with original precision. */
    fun publishedLine(s: app.minutelens.data.Story): String {
        val t = TimeFormat.stamp(s.publishedAt.utc, s.publishedAt.precision)
        return when (s.timeBasis) {
            "observed" -> "Seen by ${providerName(s.provider)} at $t (not the publisher's time)"
            "scheduled" -> "Scheduled release $t"
            else -> "Published $t"
        }
    }

    fun providerName(p: String): String = when (p.lowercase()) {
        "gdelt" -> "GDELT"; "" -> "crawler"; else -> app.minutelens.security.TextSafety.clean(p, 60)
    }

    fun session(s: String?) = when (s?.lowercase()) {
        "pre" -> "Pre-market"; "regular" -> "Regular"; "post" -> "After-hours"; "closed" -> "Closed"; else -> "Session unknown"
    }

    fun kind(k: String) = when (k) {
        "company_announcement" -> "Company announcement"; "filing" -> "Filing"; "earnings" -> "Earnings"
        "economic_release" -> "Economic release"; "world_event" -> "World event"; "general" -> "General"
        else -> "General"
    }

    val KINDS = listOf("company_announcement", "filing", "earnings", "economic_release", "world_event", "general")

    fun match(m: String) = when (m) { "direct" -> "Direct"; "context" -> "Context"; "ambiguous" -> "Ambiguous"; else -> "Unknown" }
}

/** English count phrases with the right plural (QA-09: "1 news-bearing minute", not "minutes"). */
object Plural {
    fun of(n: Int, one: String, many: String): String = "$n ${if (n == 1) one else many}"

    private val FIXES = listOf(
        Regex("(?<![0-9.,])1 valid pairs\\b") to "1 valid pair",
        Regex("(?<![0-9.,])1 news-bearing minutes\\b") to "1 news-bearing minute",
        Regex("(?<![0-9.,])1 minutes\\b") to "1 minute",
    )

    /** The :analysis explanations are fixed English with "N things"; fix the N = 1 case for display. */
    fun fix(text: String): String = FIXES.fold(text) { acc, (re, rep) -> re.replace(acc, rep) }
}

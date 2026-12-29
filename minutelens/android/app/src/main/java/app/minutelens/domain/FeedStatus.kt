package app.minutelens.domain

import app.minutelens.data.Feed
import app.minutelens.data.Problem
import java.time.Duration
import java.time.Instant

enum class BadgeKind { REALTIME, DELAYED, STALE, CLOSED, OFFLINE, DEMO }

/** What the user sees about data freshness (contract §5). */
data class FeedBadge(
    val kind: BadgeKind,
    val label: String,
    val description: String,
    val asOf: Instant? = null,
    val provider: String = "",
    val coverageNote: String = "",
    val outage: String? = null,
)

object FeedStatusMapper {
    /** A realtime feed with no update for more than 2 × the expected 60 s interval is stale (contract §5). */
    private const val EXPECTED_INTERVAL_S = 60L

    /**
     * @param isDemo true only for the separate demo repository. A live feed claiming `demo` is rejected, because
     * the backend never returns demo data.
     */
    fun badge(feed: Feed?, problem: Problem?, isDemo: Boolean, now: Instant): FeedBadge {
        if (isDemo) return FeedBadge(
            BadgeKind.DEMO, "DEMO", "Demo — synthetic data, not real prices",
            asOf = feed?.asOf, provider = "Bundled demo", coverageNote = "Synthetic sample data",
        )
        when (problem) {
            is Problem.Offline -> return FeedBadge(BadgeKind.OFFLINE, "Offline", "Cannot reach the MinuteLens backend")
            is Problem.NotEnrolled -> return FeedBadge(BadgeKind.OFFLINE, "Offline", "Not connected: enroll in Settings or turn on Demo mode")
            is Problem.SessionExpired -> return FeedBadge(BadgeKind.OFFLINE, "Offline", "Session expired: enroll again in Settings")
            is Problem.Outage -> return FeedBadge(
                BadgeKind.STALE, "Stale", "${problem.provider} unavailable",
                provider = problem.provider, outage = outageText(problem.provider, problem.since, problem.message),
            )
            is Problem.RateLimited -> return FeedBadge(BadgeKind.STALE, "Stale", "Rate limited by the backend; retrying later")
            is Problem.Api -> return FeedBadge(BadgeKind.OFFLINE, "Offline", "Backend error: ${problem.code}")
            null -> Unit
        }
        if (feed == null) return FeedBadge(BadgeKind.OFFLINE, "Offline", "No feed information")
        val outage = feed.outage?.let { outageText(it.provider.ifBlank { feed.provider }, it.since, it.message) }
        val delay = feed.delaySeconds.coerceAtLeast(0).toLong()
        fun base(kind: BadgeKind, label: String, desc: String) = FeedBadge(
            kind, label, desc, asOf = feed.asOf, provider = feed.provider, coverageNote = feed.coverageNote, outage = outage,
        )
        // received_at is when the backend last got an update (fresh even for delayed data); as_of lags by the delay.
        fun tooOld(): Boolean = when {
            feed.receivedAt != null -> Duration.between(feed.receivedAt, now).seconds > 2 * EXPECTED_INTERVAL_S
            feed.asOf != null -> Duration.between(feed.asOf, now).seconds > 2 * EXPECTED_INTERVAL_S + delay
            else -> false
        }
        return when (feed.mode.lowercase()) {
            "realtime" -> if (tooOld()) base(BadgeKind.STALE, "Stale", "No update for over 2 minutes")
                else base(BadgeKind.REALTIME, "Realtime", "Real-time feed")
            "delayed" -> {
                val mins = (delay + 59) / 60
                if (tooOld()) base(BadgeKind.STALE, "Stale", "No update for over 2 minutes beyond the delay")
                else base(BadgeKind.DELAYED, "Delayed ${mins}m", "Delayed by $mins minutes")
            }
            "stale" -> base(BadgeKind.STALE, "Stale", "No recent update from the provider")
            "closed" -> base(BadgeKind.CLOSED, "Closed", "Market closed")
            "offline" -> base(BadgeKind.OFFLINE, "Offline", "Offline")
            else -> FeedBadge(BadgeKind.OFFLINE, "Offline", "Unrecognised feed mode from backend", provider = feed.provider)
        }
    }

    fun outageText(provider: String, since: Instant?, message: String): String =
        buildString {
            append("Source ").append(provider.ifBlank { "unknown" }).append(" unavailable")
            if (since != null) append(" since ").append(TimeFormat.dateTime(since))
            if (message.isNotBlank()) append(" — ").append(message)
        }
}

/**
 * "Source <provider> (<venue>) · <coverage note>", built only from what the backend sent (contract §5): the app has no
 * built-in provider names, so a change of price provider on the server needs no app change.
 */
object SourceText {
    fun line(badge: FeedBadge?, quote: app.minutelens.data.Quote?, withCoverage: Boolean = true): String {
        val note = coverage(badge, quote)
        return "Source ${who(badge, quote)}" + if (withCoverage && note.isNotBlank()) " · $note" else ""
    }

    /** Provider, plus the quote's venue/source when it differs: "<provider> (<venue>)". */
    fun who(badge: FeedBadge?, quote: app.minutelens.data.Quote?): String {
        val provider = app.minutelens.security.TextSafety.clean(quote?.feed?.provider?.ifBlank { null } ?: badge?.provider, 60)
        val venue = app.minutelens.security.TextSafety.clean(quote?.source, 60)
        return when {
            provider.isBlank() && venue.isBlank() -> "—"
            provider.isBlank() -> venue
            venue.isBlank() || venue.equals(provider, ignoreCase = true) -> provider
            else -> "$provider ($venue)"
        }
    }

    /** The backend's coverage note, e.g. "IEX venue only (~2–3 % of US volume)". */
    fun coverage(badge: FeedBadge?, quote: app.minutelens.data.Quote?): String =
        app.minutelens.security.TextSafety.clean(quote?.feed?.coverageNote?.ifBlank { null } ?: badge?.coverageNote, 200)
}

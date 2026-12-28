package app.minutelens.data

import kotlinx.coroutines.flow.Flow
import java.time.Instant
import java.time.LocalDate

/** Why a request produced no data. Shown to the user as-is; never papered over with other data. */
sealed interface Problem {
    /** The phone could not reach the backend (contract §5: `offline` is set on the phone). */
    data class Offline(val detail: String) : Problem
    /** No backend configured / not enrolled yet. */
    data object NotEnrolled : Problem
    /** The refresh token was rejected or expired: the user must enroll again. */
    data object SessionExpired : Problem
    /** A provider behind the backend is down or not configured. */
    data class Outage(val provider: String, val message: String, val since: Instant?, val notConfigured: Boolean = false) : Problem
    data class RateLimited(val retryAfterSeconds: Double?) : Problem
    data class Api(val code: String, val message: String) : Problem
}

sealed interface Outcome<out T> {
    data class Ok<T>(val value: T, val feed: Feed? = null) : Outcome<T>
    data class Failed(val problem: Problem) : Outcome<Nothing>
}

inline fun <T, R> Outcome<T>.map(f: (T) -> R): Outcome<R> = when (this) {
    is Outcome.Ok -> Outcome.Ok(f(value), feed)
    is Outcome.Failed -> this
}

fun <T> Outcome<T>.valueOrNull(): T? = (this as? Outcome.Ok)?.value

data class NewsQuery(
    val q: String? = null,
    val ids: List<String> = emptyList(),
    val kinds: Set<String> = emptySet(),
    val sources: Set<String> = emptySet(),
    val from: Instant? = null,
    val to: Instant? = null,
    val minRelevance: Double? = null,
    val limit: Int = 50,
    val cursor: String? = null,
)

/** Events pushed by `/v1/stream` (SSE). */
sealed interface StreamEvent {
    data class QuoteUpdate(val quote: Quote) : StreamEvent
    data class BarUpdate(val bar: WireBar) : StreamEvent
    data class NewsUpdate(val story: Story) : StreamEvent
    data class StatusUpdate(val feed: Feed) : StreamEvent
    /** Connection (re)established; [resumed] is true after a reconnect, so missed bars must be backfilled. */
    data class Connected(val resumed: Boolean) : StreamEvent
    data class Disconnected(val problem: Problem) : StreamEvent
}

/**
 * The one data interface the UI uses. Exactly two implementations exist: [LiveRepository] (the MinuteLens backend)
 * and [DemoRepository] (bundled synthetic data). They are never combined: a live failure is reported as a
 * [Problem], never answered with demo data.
 */
interface MarketRepository {
    val isDemo: Boolean
    /** Broad-market benchmark used for excess returns (contract §9). */
    val benchmarkId: String
    /** "Now" for this data source (the demo uses a fixed synthetic clock). */
    fun now(): Instant

    suspend fun searchInstruments(q: String, limit: Int = 20): Outcome<List<Instrument>>
    suspend fun quotes(ids: List<String>): Outcome<List<Quote>>
    suspend fun bars(id: String, from: Instant, to: Instant, sessions: Set<String> = ALL_SESSIONS): Outcome<BarsPage>
    suspend fun calendar(from: LocalDate, to: LocalDate): Outcome<List<CalendarDayW>>
    suspend fun searchNews(query: NewsQuery): Outcome<NewsPage>
    suspend fun story(storyId: String): Outcome<Story>
    suspend fun coverage(from: Instant, to: Instant): Outcome<List<CoverageW>>
    suspend fun status(): Outcome<List<ProviderStatus>>
    fun stream(ids: List<String>): Flow<StreamEvent>

    companion object {
        val ALL_SESSIONS = setOf("pre", "regular", "post")
        val REGULAR_ONLY = setOf("regular")
    }
}

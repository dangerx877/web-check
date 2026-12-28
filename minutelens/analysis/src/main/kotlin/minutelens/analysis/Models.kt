package minutelens.analysis

import java.time.Duration
import java.time.Instant

/** Contract §4 bar status. */
enum class BarStatus {
    FINAL, PARTIAL, CORRECTED;

    /** `final` and `corrected` bars may be used as final values; `partial` never. */
    val isUsable: Boolean get() = this != PARTIAL

    companion object {
        fun parse(s: String): BarStatus = valueOf(s.trim().uppercase())
    }
}

/** Contract §3 session. */
enum class Session {
    PRE, REGULAR, POST, CLOSED;

    companion object {
        fun parse(s: String): Session = valueOf(s.trim().uppercase())
    }
}

/** Contract §2 timestamp precision. */
enum class Precision {
    MILLISECOND, SECOND, MINUTE, DAY;

    companion object {
        fun parse(s: String): Precision = valueOf(s.trim().uppercase())
    }
}

/** A source timestamp `{utc, precision}` (contract §2). The original precision is kept. */
data class Stamp(val utc: Instant, val precision: Precision) {
    /** Date-only stamps are imprecise: excluded from minute event windows and correlation. */
    val isImprecise: Boolean get() = precision == Precision.DAY
}

/**
 * One-minute bar, half-open `[start, end)`, `end = start + 60 s`, labelled by [start] (contract §2, §4).
 * Prices are whatever adjustment the response declared; this library never adjusts or fills.
 */
data class Bar(
    val start: Instant,
    val end: Instant,
    val open: Double,
    val high: Double,
    val low: Double,
    val close: Double,
    val volume: Long,
    val session: Session,
    val status: BarStatus,
    val revision: Int = 0,
    val instrumentId: String = "",
) {
    init {
        require(Duration.between(start, end) == ONE_MINUTE) { "bar must be [start, start+60s): $start..$end" }
        require(start == floorMinute(start)) { "bar start must be on a minute boundary: $start" }
        require(close.isFinite() && close > 0.0) { "close must be finite and > 0: $close" }
    }
}

enum class LinkMatch { DIRECT, CONTEXT, AMBIGUOUS }

data class Link(
    val instrumentId: String,
    val match: LinkMatch,
    val reason: String,
    val confidence: Double,
)

/** The subset of the contract §6 Story the analysis needs. */
data class Story(
    val storyId: String,
    val clusterId: String,
    val publishedAt: Stamp,
    /** When our backend first saw the story (UTC, ms). Not the publisher's time. */
    val firstReceivedAt: Instant,
    val links: List<Link> = emptyList(),
    val relevance: Double = 1.0,
)

/** Which story time the event window is anchored to; the user picks. */
enum class EventReference { PUBLICATION, RECEIPT }

internal val ONE_MINUTE: Duration = Duration.ofSeconds(60)

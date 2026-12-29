package app.minutelens.data

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import java.time.Instant

/*
 * Wire models mirroring contract/CONTRACT.md (v1). Every time is a UTC [Instant]; display code adds the zone.
 * All text fields are untrusted plain text and are rendered as plain text only.
 */

object InstantSerializer : KSerializer<Instant> {
    override val descriptor = PrimitiveSerialDescriptor("Instant", PrimitiveKind.STRING)
    override fun deserialize(decoder: Decoder): Instant = Instant.parse(decoder.decodeString())
    override fun serialize(encoder: Encoder, value: Instant) = encoder.encodeString(value.toString())
}

typealias UtcInstant = @Serializable(with = InstantSerializer::class) Instant

val WireJson: Json = Json {
    ignoreUnknownKeys = true
    explicitNulls = false
    coerceInputValues = true
    isLenient = false
}

@Serializable
data class Instrument(
    @SerialName("instrument_id") val instrumentId: String,
    val symbol: String,
    val mic: String,
    @SerialName("exchange_name") val exchangeName: String = "",
    val country: String = "US",
    val currency: String = "USD",
    @SerialName("asset_type") val assetType: String = "stock",
    val name: String = "",
    val sector: String? = null,
    val industry: String? = null,
    val aliases: List<String> = emptyList(),
    val cik: String? = null,
    val figi: String? = null,
    val active: Boolean = true,
)

@Serializable
data class Outage(
    val since: UtcInstant? = null,
    val message: String = "",
    val provider: String = "",
)

@Serializable
data class Feed(
    val provider: String = "",
    val mode: String = "offline",
    @SerialName("as_of") val asOf: UtcInstant? = null,
    @SerialName("received_at") val receivedAt: UtcInstant? = null,
    @SerialName("delay_seconds") val delaySeconds: Int = 0,
    @SerialName("coverage_note") val coverageNote: String = "",
    val outage: Outage? = null,
)

@Serializable
data class WireBar(
    @SerialName("instrument_id") val instrumentId: String = "",
    val start: UtcInstant,
    val end: UtcInstant,
    val open: Double,
    val high: Double,
    val low: Double,
    val close: Double,
    val volume: Long,
    @SerialName("trade_count") val tradeCount: Long? = null,
    val vwap: Double? = null,
    val session: String = "regular",
    val status: String = "final",
    val revision: Int = 0,
    val source: String = "",
    val feed: Feed? = null,
)

@Serializable
data class Halt(
    @SerialName("instrument_id") val instrumentId: String = "",
    val start: UtcInstant,
    val end: UtcInstant? = null,
    val reason: String = "",
)

@Serializable
data class BarsPage(
    @SerialName("instrument_id") val instrumentId: String = "",
    val adjustment: String = "raw",
    val bars: List<WireBar> = emptyList(),
    val halts: List<Halt>? = null,
    val feed: Feed? = null,
)

@Serializable
data class Quote(
    @SerialName("instrument_id") val instrumentId: String,
    @SerialName("last_price") val lastPrice: Double? = null,
    @SerialName("last_trade_at") val lastTradeAt: UtcInstant? = null,
    @SerialName("prev_regular_close") val prevRegularClose: Double? = null,
    val change: Double? = null,
    @SerialName("change_pct") val changePct: Double? = null,
    @SerialName("day_volume") val dayVolume: Long? = null,
    val session: String = "closed",
    val source: String = "",
    val feed: Feed? = null,
)

@Serializable
data class WireStamp(val utc: UtcInstant, val precision: String = "second")

@Serializable
data class StoryLink(
    @SerialName("instrument_id") val instrumentId: String,
    val match: String,
    val reason: String = "",
    val confidence: Double = 0.0,
)

@Serializable
data class SyndicatedCopy(
    val publisher: String = "",
    val provider: String = "",
    val url: String = "",
    @SerialName("published_at") val publishedAt: WireStamp? = null,
)

@Serializable
data class Story(
    @SerialName("story_id") val storyId: String,
    @SerialName("cluster_id") val clusterId: String = "",
    val headline: String,
    val summary: String? = null,
    val publisher: String = "",
    val provider: String = "",
    val url: String = "",
    @SerialName("published_at") val publishedAt: WireStamp,
    @SerialName("first_received_at") val firstReceivedAt: UtcInstant,
    @SerialName("updated_at") val updatedAt: List<UtcInstant> = emptyList(),
    val kind: String = "general",
    /** "published" (publisher's time), "observed" (crawler first saw it, e.g. GDELT) or "scheduled" (planned release). */
    @SerialName("time_basis") val timeBasis: String = "published",
    val links: List<StoryLink> = emptyList(),
    val syndicated: List<SyndicatedCopy> = emptyList(),
    val relevance: Double = 0.0,
)

@Serializable
data class CoverageGapW(val start: UtcInstant, val end: UtcInstant, val reason: String = "")

@Serializable
data class CoverageW(
    val provider: String,
    val kind: String = "news",
    val from: UtcInstant,
    val to: UtcInstant,
    val status: String,
    val gaps: List<CoverageGapW> = emptyList(),
)

@Serializable
data class NewsPage(
    val stories: List<Story> = emptyList(),
    @SerialName("next_cursor") val nextCursor: String? = null,
    val feed: Feed? = null,
    /** One feed per news provider (backend shape); outages are read from these too. */
    val feeds: List<Feed> = emptyList(),
    val outages: List<Outage> = emptyList(),
    val coverage: List<CoverageW> = emptyList(),
)

@Serializable
data class CalendarDayW(
    val date: String,
    val status: String,
    @SerialName("regular_open_utc") val regularOpenUtc: UtcInstant? = null,
    @SerialName("regular_close_utc") val regularCloseUtc: UtcInstant? = null,
    @SerialName("pre_open_utc") val preOpenUtc: UtcInstant? = null,
    @SerialName("post_close_utc") val postCloseUtc: UtcInstant? = null,
)

@Serializable
data class ProviderStatus(
    val name: String = "",
    val kind: String = "",
    val configured: Boolean = false,
    val healthy: Boolean = false,
    val mode: String? = null,
    @SerialName("as_of") val asOf: UtcInstant? = null,
    @SerialName("quota_left") val quotaLeft: Long? = null,
    val message: String? = null,
)

@Serializable
data class ApiErrorBody(val error: ApiError)

@Serializable
data class ApiError(
    val code: String,
    val message: String = "",
    val retryable: Boolean = false,
    val provider: String? = null,
    @SerialName("retry_after_s") val retryAfterS: Double? = null,
)

@Serializable
data class TokenResponse(
    @SerialName("access_token") val accessToken: String,
    @SerialName("access_expires_at") val accessExpiresAt: UtcInstant,
    @SerialName("refresh_token") val refreshToken: String,
    @SerialName("refresh_expires_at") val refreshExpiresAt: UtcInstant,
    @SerialName("device_id") val deviceId: String,
) {
    /** SR-41: never print tokens (logs, crash messages, debugger dumps). */
    override fun toString() = "TokenResponse(deviceId=$deviceId, accessExpiresAt=$accessExpiresAt, refreshExpiresAt=$refreshExpiresAt, tokens=[REDACTED])"
}

@Serializable
data class EnrollRequest(
    @SerialName("enrollment_code") val enrollmentCode: String,
    @SerialName("device_name") val deviceName: String,
) {
    /** The one-time code is a secret too (SR-41). */
    override fun toString() = "EnrollRequest(deviceName=$deviceName, enrollmentCode=[REDACTED])"
}

@Serializable
data class RefreshRequest(@SerialName("refresh_token") val refreshToken: String) {
    /** SR-41: never print the refresh token. */
    override fun toString() = "RefreshRequest(refreshToken=[REDACTED])"
}

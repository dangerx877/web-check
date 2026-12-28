package minutelens.analysis

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import java.io.File
import java.time.Instant
import java.time.LocalDate

internal fun analysisDir(): File =
    File(System.getProperty("minutelens.analysisDir") ?: System.getProperty("user.dir")).absoluteFile

internal fun readJson(f: File): JsonElement = Json.parseToJsonElement(f.readText())

internal fun JsonElement?.isNull() = this == null || this is JsonNull
internal operator fun JsonElement.get(key: String): JsonElement? = (this as JsonObject)[key]
internal fun JsonElement.str(): String = jsonPrimitive.content
internal fun JsonElement?.strOrNull(): String? = if (isNull()) null else this!!.jsonPrimitive.content
internal fun JsonElement?.dbl(): Double? = if (isNull()) null else this!!.jsonPrimitive.doubleOrNull
internal fun JsonElement.lng(): Long = jsonPrimitive.longOrNull ?: jsonPrimitive.content.toDouble().toLong()
internal fun JsonElement.bool(): Boolean = jsonPrimitive.booleanOrNull!!
internal fun JsonElement.arr(): JsonArray = jsonArray
internal fun JsonElement.obj(): JsonObject = jsonObject

internal fun inst(s: String): Instant = Instant.parse(s)

internal fun barFromJson(j: JsonElement): Bar {
    val start = inst(j["start"]!!.str())
    return Bar(
        start = start,
        end = j["end"]?.let { inst(it.str()) } ?: start.plusSeconds(60),
        open = j["open"].dbl() ?: j["close"].dbl()!!,
        high = j["high"].dbl() ?: j["close"].dbl()!!,
        low = j["low"].dbl() ?: j["close"].dbl()!!,
        close = j["close"].dbl()!!,
        volume = j["volume"]?.lng() ?: 0L,
        session = Session.parse(j["session"]!!.str()),
        status = BarStatus.parse(j["status"]!!.str()),
        revision = j["revision"]?.lng()?.toInt() ?: 0,
    )
}

internal fun storyFromJson(j: JsonElement): Story = Story(
    storyId = j["story_id"]!!.str(),
    clusterId = j["cluster_id"]!!.str(),
    publishedAt = Stamp(inst(j["published_at"]!!["utc"]!!.str()), Precision.parse(j["published_at"]!!["precision"]!!.str())),
    firstReceivedAt = inst(j["first_received_at"]!!.str()),
    links = (j["links"] as? JsonArray)?.map {
        Link(it["instrument_id"]!!.str(), LinkMatch.valueOf(it["match"]!!.str().uppercase()), it["reason"]!!.str(),
            it["confidence"].dbl() ?: 0.0)
    } ?: emptyList(),
    relevance = j["relevance"].dbl() ?: 1.0,
)

internal fun calendarFromJson(j: JsonElement): MarketCalendar = MarketCalendar(j.arr().map {
    CalendarDay(
        date = LocalDate.parse(it["date"]!!.str()),
        status = DayStatus.parse(it["status"]!!.str()),
        preOpenUtc = it["pre_open_utc"].strOrNull()?.let(::inst),
        regularOpenUtc = it["regular_open_utc"].strOrNull()?.let(::inst),
        regularCloseUtc = it["regular_close_utc"].strOrNull()?.let(::inst),
        postCloseUtc = it["post_close_utc"].strOrNull()?.let(::inst),
    )
})

/** Builds bars quickly for hand-written tests. Times are UTC "HH:MM" on [day]. */
internal class BarBuilder(private val day: String = "2026-03-09") {
    val bars = mutableListOf<Bar>()
    fun t(hhmm: String): Instant = inst("${day}T$hhmm:00Z")
    fun bar(
        hhmm: String, close: Double, session: Session = Session.REGULAR, status: BarStatus = BarStatus.FINAL,
        revision: Int = 0, volume: Long = 100,
    ): BarBuilder {
        val s = t(hhmm)
        bars += Bar(s, s.plusSeconds(60), close, close, close, close, volume, session, status, revision)
        return this
    }
    /** Consecutive final bars starting at [fromHhmm] with the given closes. */
    fun run(fromHhmm: String, vararg closes: Double, session: Session = Session.REGULAR): BarBuilder {
        var s = t(fromHhmm)
        for (c in closes) {
            bars += Bar(s, s.plusSeconds(60), c, c, c, c, 100, session, BarStatus.FINAL, 0)
            s = s.plusSeconds(60)
        }
        return this
    }
    fun series() = BarSeries(bars)
}

internal fun prim(v: Any?): JsonElement = when (v) {
    null -> JsonNull
    is Number -> JsonPrimitive(v)
    is String -> JsonPrimitive(v)
    is Boolean -> JsonPrimitive(v)
    else -> error("unsupported")
}

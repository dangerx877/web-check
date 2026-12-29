package app.minutelens.data

import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import okhttp3.ResponseBody
import okio.utf8Size
import java.io.IOException

/** Response bodies are capped (10 MiB) so a broken or hostile server cannot exhaust memory. */
const val MAX_BODY_BYTES: Long = 10L * 1024 * 1024

fun ResponseBody.readCapped(max: Long = MAX_BODY_BYTES): String {
    val src = source()
    if (src.request(max + 1)) throw IOException("response too large")
    return src.buffer.readUtf8()
}

/** Decode a list that may arrive bare (`[...]`) or wrapped (`{"<key>": [...]}`). */
fun <T> decodeListTolerant(text: String, keys: List<String>, ser: KSerializer<T>): List<T> {
    val el = WireJson.parseToJsonElement(text)
    val arr: JsonElement = when (el) {
        is JsonArray -> el
        is JsonObject -> keys.firstNotNullOfOrNull { el[it] as? JsonArray } ?: JsonArray(emptyList())
        else -> JsonArray(emptyList())
    }
    return WireJson.decodeFromJsonElement(ListSerializer(ser), arr)
}

/** Decode an object that may arrive bare or wrapped (`{"<key>": {...}}`). */
fun <T> decodeObjectTolerant(text: String, key: String, ser: KSerializer<T>): T {
    val el = WireJson.parseToJsonElement(text)
    val inner = (el as? JsonObject)?.get(key) as? JsonObject ?: el
    return WireJson.decodeFromJsonElement(ser, inner)
}

fun feedOf(text: String): Feed? = runCatching {
    val el = WireJson.parseToJsonElement(text) as? JsonObject ?: return null
    el["feed"]?.let { WireJson.decodeFromJsonElement(Feed.serializer(), it) }
}.getOrNull()

/** SR-42: largest accumulated `data` of one SSE event (UTF-8 bytes). Larger events are dropped whole. */
const val MAX_SSE_EVENT_BYTES: Long = 1L * 1024 * 1024

/** Server-sent-events line parser (W3C EventSource rules, minus `retry`). */
class SseParser(private val maxEventBytes: Long = MAX_SSE_EVENT_BYTES) {
    data class Event(val id: String?, val event: String, val data: String)

    private var event: String? = null
    private val data = StringBuilder()
    private var dataBytes = 0L
    private var hasData = false
    private var oversize = false
    var lastEventId: String? = null
        private set
    /** Events dropped because their data exceeded [maxEventBytes]. */
    var droppedOversize: Int = 0
        private set

    /** Feed one line (without the newline). Returns an event when a blank line completes one. */
    fun line(line: String): Event? {
        if (line.isEmpty()) {
            if (oversize) { droppedOversize++; reset(); return null }
            if (!hasData) { event = null; return null }
            val ev = Event(lastEventId, event ?: "message", data.toString())
            reset()
            return ev
        }
        if (line.startsWith(":")) return null
        val colon = line.indexOf(':')
        val field = if (colon < 0) line else line.substring(0, colon)
        var value = if (colon < 0) "" else line.substring(colon + 1)
        if (value.startsWith(" ")) value = value.substring(1)
        when (field) {
            "event" -> event = value
            "data" -> {
                if (oversize) return null   // keep discarding until the event ends
                val add = value.utf8Size() + if (hasData) 1 else 0
                if (dataBytes + add > maxEventBytes) {
                    oversize = true; data.setLength(0); data.trimToSize(); dataBytes = 0
                    return null
                }
                if (hasData) data.append('\n')
                data.append(value); dataBytes += add; hasData = true
            }
            "id" -> if (!value.contains('\u0000')) lastEventId = value
        }
        return null
    }

    private fun reset() {
        event = null; data.setLength(0); dataBytes = 0; hasData = false; oversize = false
        if (data.capacity() > 64 * 1024) data.trimToSize()
    }
}

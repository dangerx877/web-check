package app.minutelens.data

import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import okhttp3.ResponseBody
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

/** Server-sent-events line parser (W3C EventSource rules, minus `retry`). */
class SseParser {
    data class Event(val id: String?, val event: String, val data: String)

    private var event: String? = null
    private val data = StringBuilder()
    private var hasData = false
    var lastEventId: String? = null
        private set

    /** Feed one line (without the newline). Returns an event when a blank line completes one. */
    fun line(line: String): Event? {
        if (line.isEmpty()) {
            if (!hasData) { event = null; return null }
            val ev = Event(lastEventId, event ?: "message", data.toString())
            event = null; data.setLength(0); hasData = false
            return ev
        }
        if (line.startsWith(":")) return null
        val colon = line.indexOf(':')
        val field = if (colon < 0) line else line.substring(0, colon)
        var value = if (colon < 0) "" else line.substring(colon + 1)
        if (value.startsWith(" ")) value = value.substring(1)
        when (field) {
            "event" -> event = value
            "data" -> { if (hasData) data.append('\n'); data.append(value); hasData = true }
            "id" -> if (!value.contains('\u0000')) lastEventId = value
        }
        return null
    }
}

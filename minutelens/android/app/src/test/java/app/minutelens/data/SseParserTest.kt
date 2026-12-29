package app.minutelens.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class SseParserTest {
    @Test fun parsesMultiLineDataCommentsAndIds() {
        val p = SseParser()
        val out = listOf(": hello", "id: 7", "event: news", "data: {\"a\":", "data: 1}", "").mapNotNull { p.line(it) }
        assertEquals(listOf(SseParser.Event("7", "news", "{\"a\":\n1}")), out)
        assertEquals("7", p.lastEventId)
    }

    @Test fun blankLineWithoutDataDispatchesNothing() {
        val p = SseParser()
        assertNull(p.line("event: x"))
        assertNull(p.line(""))
        assertEquals("message", p.line("data:x").let { p.line("") }!!.event)
    }
}

class SseParserCapTest {
    @Test fun oversizeEventIsDroppedAndTheNextOneStillParses() {
        val p = SseParser(maxEventBytes = 100)
        val chunk = "x".repeat(40)
        val out = (listOf("event: news") + List(5) { "data: $chunk" } + listOf("", "event: quote", "data: ok", ""))
            .mapNotNull { p.line(it) }
        assertEquals(listOf(SseParser.Event(null, "quote", "ok")), out)
        assertEquals(1, p.droppedOversize)
    }

    @Test fun capCountsUtf8BytesAndAllowsExactlyTheLimit() {
        val p = SseParser(maxEventBytes = 10)
        assertEquals("aaaa\nbbbbb", listOf("data: aaaa", "data: bbbbb", "").mapNotNull { p.line(it) }.single().data)   // 4 + 1 + 5 = 10
        assertNull(listOf("data: ééééé", "data: x", "").firstNotNullOfOrNull { p.line(it) })                         // 10 + 2 bytes
        assertEquals(1, p.droppedOversize)
    }

    @Test fun defaultCapIsOneMebibyte() {
        assertEquals(1_048_576L, MAX_SSE_EVENT_BYTES)
        val p = SseParser()
        val line = "data: " + "y".repeat(600_000)
        assertNull(listOf(line, line, "").firstNotNullOfOrNull { p.line(it) })
        assertEquals(1, p.droppedOversize)
    }
}

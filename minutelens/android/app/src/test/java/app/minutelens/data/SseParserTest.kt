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

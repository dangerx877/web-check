package app.minutelens.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LinkValidatorTest {
    @Test fun acceptsPlainHttps() {
        assertEquals("https://www.example.com/news/1?x=1", LinkValidator.safeHttpsUrl("https://www.example.com/news/1?x=1"))
        assertEquals("https://example.com:443/a", LinkValidator.safeHttpsUrl("https://example.com:443/a"))
    }

    @Test fun rejectsUnsafeSchemesAndForms() {
        listOf(
            "http://example.com/a", "javascript:alert(1)", "JAVASCRIPT:alert(1)", "intent://x#Intent;end", "file:///etc/passwd",
            "content://x/y", "data:text/html,hi", "ftp://example.com", "//example.com/a", "/relative", "",
            "https://user:pw@example.com/", "https://example.com:8443/", "https://127.0.0.1/a", "https://[::1]/a",
            "https://exa mple.com/", "https://example.com/\u202Eabc", "https://example.com/\nx", "https://localhost/",
            "https://" + "a".repeat(2050) + ".com",
        ).forEach { assertNull(it, LinkValidator.safeHttpsUrl(it)) }
        assertNull(LinkValidator.safeHttpsUrl(null))
    }

    @Test fun showsPunycodeHost() {
        assertEquals("xn--pple-43d.com", LinkValidator.displayHost("https://xn--pple-43d.com/a"))
        assertEquals("example.com", LinkValidator.displayHost("https://Example.COM/a"))
    }

    @Test fun backendUrlRules() {
        assertEquals("https://ml.example.ts.net", LinkValidator.safeBackendUrl("https://ml.example.ts.net/"))
        assertNull(LinkValidator.safeBackendUrl("https://ml.example.ts.net/?q=1"))
        assertNull(LinkValidator.safeBackendUrl("http://ml.example.ts.net"))
    }

    @Test fun combinedEnrollmentString() {
        val e = EnrollmentInput.parseCombined("https://ml.example.ts.net/#ABCD-EFGH-JKMN-PQRS-TVWX")!!
        assertEquals("https://ml.example.ts.net", e.baseUrl)
        assertEquals("ABCDEFGHJKMNPQRSTVWX", e.code)
        assertEquals("ml.example.ts.net", e.host)
        assertNull(EnrollmentInput.parseCombined("http://ml.example.ts.net/#ABCDEFGHJK"))
        assertNull(EnrollmentInput.parseCombined("ABCDEFGHJK"))
    }

    @Test fun textSafetyStripsControlBidiAndCaps() {
        assertEquals("abc def", TextSafety.clean("a\u202Eb\u200Bc\u0007  def"))
        assertEquals(500, TextSafety.headline("x".repeat(1_000_000)).length)
        // Markup stays inert text; it is never interpreted.
        assertEquals("<script>alert(1)</script>", TextSafety.clean("<script>alert(1)</script>"))
    }

    /** SR-37: same numeric-host rule as the backend (providers/news/text.py `_is_ip_literal`). */
    @Test fun rejectsShorthandHexAndDecimalIpv4Hosts() {
        listOf(
            "https://127.1/", "https://127.0.1/", "https://0x7f.0.0.1/", "https://0x7F000001/", "https://2130706433/",
            "https://017700000001/", "https://10.0.0.1./", "https://example.123/", "https://foo.0x1f/", "https://[::ffff:127.0.0.1]/",
        ).forEach { assertNull(it, LinkValidator.safeHttpsUrl(it)) }
        listOf("127.1", "0x7f.0.0.1", "2130706433", "1.2.3.4", "a.b.99", "[::1]", "::1", "a.0X1F").forEach { assertTrue(it, LinkValidator.isIpLiteral(it)) }
        listOf("example.com", "123.example.com", "a1.b2.io", "0x7f.example.org", "news.example.co.uk").forEach { assertFalse(it, LinkValidator.isIpLiteral(it)) }
        assertEquals("https://123.example.com/a", LinkValidator.safeHttpsUrl("https://123.example.com/a"))
        assertNull(LinkValidator.safeBackendUrl("https://127.1"))
        assertNull(LinkValidator.safeHttpsUrl("https://printer.local/"))
    }
}

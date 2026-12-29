package app.minutelens.domain

import androidx.compose.ui.text.input.KeyboardType
import app.minutelens.data.Feed
import app.minutelens.data.Quote
import app.minutelens.settings.WatchItem
import app.minutelens.ui.components.partialTagLeft
import app.minutelens.ui.screens.ENROLL_CODE_KEYBOARD
import app.minutelens.ui.screens.SERVER_KEEPS_TEXT
import app.minutelens.ui.screens.watchMicSuffix
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant

class DisplayTextTest {
    /** QA-09: "1 news-bearing minute", "1 valid pair". */
    @Test fun pluralsInCorrelationTexts() {
        assertEquals("Score suppressed: Only 1 valid pair (minimum 30). Only 1 news-bearing minute (minimum 5).",
            Plural.fix("Score suppressed: Only 1 valid pairs (minimum 30). Only 1 news-bearing minutes (minimum 5)."))
        assertEquals("Only 11 news-bearing minutes and 21 valid pairs, 0 valid pairs", Plural.fix("Only 11 news-bearing minutes and 21 valid pairs, 0 valid pairs"))
        assertEquals("Pearson r over 1 news-bearing minute among 31 valid pairs, horizon 1 min.",
            Plural.fix("Pearson r over 1 news-bearing minutes among 31 valid pairs, horizon 1 min."))
        assertEquals("1 valid pair", Plural.of(1, "valid pair", "valid pairs"))
        assertEquals("0 valid pairs", Plural.of(0, "valid pair", "valid pairs"))
        assertEquals("5 news-bearing minutes", Plural.of(5, "news-bearing minute", "news-bearing minutes"))
    }

    /** QA-09: the MIC is shown as its own text, so a long name cannot push it out of the row. */
    @Test fun watchRowMic() {
        assertEquals(" · XNYS", watchMicSuffix(WatchItem("XNYS:ACME", "ACME", "Acme Industrial Holdings", "XNYS")))
        assertEquals(" · XNYS", watchMicSuffix(WatchItem("XNYS:ACME", "ACME", "Acme Industrial Holdings", "")))
        assertEquals("XNAS", watchMicSuffix(WatchItem("XNAS:X", "X", "", "XNAS")))
    }

    /** QA-09: the "PARTIAL" tag always fits inside the chart, also for the right-most candle. */
    @Test fun partialTagStaysInsideTheCanvas() {
        val w = 800f; val tag = 70f; val margin = 7f
        for (x in listOf(0f, 3f, 40f, 400f, 760f, 790f, 799f, 800f)) {
            val left = partialTagLeft(x, bodyW = 4f, tagW = tag, width = w, margin = margin)
            assertTrue("x=$x left=$left", left >= margin && left + tag <= w - margin)
        }
        assertEquals(400f - 35f, partialTagLeft(400f, 4f, tag, w, margin))     // centred when it fits
        assertEquals(760f - 4f - tag, partialTagLeft(760f, 4f, tag, w, margin)) // left of a candle near the right edge
        assertEquals(w - margin - tag, partialTagLeft(799f, 4f, tag, w, margin)) // never past the edge
    }

    /** The provider and coverage note come only from the backend's feed; the app names no provider itself. */
    @Test fun sourceLineUsesBackendProviderAndCoverageNote() {
        val feed = Feed(provider = "alpaca", mode = "realtime", asOf = Instant.parse("2026-03-09T15:00:00Z"),
            coverageNote = "IEX venue only (~2–3 % of US volume)")
        val q = Quote("XNAS:AAPL", lastPrice = 1.0, source = "iex", feed = feed)
        val badge = FeedStatusMapper.badge(feed, null, false, Instant.parse("2026-03-09T15:00:30Z"))
        assertEquals("Source alpaca (iex) · IEX venue only (~2–3 % of US volume)", SourceText.line(badge, q))
        val other = Feed(provider = "someprovider", mode = "delayed", coverageNote = "consolidated (SIP), 15-min delayed")
        assertEquals("Source someprovider · consolidated (SIP), 15-min delayed", SourceText.line(FeedStatusMapper.badge(other, null, false, Instant.EPOCH), null))
        assertEquals("Source —", SourceText.line(null, null))
    }

    @Test fun noHardCodedProviderNamesInAppSourcesOrServerKeepsText() {
        val names = listOf("finnhub", "alpaca", "polygon", "massive", "iex cloud", "tiingo")
        File("src/main/java").walkTopDown().filter { it.isFile && it.extension == "kt" }.forEach { f ->
            val t = f.readText().replace(Regex("SERVER_KEEPS_TEXT = \"\"\"[\\s\\S]*?\"\"\""), "").lowercase()
            names.forEach { n -> assertFalse("$n in ${f.name}", t.contains(n)) }
        }
        // The "What the server keeps" text is the exception: it mirrors docs/privacy.md word for word (PrivacyTextTest),
        // which names the server's default price source. Prices on screen still name only what the backend reports.
        assertTrue(SERVER_KEEPS_TEXT.contains("Alpaca (the default price source)"))
    }

    /** SR-45: the enrollment code uses a password keyboard (no suggestions or learning), no autocorrect. */
    @Test fun enrollmentCodeKeyboard() {
        assertEquals(KeyboardType.Password, ENROLL_CODE_KEYBOARD.keyboardType)
        assertEquals(false, ENROLL_CODE_KEYBOARD.autoCorrectEnabled)
    }
}

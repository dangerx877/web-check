package app.minutelens.domain

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant
import java.time.ZoneId

class FormatTest {
    private val ny = ZoneId.of("America/New_York")

    @Test fun changesCarrySignArrowAndLabel() {
        val up = NumberFormat.change(1.5, 0.75)
        assertEquals("▲ +1.50 (+0.75%)", up.text); assertEquals("up", up.label); assertEquals(Direction.UP, up.direction)
        val down = NumberFormat.change(-2.0, -1.0)
        assertEquals("▼ −2.00 (−1.00%)", down.text); assertEquals("down", down.label)
        val flat = NumberFormat.change(0.0, 0.0)
        assertEquals("■ 0.00 (0.00%)", flat.text); assertEquals("unchanged", flat.label)
        assertEquals("no data", NumberFormat.change(null, null).label)
        assertTrue(down.contentDescription.startsWith("down 2.00 dollars"))
    }

    @Test fun tinyNegativeRoundsToUnchangedNotMinusZero() {
        assertEquals("0.00%", NumberFormat.signedPct(-0.0001))
        assertEquals(Direction.FLAT, NumberFormat.direction(-0.0001))
    }

    @Test fun pctAndPrices() {
        assertEquals("▲ +2.00%", NumberFormat.pctChange(2.0).text)
        assertEquals("$1,234.50", NumberFormat.price(1234.5))
        assertEquals("$0.8420", NumberFormat.price(0.842))
        assertEquals("1.23M", NumberFormat.volume(1_234_567))
    }

    @Test fun timesAlwaysShowZoneIncludingDst() {
        // 2026-03-06 is EST (UTC-5); 2026-03-09 is EDT (UTC-4) after the 2026-03-08 DST change.
        assertEquals("09:30:00 EST", TimeFormat.time(Instant.parse("2026-03-06T14:30:00Z"), ny))
        assertEquals("10:03:25 EDT", TimeFormat.time(Instant.parse("2026-03-09T14:03:25Z"), ny))
        assertEquals("15:03:25 UTC", TimeFormat.time(Instant.parse("2026-03-09T15:03:25Z"), ZoneId.of("UTC")))
        assertEquals("10:03–10:04 EDT", TimeFormat.barRange(Instant.parse("2026-03-09T14:03:00Z"), Instant.parse("2026-03-09T14:04:00Z"), ny))
        // November fall-back: 01:30 occurs twice; the abbreviation disambiguates.
        assertEquals("01:30:00 EDT", TimeFormat.time(Instant.parse("2026-11-01T05:30:00Z"), ny))
        assertEquals("01:30:00 EST", TimeFormat.time(Instant.parse("2026-11-01T06:30:00Z"), ny))
    }

    @Test fun stampsKeepPrecisionAndDateOnlyIsTimeUnknown() {
        val t = Instant.parse("2026-03-09T14:03:25.123Z")
        assertEquals("Mar 9, 10:03:25.123 EDT", TimeFormat.stamp(t, "millisecond", ny))
        assertEquals("Mar 9, 10:03:25 EDT", TimeFormat.stamp(t, "second", ny))
        assertEquals("Mar 9, 10:03 EDT", TimeFormat.stamp(t, "minute", ny))
        assertEquals("Mar 9, 2026 (time unknown)", TimeFormat.stamp(Instant.parse("2026-03-09T00:00:00Z"), "day", ny))
    }
}

package app.minutelens.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

/** SR-41: token-bearing wire objects never print their secrets. */
class WireRedactionTest {
    @Test fun tokenObjectsRedactSecretsInToString() {
        val t = TokenResponse("mla_SECRETACCESS", Instant.parse("2026-03-09T15:15:00Z"), "mlr_SECRETREFRESH", Instant.parse("2026-04-08T15:00:00Z"), "dev-1")
        listOf(t.toString(), RefreshRequest("mlr_SECRETREFRESH").toString(), EnrollRequest("ABCDEFGHJKMNPQRSTVWX", "Pixel").toString(),
            "$t", listOf(t).toString()).forEach { s ->
            assertFalse(s, s.contains("SECRET")); assertFalse(s, s.contains("ABCDEFGHJK"))
            assertTrue(s, s.contains("REDACTED"))
        }
        assertTrue(t.toString().contains("dev-1"))
        // Serialization still carries the values.
        assertTrue(WireJson.encodeToString(RefreshRequest.serializer(), RefreshRequest("mlr_X")).contains("mlr_X"))
    }
}

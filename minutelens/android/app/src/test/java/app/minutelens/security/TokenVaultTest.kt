package app.minutelens.security

import app.minutelens.data.TokenResponse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.time.Instant
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** Software AES key standing in for the Android Keystore key on the JVM. */
class SoftwareKeyProvider : KeyProvider {
    var key: SecretKey? = null
    var deleted = 0
    override fun existingKey() = key
    override fun getOrCreateKey(): SecretKey = key ?: KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { key = it }
    override fun delete() { key = null; deleted++ }
}

class TokenVaultTest {
    @get:Rule val tmp = TemporaryFolder()
    private val t = TokenResponse("access-secret", Instant.parse("2026-03-09T15:15:00Z"), "refresh-secret", Instant.parse("2026-04-08T15:00:00Z"), "dev-1")

    @Test fun roundTripAndNoPlaintextOnDisk() {
        val f = File(tmp.root, "tokens.bin"); val keys = SoftwareKeyProvider()
        val v = TokenVault(f, keys)
        v.save(t)
        val bytes = f.readBytes().toString(Charsets.ISO_8859_1)
        assertFalse(bytes.contains("access-secret")); assertFalse(bytes.contains("refresh-secret"))
        assertEquals(t, TokenVault(f, keys).load())
    }

    @Test fun ivIsFreshPerSave() {
        val f = File(tmp.root, "tokens.bin"); val keys = SoftwareKeyProvider()
        val v = TokenVault(f, keys)
        v.save(t); val a = f.readBytes()
        v.save(t); val b = f.readBytes()
        assertFalse(a.contentEquals(b))
    }

    @Test fun tamperingCountsAsSignedOutAndDeletesBlobAndKey() {
        val f = File(tmp.root, "tokens.bin"); val keys = SoftwareKeyProvider()
        TokenVault(f, keys).save(t)
        val b = f.readBytes(); b[b.size - 1] = (b[b.size - 1].toInt() xor 1).toByte(); f.writeBytes(b)
        assertNull(TokenVault(f, keys).load())
        assertFalse(f.exists()); assertEquals(1, keys.deleted)
    }

    @Test fun missingKeyCountsAsSignedOut() {
        val f = File(tmp.root, "tokens.bin"); val keys = SoftwareKeyProvider()
        TokenVault(f, keys).save(t)
        keys.key = null   // e.g. restored to another device or key invalidated
        assertNull(TokenVault(f, keys).load())
        assertFalse(f.exists())
    }

    @Test fun clearDeletesBlobAndKey() {
        val f = File(tmp.root, "tokens.bin"); val keys = SoftwareKeyProvider()
        val v = TokenVault(f, keys); v.save(t)
        v.clear()
        assertFalse(f.exists()); assertNull(keys.key); assertTrue(keys.deleted >= 1)
    }
}

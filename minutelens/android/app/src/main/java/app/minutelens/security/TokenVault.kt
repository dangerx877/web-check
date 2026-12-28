package app.minutelens.security

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import app.minutelens.data.TokenResponse
import app.minutelens.data.WireJson
import java.io.File
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Where the session tokens live. */
interface TokenStore {
    fun load(): TokenResponse?
    fun save(tokens: TokenResponse)
    /** Delete the tokens AND the encryption key. */
    fun clear()
}

class InMemoryTokenStore(private var tokens: TokenResponse? = null) : TokenStore {
    override fun load() = tokens
    override fun save(tokens: TokenResponse) { this.tokens = tokens }
    override fun clear() { tokens = null }
}

/** Supplies the AES-256 key. Production: a non-exportable Android Keystore key. */
interface KeyProvider {
    /** The existing key, or null if none exists. */
    fun existingKey(): SecretKey?
    /** The existing key or a newly generated one. */
    fun getOrCreateKey(): SecretKey
    fun delete()
}

/**
 * AES-256-GCM key generated inside Android Keystore (contract §12, SR-08). StrongBox-backed when the device has it
 * (many Samsung Galaxy models do), otherwise TEE/software Keystore. Non-exportable; Keystore generates the IVs.
 * No per-use user authentication (it would break refresh during a session).
 */
class AndroidKeystoreKeyProvider(private val alias: String = ALIAS) : KeyProvider {
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    override fun existingKey(): SecretKey? = (keyStore().getEntry(alias, null) as? KeyStore.SecretKeyEntry)?.secretKey

    override fun getOrCreateKey(): SecretKey {
        existingKey()?.let { return it }
        return try {
            generate(strongBox = Build.VERSION.SDK_INT >= 28)
        } catch (e: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    private fun generate(strongBox: Boolean): SecretKey {
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .apply { if (strongBox) setIsStrongBoxBacked(true) }
            .build()
        gen.init(spec)
        return gen.generateKey()
    }

    override fun delete() {
        try { keyStore().deleteEntry(alias) } catch (e: Exception) { /* already gone */ }
    }

    companion object { const val ALIAS = "minutelens_token_key_v1" }
}

/**
 * Encrypted token blob in no-backup storage:
 * `version(1) | idLen(2) | device_id | ivLen(1) | iv | AES-GCM(json)+tag`, AAD = `"minutelens/tokens/v1|" + device_id`.
 * A missing key, invalidated key, bad tag or any parse error counts as signed out: blob and key are deleted.
 * There is never a plaintext fallback.
 */
class TokenVault(private val file: File, private val keys: KeyProvider) : TokenStore {

    override fun load(): TokenResponse? {
        if (!file.exists()) return null
        return try {
            val key = keys.existingKey() ?: throw IllegalStateException("key missing")
            val buf = ByteBuffer.wrap(file.readBytes())
            require(buf.get().toInt() == VERSION) { "unknown vault version" }
            val deviceId = ByteArray(buf.short.toInt() and 0xffff).also { buf.get(it) }.toString(Charsets.UTF_8)
            val iv = ByteArray(buf.get().toInt() and 0xff).also { buf.get(it) }
            val ct = ByteArray(buf.remaining()).also { buf.get(it) }
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad(deviceId))
            val tokens = WireJson.decodeFromString(TokenResponse.serializer(), String(cipher.doFinal(ct), Charsets.UTF_8))
            require(tokens.deviceId == deviceId) { "device id mismatch" }
            tokens
        } catch (e: Exception) {
            clear()
            null
        }
    }

    override fun save(tokens: TokenResponse) {
        val plain = WireJson.encodeToString(TokenResponse.serializer(), tokens).toByteArray(Charsets.UTF_8)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, keys.getOrCreateKey())
        cipher.updateAAD(aad(tokens.deviceId))
        val ct = cipher.doFinal(plain)
        plain.fill(0)
        val iv = cipher.iv
        val id = tokens.deviceId.toByteArray(Charsets.UTF_8)
        val out = ByteBuffer.allocate(1 + 2 + id.size + 1 + iv.size + ct.size)
            .put(VERSION.toByte()).putShort(id.size.toShort()).put(id).put(iv.size.toByte()).put(iv).put(ct)
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeBytes(out.array())
        if (!tmp.renameTo(file)) { file.delete(); tmp.renameTo(file) }
    }

    override fun clear() {
        file.delete()
        File(file.parentFile, file.name + ".tmp").delete()
        keys.delete()
    }

    private fun aad(deviceId: String) = "minutelens/tokens/v1|$deviceId".toByteArray(Charsets.UTF_8)

    private companion object {
        const val VERSION = 1
        const val TRANSFORMATION = "AES/GCM/NoPadding"
    }
}

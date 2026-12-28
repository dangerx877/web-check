package app.minutelens.security

import app.minutelens.data.ApiErrorBody
import app.minutelens.data.EnrollRequest
import app.minutelens.data.Problem
import app.minutelens.data.RefreshRequest
import app.minutelens.data.TokenResponse
import app.minutelens.data.WireJson
import app.minutelens.data.readCapped
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.time.Clock
import java.util.concurrent.TimeUnit

sealed interface AuthState {
    data object NotEnrolled : AuthState
    data class Enrolled(val deviceId: String) : AuthState
    /** The server rejected our refresh token (expired, revoked or reused): enroll again. Never Demo. */
    data object Expired : AuthState
}

sealed interface TokenResult {
    data class Token(val access: String) : TokenResult
    data class Failed(val problem: Problem) : TokenResult
}

/**
 * Owns the device session (contract §8, §12 SR-02/SR-03/SR-18): enrollment with a one-time code, refresh-token
 * rotation serialised behind ONE process-wide mutex, logout that always deletes local tokens and the Keystore key.
 * Never logs tokens or codes.
 */
class AuthManager(
    private val http: OkHttpClient,
    private val store: TokenStore,
    private val baseUrl: () -> String?,
    private val clock: Clock = Clock.systemUTC(),
) {
    private val mutex = Mutex()
    private val _state = MutableStateFlow<AuthState>(
        store.load()?.let { AuthState.Enrolled(it.deviceId) } ?: AuthState.NotEnrolled
    )
    val state: StateFlow<AuthState> = _state.asStateFlow()

    /** Number of refresh calls actually sent to the server (for tests / diagnostics). */
    @Volatile var refreshCallsSent: Int = 0
        private set

    suspend fun enroll(rawBaseUrl: String, code: String, deviceName: String): Problem? = withContext(Dispatchers.IO) {
        val base = LinkValidator.safeBackendUrl(rawBaseUrl)
            ?: return@withContext Problem.Api("invalid_input", "Backend URL must be https://host (no IP address, port 443)")
        val cleanCode = code.filter { it.isLetterOrDigit() }.uppercase()
        if (cleanCode.length !in 8..80) return@withContext Problem.Api("invalid_input", "Enter the one-time code from the server admin")
        val name = deviceName.filter { it.code in 0x20..0x7e }.take(64).ifBlank { "Android" }
        val body = WireJson.encodeToString(EnrollRequest.serializer(), EnrollRequest(cleanCode, name))
        val req = Request.Builder().url("$base/v1/auth/enroll").post(body.toRequestBody(JSON)).build()
        try {
            http.newCall(req).execute().use { resp ->
                val text = resp.body.readCapped()
                if (!resp.isSuccessful) return@withContext errorProblem(resp.code, text)
                val tokens = WireJson.decodeFromString(TokenResponse.serializer(), text)
                mutex.withLock {
                    store.save(tokens)
                    _state.value = AuthState.Enrolled(tokens.deviceId)
                }
                null
            }
        } catch (e: IOException) {
            Problem.Offline("Cannot reach the backend")
        } catch (e: kotlinx.serialization.SerializationException) {
            Problem.Api("internal", "Unexpected enrollment response")
        } catch (e: IllegalArgumentException) {
            Problem.Api("internal", "Unexpected enrollment response")
        }
    }

    /** A usable access token, refreshing first if it expires within 30 s. */
    suspend fun accessToken(): TokenResult {
        val t = mutex.withLock { store.load() } ?: return TokenResult.Failed(notEnrolledProblem())
        if (t.accessExpiresAt.isAfter(clock.instant().plusSeconds(30))) return TokenResult.Token(t.accessToken)
        return refresh(t.accessToken)
    }

    /**
     * Rotate tokens. [staleAccess] is the access token the caller saw rejected (or about to expire). If another
     * coroutine already rotated, the newer token is returned without a second refresh: re-using an old refresh token
     * would make the server revoke this device.
     */
    suspend fun refresh(staleAccess: String?): TokenResult = mutex.withLock {
        val current = store.load() ?: return@withLock TokenResult.Failed(notEnrolledProblem())
        if (staleAccess != null && current.accessToken != staleAccess &&
            current.accessExpiresAt.isAfter(clock.instant().plusSeconds(30))
        ) return@withLock TokenResult.Token(current.accessToken)
        val base = baseUrl() ?: return@withLock TokenResult.Failed(Problem.NotEnrolled)
        val body = WireJson.encodeToString(RefreshRequest.serializer(), RefreshRequest(current.refreshToken))
        val req = Request.Builder().url("$base/v1/auth/refresh").post(body.toRequestBody(JSON)).build()
        try {
            withContext(Dispatchers.IO) {
                refreshCallsSent++
                http.newCall(req).execute().use { resp ->
                    val text = resp.body.readCapped()
                    when {
                        resp.isSuccessful -> {
                            val tokens = WireJson.decodeFromString(TokenResponse.serializer(), text)
                            store.save(tokens)
                            _state.value = AuthState.Enrolled(tokens.deviceId)
                            TokenResult.Token(tokens.accessToken)
                        }
                        resp.code == 401 || resp.code == 403 -> {
                            store.clear()
                            _state.value = AuthState.Expired
                            TokenResult.Failed(Problem.SessionExpired)
                        }
                        else -> TokenResult.Failed(errorProblem(resp.code, text))
                    }
                }
            }
        } catch (e: IOException) {
            TokenResult.Failed(Problem.Offline("Cannot reach the backend"))
        } catch (e: kotlinx.serialization.SerializationException) {
            TokenResult.Failed(Problem.Api("internal", "Unexpected refresh response"))
        } catch (e: IllegalArgumentException) {
            TokenResult.Failed(Problem.Api("internal", "Unexpected refresh response"))
        }
    }

    /** The server rejected the session outright (session_expired): delete tokens, ask to enroll again. */
    suspend fun markExpired() = mutex.withLock {
        store.clear()
        _state.value = AuthState.Expired
    }

    /**
     * Sign out (SR-18): revoke the server session (best effort, 5 s), then ALWAYS delete the token blob and the
     * Keystore key. Returns true if the server confirmed the revocation.
     */
    suspend fun logout(): Boolean = mutex.withLock {
        val t = store.load()
        val base = baseUrl()
        var revoked = false
        if (t != null && base != null) {
            revoked = try {
                withContext(Dispatchers.IO) {
                    val quick = http.newBuilder().callTimeout(5, TimeUnit.SECONDS).build()
                    val req = Request.Builder().url("$base/v1/auth/logout")
                        .header("Authorization", "Bearer ${t.accessToken}")
                        .post(ByteArray(0).toRequestBody(null)).build()
                    quick.newCall(req).execute().use { it.isSuccessful }
                }
            } catch (e: IOException) { false }
        }
        store.clear()
        _state.value = AuthState.NotEnrolled
        revoked
    }

    private fun notEnrolledProblem(): Problem =
        if (_state.value == AuthState.Expired) Problem.SessionExpired else Problem.NotEnrolled

    companion object {
        val JSON = "application/json; charset=utf-8".toMediaType()

        fun errorProblem(httpCode: Int, body: String): Problem {
            val err = runCatching { WireJson.decodeFromString(ApiErrorBody.serializer(), body).error }.getOrNull()
            val code = err?.code ?: when (httpCode) {
                401 -> "unauthenticated"; 403 -> "forbidden"; 404 -> "not_found"; 429 -> "rate_limited"
                in 500..599 -> "internal"; else -> "invalid_input"
            }
            val msg = TextSafety.clean(err?.message ?: "HTTP $httpCode", 300)
            return when (code) {
                "session_expired" -> Problem.SessionExpired
                "rate_limited" -> Problem.RateLimited(err?.retryAfterS)
                "provider_unavailable" -> Problem.Outage(TextSafety.clean(err?.provider ?: "provider", 80), msg, null)
                "provider_not_configured" -> Problem.Outage(TextSafety.clean(err?.provider ?: "provider", 80), msg, null, notConfigured = true)
                else -> Problem.Api(code, msg)
            }
        }
    }
}

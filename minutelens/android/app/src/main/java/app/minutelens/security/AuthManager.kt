package app.minutelens.security

import app.minutelens.data.ApiErrorBody
import app.minutelens.data.EnrollRequest
import app.minutelens.data.Problem
import app.minutelens.data.RefreshRequest
import app.minutelens.data.TokenResponse
import app.minutelens.data.WireJson
import app.minutelens.data.readCapped
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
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
import java.time.Instant
import java.util.concurrent.TimeUnit

sealed interface AuthState {
    data object NotEnrolled : AuthState
    data class Enrolled(val deviceId: String) : AuthState
    /** The server rejected our refresh token (expired, revoked or reused): enroll again. Never Demo. */
    data object Expired : AuthState
    /**
     * SR-38: a refresh request may have reached the server but its response was lost, and no retry with the same
     * refresh token succeeded within the server's 30 s grace window. Sending that token again could count as reuse
     * and revoke the device, so the local session was set aside instead: enroll again. Never Demo.
     */
    data object ReEnrollRequired : AuthState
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
    private val sleep: suspend (Long) -> Unit = { delay(it) },
) {
    private val mutex = Mutex()

    /**
     * SR-38: a refresh whose outcome is unknown (the request may have been processed but the response was lost).
     * The server returns the same new pair for the immediately-previous refresh token within 30 s of rotation, so
     * until [firstSentAt] + [GRACE_SAFE_S] the same token may be retried safely; after that it must not be sent again.
     */
    private data class PendingRefresh(val refreshToken: String, val firstSentAt: Instant)
    private var pending: PendingRefresh? = null

    /** Refresh calls get a short, fixed budget so every retry still lands inside the server's grace window. */
    private val refreshHttp: OkHttpClient by lazy {
        http.newBuilder().callTimeout(REFRESH_CALL_TIMEOUT_S, TimeUnit.SECONDS).retryOnConnectionFailure(false).build()
    }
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
                    pending = null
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
        val p = pending?.takeIf { it.refreshToken == current.refreshToken }
        if (p == null) pending = null
        if (p != null && !withinGrace(p)) return@withLock giveUpLostRefresh()
        // Retry schedule (SR-38): the first attempt, then the same refresh token again at +2 s and +10 s after the
        // first send, while still inside the server's 30 s grace window. A later call that finds an unresolved
        // refresh makes one more attempt with the same token, still only inside the window.
        val schedule = if (p != null) emptyList() else RETRY_OFFSETS_MS
        var attempt = 0
        while (true) {
            val outcome = sendRefresh(base, current.refreshToken)
            when (outcome) {
                is RefreshOutcome.Done -> { pending = null; return@withLock outcome.result }
                is RefreshOutcome.NotDelivered -> {
                    // The request never reached the server (DNS, connect, TLS): the token is unchanged there.
                    if (pending == null) return@withLock TokenResult.Failed(Problem.Offline("Cannot reach the backend"))
                }
                is RefreshOutcome.Lost -> if (pending == null) pending = PendingRefresh(current.refreshToken, outcome.sentAt)
            }
            val pr = pending ?: return@withLock TokenResult.Failed(Problem.Offline("Cannot reach the backend"))
            val next = schedule.getOrNull(attempt++)?.let { pr.firstSentAt.plusMillis(it) } ?: break
            val wait = java.time.Duration.between(clock.instant(), next).toMillis()
            if (wait > 0) sleep(wait)
            if (!withinGrace(pr)) break
        }
        // Still unknown. The next refresh retries while the grace window lasts, and sets the session aside after it.
        val pr = pending
        if (pr != null && !withinGrace(pr)) return@withLock giveUpLostRefresh()
        TokenResult.Failed(Problem.Offline("Cannot reach the backend"))
    }

    private sealed interface RefreshOutcome {
        data class Done(val result: TokenResult) : RefreshOutcome
        /** Failed before the request could reach the server. */
        data object NotDelivered : RefreshOutcome
        /** Sent (or possibly sent), but no usable response arrived. */
        data class Lost(val sentAt: Instant) : RefreshOutcome
    }

    /** One POST /v1/auth/refresh. Caller holds [mutex]. */
    private suspend fun sendRefresh(base: String, refreshToken: String): RefreshOutcome {
        val body = WireJson.encodeToString(RefreshRequest.serializer(), RefreshRequest(refreshToken))
        val req = Request.Builder().url("$base/v1/auth/refresh").post(body.toRequestBody(JSON)).build()
        val sentAt = clock.instant()
        return try {
            withContext(Dispatchers.IO) {
                refreshCallsSent++
                refreshHttp.newCall(req).execute().use { resp ->
                    val text = resp.body.readCapped()
                    when {
                        resp.isSuccessful -> {
                            val tokens = WireJson.decodeFromString(TokenResponse.serializer(), text)
                            store.save(tokens)
                            _state.value = AuthState.Enrolled(tokens.deviceId)
                            RefreshOutcome.Done(TokenResult.Token(tokens.accessToken))
                        }
                        resp.code == 401 || resp.code == 403 -> {
                            store.clear()
                            _state.value = AuthState.Expired
                            RefreshOutcome.Done(TokenResult.Failed(Problem.SessionExpired))
                        }
                        else -> RefreshOutcome.Done(TokenResult.Failed(errorProblem(resp.code, text)))
                    }
                }
            }
        } catch (e: IOException) {
            if (isNotDelivered(e)) RefreshOutcome.NotDelivered else RefreshOutcome.Lost(sentAt)
        } catch (e: kotlinx.serialization.SerializationException) {
            // A 2xx we cannot read: the server did rotate, but we cannot use the new pair. Treat as lost.
            RefreshOutcome.Lost(sentAt)
        } catch (e: IllegalArgumentException) {
            RefreshOutcome.Lost(sentAt)
        }
    }

    private fun withinGrace(p: PendingRefresh): Boolean =
        clock.instant().isBefore(p.firstSentAt.plusSeconds(GRACE_SAFE_S))

    /**
     * The grace window passed with no confirmed outcome. Do NOT send the old refresh token again (the server would
     * see reuse and revoke the device). Delete the local tokens and key and ask the user to enroll again.
     */
    private fun giveUpLostRefresh(): TokenResult {
        pending = null
        store.clear()
        _state.value = AuthState.ReEnrollRequired
        return TokenResult.Failed(Problem.SessionExpired)
    }

    private fun isNotDelivered(e: IOException): Boolean =
        e is java.net.UnknownHostException || e is java.net.ConnectException || e is java.net.NoRouteToHostException ||
            e is javax.net.ssl.SSLHandshakeException ||
            (e is java.net.SocketTimeoutException && e.message?.contains("connect", ignoreCase = true) == true)

    /** The server rejected the session outright (session_expired): delete tokens, ask to enroll again. */
    suspend fun markExpired() = mutex.withLock {
        pending = null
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
        pending = null
        store.clear()
        _state.value = AuthState.NotEnrolled
        revoked
    }

    private fun notEnrolledProblem(): Problem =
        if (_state.value == AuthState.Expired || _state.value == AuthState.ReEnrollRequired) Problem.SessionExpired else Problem.NotEnrolled

    companion object {
        val JSON = "application/json; charset=utf-8".toMediaType()

        /** Server grace for the immediately-previous refresh token is 30 s (contract §12 SR-03); keep a margin. */
        const val GRACE_SAFE_S = 25L
        const val REFRESH_CALL_TIMEOUT_S = 8L
        /** Retries of a lost refresh, measured from the first send. */
        val RETRY_OFFSETS_MS = listOf(2_000L, 10_000L)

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

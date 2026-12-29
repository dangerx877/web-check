package app.minutelens.security

import app.minutelens.data.TokenResponse
import app.minutelens.data.Problem
import kotlinx.coroutines.runBlocking
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.SocketEffect
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.util.concurrent.TimeUnit

/** SR-38: a refresh whose response is lost is retried with the SAME refresh token inside the 30 s grace, never after. */
class RefreshLostResponseTest {
    private class MutableClock(var now: Instant) : Clock() {
        override fun instant(): Instant = now
        override fun getZone(): ZoneId = ZoneOffset.UTC
        override fun withZone(zone: ZoneId?): Clock = this
    }

    private lateinit var server: MockWebServer
    private val t0 = Instant.parse("2026-03-09T15:00:00Z")
    private val clock = MutableClock(t0)
    private val slept = ArrayList<Long>()
    private val http = OkHttpClient.Builder().callTimeout(10, TimeUnit.SECONDS).build()

    @Before fun setUp() { server = MockWebServer(); server.start() }
    @After fun tearDown() { server.close() }

    private fun base() = server.url("/").toString().trimEnd('/')

    /** Access token already expired, so accessToken() must refresh. */
    private fun store() = InMemoryTokenStore(TokenResponse("A1", t0.minusSeconds(1), "R1", t0.plusSeconds(86400), "dev-1"))

    private fun auth(store: TokenStore, baseUrl: () -> String? = { base() }) =
        AuthManager(http, store, baseUrl, clock, sleep = { ms -> slept += ms; clock.now = clock.now.plusMillis(ms) })

    /** The server reads the whole request (so it may have rotated) and then drops the connection. */
    private fun lost() = MockResponse.Builder().onResponseStart(SocketEffect.CloseSocket()).build()

    private fun ok(access: String, refresh: String) = MockResponse.Builder().code(200).addHeader("Content-Type", "application/json")
        .body("""{"access_token":"$access","access_expires_at":"${t0.plusSeconds(900)}","refresh_token":"$refresh","refresh_expires_at":"${t0.plusSeconds(86400)}","device_id":"dev-1"}""")
        .build()

    @Test fun lostResponseIsRetriedWithTheSameRefreshTokenInsideTheGrace() = runBlocking {
        val store = store()
        val a = auth(store)
        server.enqueue(lost())
        server.enqueue(ok("A2", "R2"))
        val r = a.accessToken()
        assertEquals(TokenResult.Token("A2"), r)
        assertEquals("R2", store.load()!!.refreshToken)
        assertEquals(AuthState.Enrolled("dev-1"), a.state.value)
        assertEquals(2, server.requestCount)
        repeat(2) { assertTrue(server.takeRequest().body!!.utf8().contains("\"refresh_token\":\"R1\"")) }
        // The retry waited for the +2 s slot, well inside the 30 s grace.
        assertEquals(listOf(2_000L), slept)
    }

    @Test fun afterTheGraceTheOldTokenIsNeverSentAgainAndTheUserIsAskedToReEnroll() = runBlocking {
        val store = store()
        val a = auth(store)
        repeat(3) { server.enqueue(lost()) }
        val first = a.accessToken()
        assertTrue(first is TokenResult.Failed && first.problem is Problem.Offline)
        assertEquals(3, server.requestCount)                // t0, t0+2 s, t0+10 s: all inside the grace
        assertEquals(AuthState.Enrolled("dev-1"), a.state.value)
        repeat(3) { assertTrue(server.takeRequest().body!!.utf8().contains("\"refresh_token\":\"R1\"")) }

        clock.now = t0.plusSeconds(31)                       // the 30 s grace is over
        server.enqueue(ok("SHOULD-NOT", "BE-USED"))
        val second = a.accessToken()
        assertEquals(TokenResult.Failed(Problem.SessionExpired), second)
        assertEquals("no reuse of R1 after the grace", 3, server.requestCount)
        assertEquals(AuthState.ReEnrollRequired, a.state.value)
        assertNull("local session set aside", store.load())
    }

    @Test fun aLaterCallInsideTheGraceMakesOneMoreAttemptWithTheSameToken() = runBlocking {
        val store = store()
        val a = auth(store)
        repeat(3) { server.enqueue(lost()) }
        a.accessToken()
        clock.now = t0.plusSeconds(20)
        server.enqueue(ok("A2", "R2"))
        assertEquals(TokenResult.Token("A2"), a.accessToken())
        assertEquals(4, server.requestCount)
        repeat(4) { assertTrue(server.takeRequest().body!!.utf8().contains("\"refresh_token\":\"R1\"")) }
    }

    @Test fun aRequestThatNeverReachedTheServerIsNotTreatedAsLost() = runBlocking {
        val store = store()
        val dead = MockWebServer().also { it.start() }
        val url = dead.url("/").toString().trimEnd('/')
        dead.close()                                         // connection refused
        val a = auth(store) { url }
        val r = a.accessToken()
        assertTrue(r is TokenResult.Failed && r.problem is Problem.Offline)
        assertTrue("no retries for an undelivered request", slept.isEmpty())
        clock.now = t0.plusSeconds(120)
        val again = a.accessToken()
        assertTrue(again is TokenResult.Failed && again.problem is Problem.Offline)
        assertEquals(AuthState.Enrolled("dev-1"), a.state.value)   // no forced re-enrollment
        assertEquals("R1", store.load()!!.refreshToken)
    }
}

package app.minutelens.data

import app.minutelens.security.AuthManager
import app.minutelens.security.AuthState
import app.minutelens.security.InMemoryTokenStore
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import mockwebserver3.Dispatcher
import mockwebserver3.MockResponse
import mockwebserver3.MockWebServer
import mockwebserver3.RecordedRequest
import okhttp3.OkHttpClient
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class LiveRepositoryTest {
    private lateinit var server: MockWebServer
    private val now = Instant.parse("2026-03-09T15:00:00Z")
    private val clock = Clock.fixed(now, ZoneOffset.UTC)
    private val http = OkHttpClient.Builder().callTimeout(10, TimeUnit.SECONDS).build()

    @Before fun setUp() { server = MockWebServer(); server.start() }
    @After fun tearDown() { server.close() }

    private fun tokens(access: String, refresh: String, accessExp: Instant = now.plusSeconds(900)) =
        TokenResponse(access, accessExp, refresh, now.plusSeconds(86400 * 30), "dev-1")

    private fun tokenJson(access: String, refresh: String) =
        """{"access_token":"$access","access_expires_at":"${now.plusSeconds(900)}","refresh_token":"$refresh","refresh_expires_at":"${now.plusSeconds(86400)}","device_id":"dev-1"}"""

    private fun base() = server.url("/").toString().trimEnd('/')

    private fun json(code: Int, body: String) = MockResponse.Builder().code(code).addHeader("Content-Type", "application/json").body(body).build()

    private val quotesBody = """{"quotes":[{"instrument_id":"XNAS:AAPL","last_price":201.5,"last_trade_at":"2026-03-09T14:59:58Z",
        "prev_regular_close":200.0,"change":1.5,"change_pct":0.75,"day_volume":12345,"session":"regular","source":"iex",
        "feed":{"provider":"alpaca","mode":"realtime","as_of":"2026-03-09T14:59:58Z","received_at":"2026-03-09T14:59:59Z","delay_seconds":0,"coverage_note":"IEX only"}}],
        "feed":{"provider":"alpaca","mode":"realtime","as_of":"2026-03-09T14:59:58Z","received_at":"2026-03-09T14:59:59Z","delay_seconds":0,"coverage_note":"IEX only"}}"""

    private fun setup(store: InMemoryTokenStore): Pair<AuthManager, LiveRepository> {
        val auth = AuthManager(http, store, { base() }, clock)
        return auth to LiveRepository(http, auth, { base() }, clock, reconnectDelaysMs = listOf(10, 10))
    }

    @Test fun sendsBearerAndDecodesQuotes() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val (_, repo) = setup(store)
        server.enqueue(json(200, quotesBody))
        val r = repo.quotes(listOf("XNAS:AAPL"))
        assertTrue(r is Outcome.Ok)
        val q = (r as Outcome.Ok).value.single()
        assertEquals(201.5, q.lastPrice!!, 1e-9)
        assertEquals("realtime", r.feed!!.mode)
        val req = server.takeRequest()
        assertEquals("Bearer A1", req.headers["Authorization"])
        assertEquals("/v1/quotes", req.url.encodedPath)
        assertEquals("XNAS:AAPL", req.url.queryParameter("ids"))
        assertFalse(repo.isDemo)
    }

    @Test fun refreshesOnceOn401ThenRetriesWithRotatedToken() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val (auth, repo) = setup(store)
        server.enqueue(json(401, """{"error":{"code":"unauthenticated","message":"expired","retryable":false}}"""))
        server.enqueue(json(200, tokenJson("A2", "R2")))
        server.enqueue(json(200, quotesBody))
        val r = repo.quotes(listOf("XNAS:AAPL"))
        assertTrue(r is Outcome.Ok)
        server.takeRequest()
        val refresh = server.takeRequest()
        assertEquals("/v1/auth/refresh", refresh.target)
        assertTrue(refresh.body!!.utf8().contains("\"refresh_token\":\"R1\""))
        assertEquals("Bearer A2", server.takeRequest().headers["Authorization"])
        assertEquals("R2", store.load()!!.refreshToken)   // rotated
        assertEquals(1, auth.refreshCallsSent)
    }

    @Test fun concurrent401sTriggerExactlyOneRefresh() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val (auth, repo) = setup(store)
        val refreshes = AtomicInteger()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when {
                request.target == "/v1/auth/refresh" -> { refreshes.incrementAndGet(); Thread.sleep(50); json(200, tokenJson("A2", "R2")) }
                request.headers["Authorization"] == "Bearer A2" -> json(200, quotesBody)
                else -> json(401, """{"error":{"code":"unauthenticated","message":"x","retryable":false}}""")
            }
        }
        val results = (1..6).map { async(kotlinx.coroutines.Dispatchers.IO) { repo.quotes(listOf("XNAS:AAPL")) } }.awaitAll()
        assertTrue(results.all { it is Outcome.Ok })
        assertEquals(1, refreshes.get())
        assertEquals(1, auth.refreshCallsSent)
    }

    @Test fun rejectedRefreshMeansSessionExpiredAndTokensDeleted() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val (auth, repo) = setup(store)
        server.enqueue(json(401, """{"error":{"code":"unauthenticated","message":"x","retryable":false}}"""))
        server.enqueue(json(401, """{"error":{"code":"session_expired","message":"reuse","retryable":false}}"""))
        val r = repo.quotes(listOf("XNAS:AAPL"))
        assertEquals(Outcome.Failed(Problem.SessionExpired), r)
        assertNull(store.load())
        assertEquals(AuthState.Expired, auth.state.value)
        // Later calls keep reporting session expiry (re-enroll prompt), never anything else.
        assertEquals(Outcome.Failed(Problem.SessionExpired), repo.quotes(listOf("XNAS:AAPL")))
    }

    @Test fun sessionExpiredCodeOnDataCallPromptsReEnroll() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val (auth, repo) = setup(store)
        server.enqueue(json(401, """{"error":{"code":"session_expired","message":"revoked","retryable":false}}"""))
        assertEquals(Outcome.Failed(Problem.SessionExpired), repo.quotes(listOf("XNAS:AAPL")))
        assertEquals(AuthState.Expired, auth.state.value)
    }

    @Test fun nearlyExpiredAccessTokenIsRefreshedBeforeTheRequest() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1", accessExp = now.plusSeconds(10)))
        val (_, repo) = setup(store)
        server.enqueue(json(200, tokenJson("A2", "R2")))
        server.enqueue(json(200, quotesBody))
        assertTrue(repo.quotes(listOf("XNAS:AAPL")) is Outcome.Ok)
        assertEquals("/v1/auth/refresh", server.takeRequest().target)
        assertEquals("Bearer A2", server.takeRequest().headers["Authorization"])
    }

    @Test fun unreachableBackendIsOfflineNeverData() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val dead = "http://127.0.0.1:1"
        val auth = AuthManager(http, store, { dead }, clock)
        val repo = LiveRepository(http, auth, { dead }, clock)
        val r = repo.quotes(listOf("XNAS:AAPL"))
        assertTrue(r is Outcome.Failed && r.problem is Problem.Offline)
    }

    @Test fun providerOutageIsReportedAsOutage() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val (_, repo) = setup(store)
        server.enqueue(json(503, """{"error":{"code":"provider_unavailable","message":"upstream down","retryable":true,"provider":"alpaca"}}"""))
        val r = repo.bars("XNAS:AAPL", now.minusSeconds(3600), now)
        val p = (r as Outcome.Failed).problem as Problem.Outage
        assertEquals("alpaca", p.provider)
    }

    @Test fun notEnrolledWithoutTokens() = runBlocking {
        val (_, repo) = setup(InMemoryTokenStore())
        assertEquals(Outcome.Failed(Problem.NotEnrolled), repo.quotes(listOf("XNAS:AAPL")))
        assertEquals(0, server.requestCount)
    }

    @Test fun malformedResponseIsAnErrorNotRepaired() = runBlocking {
        val (_, repo) = setup(InMemoryTokenStore(tokens("A1", "R1")))
        server.enqueue(json(200, """{"quotes":[{"instrument_id":5}]"""))
        val r = repo.quotes(listOf("XNAS:AAPL"))
        assertTrue(r is Outcome.Failed && r.problem is Problem.Api)
    }

    @Test fun barsRequestCarriesSessionsAndRawAdjustment() = runBlocking {
        val (_, repo) = setup(InMemoryTokenStore(tokens("A1", "R1")))
        server.enqueue(json(200, """{"instrument_id":"XNAS:AAPL","adjustment":"raw","bars":[
            {"instrument_id":"XNAS:AAPL","start":"2026-03-09T14:03:00Z","end":"2026-03-09T14:04:00Z","open":1,"high":2,"low":0.5,"close":1.5,"volume":10,"session":"regular","status":"final","revision":0,"source":"iex"}]}"""))
        val r = repo.bars("XNAS:AAPL", Instant.parse("2026-03-09T14:00:00Z"), Instant.parse("2026-03-09T15:00:00Z"), MarketRepository.REGULAR_ONLY)
        assertEquals(1, (r as Outcome.Ok).value.bars.size)
        val t = server.takeRequest().url
        assertEquals("regular", t.queryParameter("sessions"))
        assertEquals("raw", t.queryParameter("adjustment"))
        assertEquals("2026-03-09T14:00:00Z", t.queryParameter("from"))
    }

    @Test fun streamUsesBearerHeaderOnlyAndResumesWithLastEventId() = runBlocking {
        val (_, repo) = setup(InMemoryTokenStore(tokens("A1", "R1")))
        val sse1 = "id: 41\nevent: quote\ndata: {\"instrument_id\":\"XNAS:AAPL\",\"last_price\":201.0,\"session\":\"regular\"}\n\n" +
            "id: 42\nevent: bar\ndata: {\"instrument_id\":\"XNAS:AAPL\",\"start\":\"2026-03-09T14:03:00Z\",\"end\":\"2026-03-09T14:04:00Z\",\"open\":1,\"high\":2,\"low\":0.5,\"close\":1.5,\"volume\":10,\"status\":\"final\"}\n\n"
        server.enqueue(MockResponse.Builder().code(200).addHeader("Content-Type", "text/event-stream").body(sse1).build())
        server.enqueue(MockResponse.Builder().code(200).addHeader("Content-Type", "text/event-stream")
            .body(": heartbeat\n\nid: 43\nevent: status\ndata: {\"provider\":\"alpaca\",\"mode\":\"delayed\",\"delay_seconds\":900}\n\n").build())
        val events = withTimeout(10_000) { repo.stream(listOf("XNAS:AAPL")).take(7).toList() }
        assertEquals(StreamEvent.Connected(false), events[0])
        assertTrue(events[1] is StreamEvent.QuoteUpdate)
        assertTrue(events[2] is StreamEvent.BarUpdate)
        assertTrue(events[3] is StreamEvent.Disconnected)
        assertEquals(StreamEvent.Connected(true), events[4])   // caller backfills via /v1/bars
        assertEquals("delayed", (events[5] as StreamEvent.StatusUpdate).feed.mode)
        val r1 = server.takeRequest(); val r2 = server.takeRequest()
        assertEquals("Bearer A1", r1.headers["Authorization"])
        assertNull(r1.url.queryParameter("access_token"))
        assertFalse(r1.target.contains("A1"))
        assertNull(r1.headers["Last-Event-ID"])
        assertEquals("42", r2.headers["Last-Event-ID"])
    }

    @Test fun newsOutagesComeFromProviderFeedsAndClusterBecomesSyndicated() = runBlocking {
        val (_, repo) = setup(InMemoryTokenStore(tokens("A1", "R1")))
        val st = """{"story_id":"s1","cluster_id":"c1","headline":"H","publisher":"P","provider":"finnhub","url":"https://a.example/x",
            "published_at":{"utc":"2026-03-09T14:03:25Z","precision":"second"},"first_received_at":"2026-03-09T14:05:10.000Z","kind":"general","links":[],"relevance":0.5}"""
        val copy = st.replace("\"s1\"", "\"s2\"").replace("\"P\"", "\"Q\"")
        server.enqueue(json(200, """{"stories":[$st],"next_cursor":null,"feeds":[{"provider":"finnhub","mode":"realtime"},
            {"provider":"gdelt","mode":"stale","outage":{"since":"2026-03-09T13:10:00Z","message":"timeout","provider":"gdelt"}}],"coverage":[]}"""))
        val page = (repo.searchNews(NewsQuery(q = "x")) as Outcome.Ok).value
        assertEquals("gdelt", page.outages.single().provider)
        assertEquals("finnhub", page.feed!!.provider)
        server.enqueue(json(200, """{"story":$st,"cluster":[$copy]}"""))
        val story = (repo.story("s1") as Outcome.Ok).value
        assertEquals("Q", story.syndicated.single().publisher)
    }

    @Test fun streamConnectionNoticesAreNotMistakenForFeeds() = runBlocking {
        val (_, repo) = setup(InMemoryTokenStore(tokens("A1", "R1")))
        server.enqueue(MockResponse.Builder().code(200).addHeader("Content-Type", "text/event-stream")
            .body("event: status\ndata: {\"connected\":true,\"resumed\":false}\n\nevent: status\ndata: {\"connected\":true,\"resync\":true}\n\n" +
                "id: 5\nevent: status\ndata: {\"provider\":\"alpaca\",\"mode\":\"realtime\"}\n\n").build())
        val events = withTimeout(10_000) { repo.stream(listOf("XNAS:AAPL")).take(3).toList() }
        assertEquals(StreamEvent.Connected(false), events[0])
        assertEquals(StreamEvent.Connected(true), events[1])   // resync → backfill
        assertEquals("realtime", (events[2] as StreamEvent.StatusUpdate).feed.mode)
    }

    @Test fun enrollRequiresHttps() = runBlocking {
        val auth = AuthManager(http, InMemoryTokenStore(), { null }, clock)
        val p = auth.enroll(base(), "ABCD-EFGH-JKMN-PQRS", "Galaxy")
        assertTrue(p is Problem.Api && p.code == "invalid_input")
        assertEquals(0, server.requestCount)
    }

    @Test fun logoutAlwaysDeletesTokensEvenIfServerUnreachable() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val auth = AuthManager(http, store, { "http://127.0.0.1:1" }, clock)
        assertFalse(auth.logout())
        assertNull(store.load())
        assertEquals(AuthState.NotEnrolled, auth.state.value)
    }

    @Test fun logoutRevokesOnServer() = runBlocking {
        val store = InMemoryTokenStore(tokens("A1", "R1"))
        val (auth, _) = setup(store)
        server.enqueue(MockResponse.Builder().code(204).build())
        assertTrue(auth.logout())
        val req = server.takeRequest()
        assertEquals("/v1/auth/logout", req.target)
        assertEquals("Bearer A1", req.headers["Authorization"])
        assertNull(store.load())
    }
}

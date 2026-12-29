package app.minutelens.data

import app.minutelens.security.AuthManager
import app.minutelens.security.TokenResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.channels.trySendBlocking
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerializationException
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.time.Clock
import java.time.Instant
import java.time.LocalDate
import java.util.concurrent.TimeUnit

/**
 * Talks only to the user's MinuteLens backend (contract §8) over HTTPS with the platform's normal certificate checks.
 * Failures become [Problem]s. This class never produces demo data.
 */
class LiveRepository(
    private val http: OkHttpClient,
    private val auth: AuthManager,
    private val baseUrl: () -> String?,
    private val clock: Clock = Clock.systemUTC(),
    private val reconnectDelaysMs: List<Long> = listOf(1_000, 2_000, 5_000, 10_000, 30_000),
) : MarketRepository {
    override val isDemo = false
    override val benchmarkId = "ARCX:SPY"
    override fun now(): Instant = clock.instant()

    private val streamHttp: OkHttpClient by lazy {
        // Server heartbeats every 15–30 s; 75 s without bytes means the connection is dead.
        http.newBuilder().readTimeout(75, TimeUnit.SECONDS).callTimeout(0, TimeUnit.SECONDS).build()
    }

    private class HttpStatus(val code: Int, val body: String) : IOException("HTTP $code")

    private fun url(path: String, params: List<Pair<String, String?>>): HttpUrl? {
        val base = baseUrl()?.toHttpUrlOrNull() ?: return null
        val b = base.newBuilder()
        path.trim('/').split('/').forEach { b.addPathSegment(it) }
        params.forEach { (k, v) -> if (v != null) b.addQueryParameter(k, v) }
        return b.build()
    }

    /** GET with bearer auth; on 401 refresh once (serialised in [AuthManager]) and retry once. */
    internal suspend fun <T> get(
        path: String,
        params: List<Pair<String, String?>> = emptyList(),
        decode: (String) -> T,
    ): Outcome<T> {
        val u = url(path, params) ?: return Outcome.Failed(Problem.NotEnrolled)
        var token = when (val t = auth.accessToken()) {
            is TokenResult.Token -> t.access
            is TokenResult.Failed -> return Outcome.Failed(t.problem)
        }
        repeat(2) { attempt ->
            val result = try {
                withContext(Dispatchers.IO) {
                    val req = Request.Builder().url(u).header("Authorization", "Bearer $token")
                        .header("Accept", "application/json").get().build()
                    http.newCall(req).execute().use { resp -> resp.code to resp.body.readCapped() }
                }
            } catch (e: IOException) {
                return Outcome.Failed(Problem.Offline("Cannot reach the backend"))
            }
            val (code, text) = result
            if (code in 200..299) {
                return try {
                    Outcome.Ok(decode(text), feedOf(text))
                } catch (e: SerializationException) {
                    Outcome.Failed(Problem.Api("internal", "Unexpected response from backend"))
                } catch (e: IllegalArgumentException) {
                    Outcome.Failed(Problem.Api("internal", "Unexpected response from backend"))
                }
            }
            val problem = AuthManager.errorProblem(code, text)
            if (problem is Problem.SessionExpired) {
                auth.markExpired()
                return Outcome.Failed(Problem.SessionExpired)
            }
            if (code == 401 && attempt == 0) {
                when (val r = auth.refresh(token)) {
                    is TokenResult.Token -> token = r.access
                    is TokenResult.Failed -> return Outcome.Failed(r.problem)
                }
            } else if (code == 401) {
                auth.markExpired()
                return Outcome.Failed(Problem.SessionExpired)
            } else {
                return Outcome.Failed(problem)
            }
        }
        return Outcome.Failed(Problem.SessionExpired)
    }

    override suspend fun searchInstruments(q: String, limit: Int) =
        get("/v1/instruments/search", listOf("q" to q.take(200), "limit" to limit.coerceIn(1, 50).toString())) {
            decodeListTolerant(it, listOf("instruments", "results", "items"), Instrument.serializer())
        }

    override suspend fun quotes(ids: List<String>): Outcome<List<Quote>> {
        if (ids.isEmpty()) return Outcome.Ok(emptyList())
        return get("/v1/quotes", listOf("ids" to ids.take(50).joinToString(","))) {
            decodeListTolerant(it, listOf("quotes", "items"), Quote.serializer())
        }
    }

    override suspend fun bars(id: String, from: Instant, to: Instant, sessions: Set<String>) =
        get("/v1/bars", listOf(
            "id" to id, "from" to from.toString(), "to" to to.toString(),
            "sessions" to sessions.sorted().joinToString(","), "adjustment" to "raw",
        )) { WireJson.decodeFromString(BarsPage.serializer(), it) }

    override suspend fun calendar(from: LocalDate, to: LocalDate) =
        get("/v1/calendar", listOf("from" to from.toString(), "to" to to.toString())) {
            decodeListTolerant(it, listOf("days", "calendar"), CalendarDayW.serializer())
        }

    override suspend fun searchNews(query: NewsQuery) = get("/v1/news/search", listOf(
        "q" to query.q?.takeIf { it.isNotBlank() }?.take(200),
        "ids" to query.ids.takeIf { it.isNotEmpty() }?.take(50)?.joinToString(","),
        "kinds" to query.kinds.takeIf { it.isNotEmpty() }?.sorted()?.joinToString(","),
        "sources" to query.sources.takeIf { it.isNotEmpty() }?.sorted()?.joinToString(","),
        "from" to query.from?.toString(),
        "to" to query.to?.toString(),
        "min_relevance" to query.minRelevance?.toString(),
        "limit" to query.limit.coerceIn(1, 200).toString(),
        "cursor" to query.cursor,
    )) { text ->
        val el = WireJson.parseToJsonElement(text)
        val page = if (el is kotlinx.serialization.json.JsonArray) NewsPage(stories = decodeListTolerant(text, emptyList(), Story.serializer()))
            else WireJson.decodeFromJsonElement(NewsPage.serializer(), el)
        // Outages are shown separately: take them from the per-provider feeds when not listed directly.
        page.copy(
            outages = page.outages.ifEmpty { page.feeds.mapNotNull { f -> f.outage?.let { o -> o.copy(provider = o.provider.ifBlank { f.provider }) } } },
            feed = page.feed ?: page.feeds.firstOrNull { it.outage == null } ?: page.feeds.firstOrNull(),
        )
    }

    override suspend fun story(storyId: String) =
        get("/v1/news/${storyId.filter { it.isLetterOrDigit() || it in "-_:." }.take(128)}") {
            val story = decodeObjectTolerant(it, "story", Story.serializer())
            // Backend returns the other cluster members as "cluster"; show them as syndicated copies with their sources.
            val cluster = (WireJson.parseToJsonElement(it) as? kotlinx.serialization.json.JsonObject)?.get("cluster")
                ?.let { c -> runCatching { WireJson.decodeFromJsonElement(kotlinx.serialization.builtins.ListSerializer(Story.serializer()), c) }.getOrNull() }
                .orEmpty()
            if (story.syndicated.isEmpty() && cluster.isNotEmpty())
                story.copy(syndicated = cluster.map { m -> SyndicatedCopy(m.publisher, m.provider, m.url, m.publishedAt) })
            else story
        }

    override suspend fun coverage(from: Instant, to: Instant) =
        get("/v1/coverage", listOf("from" to from.toString(), "to" to to.toString())) {
            decodeListTolerant(it, listOf("coverage", "items"), CoverageW.serializer())
        }

    override suspend fun status() = get("/v1/status") {
        decodeListTolerant(it, listOf("providers"), ProviderStatus.serializer())
    }

    /**
     * SSE `/v1/stream` (contract §8, §12 SR-04): Bearer header only, `Last-Event-ID` resume, reconnect with backoff
     * and a fresh token. Emits [StreamEvent.Connected] with `resumed = true` after a reconnect so the caller backfills
     * missed bars through `/v1/bars`. Collect it only while the UI is in the foreground; cancelling the collector
     * closes the connection.
     */
    override fun stream(ids: List<String>): Flow<StreamEvent> = flow {
        var lastId: String? = null
        var connectedBefore = false
        var failures = 0
        var authRetries = 0
        while (currentCoroutineContext().isActive) {
            val token = when (val t = auth.accessToken()) {
                is TokenResult.Token -> t.access
                is TokenResult.Failed -> {
                    emit(StreamEvent.Disconnected(t.problem))
                    if (t.problem is Problem.SessionExpired || t.problem is Problem.NotEnrolled) return@flow
                    delay(reconnectDelaysMs[minOf(failures++, reconnectDelaysMs.lastIndex)])
                    continue
                }
            }
            val u = url("/v1/stream", listOf("ids" to ids.take(50).joinToString(","))) ?: run {
                emit(StreamEvent.Disconnected(Problem.NotEnrolled)); return@flow
            }
            var problem: Problem = Problem.Offline("Stream closed")
            try {
                var announced = false
                sseEvents(u, token, lastId).collect { ev ->
                    if (!announced) {
                        announced = true
                        failures = 0
                        authRetries = 0
                        emit(StreamEvent.Connected(resumed = connectedBefore))
                        connectedBefore = true
                    }
                    if (ev.id != null && LAST_EVENT_ID.matches(ev.id)) lastId = ev.id
                    decodeEvent(ev)?.let { emit(it) }
                }
            } catch (e: HttpStatus) {
                val p = AuthManager.errorProblem(e.code, e.body)
                if (e.code == 401) {
                    when (val r = auth.refresh(token)) {
                        is TokenResult.Token -> if (authRetries++ < 1) continue else {
                            // A fresh token was still rejected: the session is gone.
                            auth.markExpired()
                            emit(StreamEvent.Disconnected(Problem.SessionExpired))
                            return@flow
                        }
                        is TokenResult.Failed -> {
                            emit(StreamEvent.Disconnected(r.problem))
                            if (r.problem is Problem.SessionExpired) return@flow
                        }
                    }
                } else problem = p
            } catch (e: IOException) {
                problem = Problem.Offline("Stream disconnected")
            }
            emit(StreamEvent.Disconnected(problem))
            delay(reconnectDelaysMs[minOf(failures++, reconnectDelaysMs.lastIndex)])
        }
    }

    private fun sseEvents(u: HttpUrl, token: String, lastId: String?): Flow<SseParser.Event> = callbackFlow {
        val req = Request.Builder().url(u)
            .header("Authorization", "Bearer $token")
            .header("Accept", "text/event-stream")
            .apply { if (lastId != null) header("Last-Event-ID", lastId) }
            .get().build()
        val call = streamHttp.newCall(req)
        call.enqueue(object : Callback {
            override fun onFailure(call: Call, e: IOException) { close(e) }
            override fun onResponse(call: Call, response: Response) {
                response.use { resp ->
                    try {
                        if (!resp.isSuccessful) { close(HttpStatus(resp.code, resp.body.readCapped(64 * 1024))); return }
                        val parser = SseParser()
                        val src = resp.body.source()
                        while (true) {
                            if (src.exhausted()) break
                            // SR-42: a line longer than the whole-event cap cannot belong to a valid event, so it is
                            // never buffered in full: readUtf8LineStrict throws once the limit passes without a newline.
                            val line = src.readUtf8LineStrict(MAX_SSE_EVENT_BYTES + 16)
                            parser.line(line)?.let { trySendBlocking(it) }
                        }
                        close()
                    } catch (e: IOException) {
                        close(e)
                    }
                }
            }
        })
        awaitClose { call.cancel() }
    }

    private fun decodeEvent(ev: SseParser.Event): StreamEvent? = try {
        when (ev.event) {
            "quote" -> StreamEvent.QuoteUpdate(decodeObjectTolerant(ev.data, "quote", Quote.serializer()))
            "bar" -> StreamEvent.BarUpdate(decodeObjectTolerant(ev.data, "bar", WireBar.serializer()))
            "news" -> StreamEvent.NewsUpdate(decodeObjectTolerant(ev.data, "story", Story.serializer()))
            "status" -> {
                // Backend status events are either a feed ({"mode":…}), a connection notice ({"connected":…,
                // "resumed":…, "resync":…}) or a closing notice ({"closing":…}; the server then closes, we reconnect).
                val o = WireJson.parseToJsonElement(ev.data) as? kotlinx.serialization.json.JsonObject
                val flag = { k: String -> (o?.get(k) as? kotlinx.serialization.json.JsonPrimitive)?.content == "true" }
                when {
                    o == null -> null
                    o.containsKey("feed") || o.containsKey("mode") -> StreamEvent.StatusUpdate(decodeObjectTolerant(ev.data, "feed", Feed.serializer()))
                    flag("resync") -> StreamEvent.Connected(resumed = true)   // replay buffer missed events → backfill
                    else -> null
                }
            }
            else -> null
        }
    } catch (e: Exception) {
        null   // malformed event: drop it, never repair
    }

    private companion object {
        val LAST_EVENT_ID = Regex("^[0-9]{1,20}$")
    }
}

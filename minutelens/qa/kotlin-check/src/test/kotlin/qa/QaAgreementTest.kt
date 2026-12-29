package qa

import kotlinx.serialization.json.*
import minutelens.analysis.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.time.Duration
import java.time.Instant

/**
 * release-qa: runs the product Kotlin library (analysis/src/main, compiled as sources here) on
 * contract/fixtures/acceptance_example.json and every qa/fixtures JSON file and compares it with
 * (a) each fixture's hand-computed "expected" block and (b) qa/independent_math.py's full output
 * (qa/build/python_actual.json, produced with QA_DUMP=...).
 */
class QaAgreementTest {
    private val root = File(System.getProperty("qa.root"))
    private val far = Instant.parse("2030-01-01T00:00:00Z")
    private val diffs = mutableListOf<String>()

    private fun fixtures(): List<File> =
        listOf(File(root, "contract/fixtures/acceptance_example.json")) +
            (File(root, "qa/fixtures").listFiles { f -> f.name.endsWith(".json") }?.sortedBy { it.name } ?: emptyList())

    private fun JsonElement.str(k: String) = jsonObject[k]!!.jsonPrimitive.content
    private fun ins(s: String) = Instant.parse(s)

    private fun bars(arr: JsonArray) = BarSeries(arr.map {
        val o = it.jsonObject
        Bar(ins(o.str("start")), ins(o.str("end")), o["open"]!!.jsonPrimitive.double, o["high"]!!.jsonPrimitive.double,
            o["low"]!!.jsonPrimitive.double, o["close"]!!.jsonPrimitive.double, o["volume"]!!.jsonPrimitive.long,
            Session.parse(o.str("session")), BarStatus.parse(o["status"]?.jsonPrimitive?.content ?: "final"))
    })

    private fun story(o: JsonObject): Story {
        val p = o["published_at"]!!.jsonObject
        return Story(o.str("story_id"), o.str("cluster_id"), Stamp(ins(p.str("utc")), Precision.parse(p.str("precision"))),
            ins(o.str("first_received_at")), relevance = o["relevance"]?.jsonPrimitive?.double ?: 1.0)
    }

    private fun ir(i: IntervalReturn): JsonObject = buildJsonObject {
        put("status", i.status.name.lowercase())
        if (i.status == WindowStatus.OK) { put("return_pct", i.returnPct); put("gap_inside", i.missingInside) }
    }

    private fun ew(r: EventWindowResult): JsonObject = buildJsonObject {
        if (r.imprecise) { put("suppressed", "date_only"); return@buildJsonObject }
        put("baseline_boundary", r.baselineBoundary.toString())
        put("imprecise_within_minute", r.impreciseWithinMinute)
        val m = r.mixed
        if (m == null) put("mixed", JsonNull) else put("mixed", buildJsonObject {
            put("start", m.start.toString()); put("end", m.end.toString())
            put("status", m.interval.status.name.lowercase())
            if (m.interval.status == WindowStatus.OK) put("return_pct", m.interval.returnPct)
        })
        put("baseline_close", r.baseClose)
        put("R", buildJsonObject { r.windows.forEach { put(it.k.toString(), ir(it.interval)) } })
    }

    private fun cmp(path: String, actual: JsonElement?, expected: JsonElement?, subsetOnly: Boolean) {
        when {
            expected is JsonObject -> {
                if (actual !is JsonObject) { diffs += "$path: expected object, kotlin=$actual"; return }
                for ((k, v) in expected) {
                    if (k == "baseline_status" || k == "gap_inside") {
                        // python-only diagnostics; gap_inside compared only when present on both
                        if (k == "gap_inside" && actual[k] != null && actual[k] != v) diffs += "$path.$k: py=$v kotlin=${actual[k]}"
                        continue
                    }
                    if (k == "status" && v.jsonPrimitive.content == "pending_or_unavailable") {
                        val s = actual["status"]?.jsonPrimitive?.content
                        if (s != "pending" && s != "unavailable") diffs += "$path.status: expected pending|unavailable, kotlin=$s"
                        continue
                    }
                    cmp("$path.$k", actual[k], v, subsetOnly)
                }
            }
            expected is JsonNull || expected == null -> if (actual != null && actual !is JsonNull) diffs += "$path: expected null, kotlin=$actual"
            expected is JsonPrimitive && !expected.isString && expected.content != "true" && expected.content != "false" -> {
                val a = (actual as? JsonPrimitive)?.doubleOrNull
                if (a == null || Math.abs(a - expected.double) > 1e-9) diffs += "$path: expected ${expected.content}, kotlin=$actual"
            }
            else -> if (actual?.toString() != expected.toString()) diffs += "$path: expected $expected, kotlin=$actual"
        }
    }

    private fun corrJson(res: CorrelationResult) = buildJsonObject {
        res.horizons.forEach { h ->
            put(h.horizon.toString(), buildJsonObject {
                put("n", h.n); put("news_minutes", h.newsBearingMinutes); put("h", h.horizon)
                put("r", h.r)
                put("suppressed_all", JsonArray(h.suppressed.map { JsonPrimitive(it.name.lowercase()) }))
            })
        }
    }

    @Test
    fun agreesWithFixturesAndIndependentPython() {
        val py = File(root, "qa/build/python_actual.json").takeIf { it.exists() }?.let { Json.parseToJsonElement(it.readText()).jsonObject }
        for (f in fixtures()) {
            val fx = Json.parseToJsonElement(f.readText()).jsonObject
            val series = bars(fx["bars"]!!.jsonArray)
            val now = fx["now"]?.jsonPrimitive?.content?.let(::ins) ?: far
            val kind = fx["kind"]?.jsonPrimitive?.content ?: "event_window"
            val exp = fx["expected"]!!.jsonObject
            val actual: JsonObject
            if (kind == "event_window") {
                val st = story(fx["story"]!!.jsonObject)
                val all = listOf(st) + (fx["extra_stories"]?.jsonArray?.map { story(it.jsonObject) } ?: emptyList())
                actual = buildJsonObject {
                    put("publication", ew(EventWindow.compute(series, st, EventReference.PUBLICATION, now)))
                    put("receipt", ew(EventWindow.compute(series, st, EventReference.RECEIPT, now)))
                    exp["live_news_count"]?.jsonObject?.let { lc ->
                        put("live_news_count", buildJsonObject {
                            for (k in lc.keys) {
                                val m = ins(k)
                                val c = newsCountByMinute(all, m, m.plusSeconds(60), far).firstOrNull { it.start == m }?.count ?: 0
                                put(k, c)
                            }
                        })
                    }
                }
            } else {
                val mins = fx["minutes"]!!.jsonArray.map { ins(it.jsonPrimitive.content) }
                val cov = fx["covered"]!!.jsonArray.map { ins(it.jsonPrimitive.content) }
                val coverage = NewsCoverage.ofIntervals(cov.map { TimeInterval(it, it.plusSeconds(60)) })
                val stories = fx["stories"]!!.jsonArray.map { story(it.jsonObject) }
                val res = Correlation.compute(series, stories, coverage, TimeInterval(mins.first(), mins.last().plusSeconds(60)))
                actual = corrJson(res)
            }
            val name = f.name
            println("KOTLIN $name ${actual}")
            // (a) hand-computed expected subset; suppression reason: python names one, kotlin gives a list
            val before = diffs.size
            val expAdj = if (kind == "correlation") JsonObject(exp.mapValues { (_, v) ->
                JsonObject(v.jsonObject.filterKeys { it != "suppressed" })
            }) else exp
            cmp("$name[expected]", actual, expAdj, true)
            if (kind == "correlation") for ((h, v) in exp) {
                val reason = v.jsonObject["suppressed"]?.jsonPrimitive?.content ?: continue
                val list = actual[h]!!.jsonObject["suppressed_all"]!!.jsonArray.map { it.jsonPrimitive.content }
                if (reason !in list) diffs += "$name[expected].$h.suppressed: expected $reason in kotlin list $list"
            }
            // (b) full python output (all horizons, all fields python produced)
            py?.get(name)?.jsonObject?.let { p ->
                if (kind == "correlation") {
                    for ((h, v) in p) {
                        val pv = v.jsonObject; val kv = actual[h]?.jsonObject
                        if (kv == null) { diffs += "$name[python].$h missing in kotlin"; continue }
                        for (k in listOf("n", "news_minutes", "r")) cmp("$name[python].$h.$k", kv[k], pv[k], false)
                        pv["suppressed"]?.jsonPrimitive?.content?.let { reason ->
                            val list = kv["suppressed_all"]!!.jsonArray.map { it.jsonPrimitive.content }
                            if (reason !in list) diffs += "$name[python].$h.suppressed: py=$reason kotlin=$list"
                        }
                    }
                } else cmp("$name[python]", actual, p, false)
            }
            println(if (diffs.size == before) "AGREE $name" else "DISAGREE $name:\n  " + diffs.subList(before, diffs.size).joinToString("\n  "))
        }
        assertTrue(diffs.isEmpty(), "Disagreements:\n" + diffs.joinToString("\n"))
    }

    /** Requirement: "The story must not enter the live news count before 10:05." */
    @Test
    fun acceptanceLiveCountNotBefore1005() {
        val fx = Json.parseToJsonElement(File(root, "contract/fixtures/acceptance_example.json").readText()).jsonObject
        val st = story(fx["story"]!!.jsonObject)
        val from = ins("2026-03-09T14:00:00Z"); val to = ins("2026-03-09T14:10:00Z")
        // as of 10:05:09.999 ET the story has not been received: no minute may count it
        val early = newsCountByMinute(listOf(st), from, to, ins("2026-03-09T14:05:09.999Z"))
        assertEquals(0, early.sumOf { it.count }, "counted before receipt: $early")
        val late = newsCountByMinute(listOf(st), from, to, far)
        assertEquals(mapOf(ins("2026-03-09T14:05:00Z") to 1), late.filter { it.count > 0 }.associate { it.start to it.count })
        println("live count early=${early.map { it.count }} late>0=${late.filter { it.count > 0 }}")
    }
}

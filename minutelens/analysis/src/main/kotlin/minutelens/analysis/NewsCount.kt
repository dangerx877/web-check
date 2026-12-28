package minutelens.analysis

import java.time.Instant

/** Number of unique story clusters first received in minute `[start, start+60s)`, as known at `asOf`. */
data class MinuteNewsCount(
    val start: Instant,
    val count: Int,
    /** false while `asOf` is still inside the minute (more stories may arrive). */
    val complete: Boolean,
)

/**
 * Earliest receipt time per cluster, considering only story copies with relevance >= [minRelevance] that pass
 * [include]. A cluster is counted once, in the minute of its earliest qualifying copy.
 */
internal fun clusterFirstReceipt(
    stories: Iterable<Story>,
    minRelevance: Double,
    include: (Story) -> Boolean = { true },
): Map<String, Instant> {
    val out = HashMap<String, Instant>()
    for (s in stories) {
        if (s.relevance < minRelevance || !include(s)) continue
        val cur = out[s.clusterId]
        if (cur == null || s.firstReceivedAt < cur) out[s.clusterId] = s.firstReceivedAt
    }
    return out
}

/**
 * Live news count by first-receipt minute for minutes starting in `[floor(from), to)` and not after [asOf].
 * Only stories with `first_received_at <= asOf` are counted, so a story received at 10:05:10 never appears in any
 * minute before [10:05, 10:06) and does not appear at all while asOf < 10:05:10.
 * Uses `first_received_at` (our receipt time, always precise), so date-only publication times do not matter here.
 */
fun newsCountByMinute(
    stories: Iterable<Story>,
    from: Instant,
    to: Instant,
    asOf: Instant,
    minRelevance: Double = 0.0,
): List<MinuteNewsCount> {
    val visible = stories.filter { it.firstReceivedAt <= asOf }
    val counts = HashMap<Instant, Int>()
    for ((_, t) in clusterFirstReceipt(visible, minRelevance)) {
        val m = floorMinute(t)
        counts[m] = (counts[m] ?: 0) + 1
    }
    val out = ArrayList<MinuteNewsCount>()
    var m = floorMinute(from)
    while (m < to && m <= asOf) {
        out += MinuteNewsCount(m, counts[m] ?: 0, complete = asOf >= m.plusSeconds(60))
        m = m.plusSeconds(60)
    }
    return out
}

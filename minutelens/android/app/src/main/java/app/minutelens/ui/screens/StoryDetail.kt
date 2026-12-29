package app.minutelens.ui.screens

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.minutelens.AppContainer
import app.minutelens.data.MarketRepository
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.data.Story
import app.minutelens.data.StoryLink
import app.minutelens.domain.AnalysisAdapters
import app.minutelens.domain.Labels
import app.minutelens.domain.NumberFormat
import app.minutelens.domain.TimeFormat
import app.minutelens.security.LinkValidator
import app.minutelens.security.TextSafety
import app.minutelens.ui.components.ChangeText
import app.minutelens.ui.components.Pill
import app.minutelens.ui.components.ProblemCard
import app.minutelens.ui.components.SectionTitle
import app.minutelens.ui.theme.LocalMarketColors
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import minutelens.analysis.BarSeries
import minutelens.analysis.BaselineStatus
import minutelens.analysis.Crossing
import minutelens.analysis.EventReference
import minutelens.analysis.EventWindow
import minutelens.analysis.EventWindowResult
import minutelens.analysis.IntervalReturn
import minutelens.analysis.MarketCalendar
import minutelens.analysis.MinuteRow
import minutelens.analysis.RowStatus
import minutelens.analysis.WindowReturn
import minutelens.analysis.WindowStatus
import java.time.Instant
import java.time.LocalDate

data class LinkedSeries(val link: StoryLink, val series: BarSeries?, val problem: Problem?)

data class StoryState(
    val storyId: String,
    val loading: Boolean = true,
    val isDemo: Boolean = false,
    val story: Story? = null,
    val reference: EventReference = EventReference.PUBLICATION,
    val linked: List<LinkedSeries> = emptyList(),
    val benchmarkId: String = "",
    val benchmark: BarSeries? = null,
    val calendar: MarketCalendar? = null,
    val now: Instant = Instant.EPOCH,
    val selectedId: String? = null,
    val problem: Problem? = null,
) {
    val publicationImprecise: Boolean get() = story?.publishedAt?.precision == "day"

    /** Event window for one linked instrument, computed by :analysis (no math here). */
    fun window(id: String, ref: EventReference = reference): EventWindowResult? {
        val s = story ?: return null
        val series = linked.firstOrNull { it.link.instrumentId == id }?.series ?: return null
        val a = AnalysisAdapters.story(s) ?: return null
        return EventWindow.compute(series, a, ref, now, benchmark?.takeIf { id != benchmarkId }, calendar)
    }
}

class StoryViewModel(private val c: AppContainer, storyId: String) : ViewModel() {
    private val _state = MutableStateFlow(StoryState(storyId))
    val state: StateFlow<StoryState> = _state

    init { viewModelScope.launch { load() } }

    suspend fun load() {
        val repo = c.repository.filterNotNull().first()
        _state.update { it.copy(loading = true, isDemo = repo.isDemo, benchmarkId = repo.benchmarkId, now = repo.now()) }
        when (val r = repo.story(_state.value.storyId)) {
            is Outcome.Failed -> _state.update { it.copy(loading = false, problem = r.problem) }
            is Outcome.Ok -> loadWindows(repo, r.value)
        }
    }

    private suspend fun loadWindows(repo: MarketRepository, s: Story) {
        val times = listOfNotNull(s.firstReceivedAt, s.publishedAt.utc.takeIf { s.publishedAt.precision != "day" })
        val from = times.min().minusSeconds(45 * 60)
        val to = minOf(times.max().plusSeconds(75 * 60), repo.now().plusSeconds(60))
        val dates = setOf(from, to).map { it.atZone(TimeFormat.EXCHANGE_ZONE).toLocalDate() }
        val cal = repo.calendar(dates.min().minusDays(1), dates.max().plusDays(1))
        val calendar = (cal as? Outcome.Ok)?.let { AnalysisAdapters.calendar(it.value) }
        val links = s.links.take(10)
        val linked = links.map { l ->
            when (val b = repo.bars(l.instrumentId, from, to, MarketRepository.ALL_SESSIONS)) {
                is Outcome.Ok -> LinkedSeries(l, AnalysisAdapters.series(b.value.bars), null)
                is Outcome.Failed -> LinkedSeries(l, null, b.problem)
            }
        }
        val bench = (repo.bars(repo.benchmarkId, from, to, MarketRepository.ALL_SESSIONS) as? Outcome.Ok)?.let { AnalysisAdapters.series(it.value.bars) }
        _state.update {
            it.copy(
                loading = false, story = s, linked = linked, benchmark = bench, calendar = calendar, now = repo.now(),
                selectedId = it.selectedId ?: (links.firstOrNull { l -> l.match == "direct" } ?: links.firstOrNull())?.instrumentId,
                // Date-only publication → only the receipt view has a minute window.
                reference = if (s.publishedAt.precision == "day") EventReference.RECEIPT else it.reference,
                problem = linked.firstNotNullOfOrNull { l -> l.problem } ?: (cal as? Outcome.Failed)?.problem,
            )
        }
    }

    fun setReference(r: EventReference) = _state.update { it.copy(reference = r) }
    fun select(id: String) = _state.update { it.copy(selectedId = id) }
    fun retry() { viewModelScope.launch { load() } }
}

@Composable
fun StoryScreen(vm: StoryViewModel, onJumpToMinute: (String, Instant) -> Unit, onSettings: () -> Unit) {
    val st by vm.state.collectAsStateWithLifecycle()
    val s = st.story
    LazyColumn(Modifier.fillMaxSize().testTag("story_screen")) {
        st.problem?.let { p -> item { ProblemCard(p, Modifier.padding(horizontal = 16.dp), onOpenSettings = onSettings, onRetry = vm::retry) } }
        if (s == null) {
            if (st.loading) item { Text("Loading story…", Modifier.padding(16.dp)) }
            return@LazyColumn
        }
        item { StoryHeader(s) }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                SectionTitle("Event time reference")
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    SegmentedButton(selected = st.reference == EventReference.PUBLICATION, onClick = { vm.setReference(EventReference.PUBLICATION) },
                        shape = SegmentedButtonDefaults.itemShape(0, 2), modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp).testTag("ref_publication")) { Text("Publication") }
                    SegmentedButton(selected = st.reference == EventReference.RECEIPT, onClick = { vm.setReference(EventReference.RECEIPT) },
                        shape = SegmentedButtonDefaults.itemShape(1, 2), modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp).testTag("ref_receipt")) { Text("First receipt") }
                }
                val t = if (st.reference == EventReference.PUBLICATION) Labels.publishedLine(s)
                    else "First received by our backend ${TimeFormat.stamp(s.firstReceivedAt, "millisecond")}"
                Text(t, Modifier.padding(top = 6.dp).testTag("reference_time"), style = MaterialTheme.typography.bodyMedium)
            }
        }
        if (s.links.isEmpty()) item {
            Text("No linked instruments for this story.", Modifier.padding(16.dp))
        } else {
            item { SectionTitle("Linked stocks after this story", Modifier.padding(horizontal = 16.dp)) }
            items(st.linked, key = { "l_" + it.link.instrumentId }) { l -> LinkedSummary(st, l, vm::select) }
            st.selectedId?.let { id -> item { WindowDetail(st, id, onJumpToMinute) } }
        }
        item {
            Text(
                "Timing shows what happened around the story; it does not show that the story caused the move.",
                Modifier.padding(16.dp), style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun StoryHeader(s: Story) {
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(TextSafety.headline(s.headline), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, modifier = Modifier.testTag("story_headline"))
        s.summary?.let { Text(TextSafety.clean(it, 4000), style = MaterialTheme.typography.bodyMedium) }
        Text("${TextSafety.clean(s.publisher, 100)} · provider ${TextSafety.clean(s.provider, 100)} · ${Labels.kind(s.kind)} · relevance ${String.format(java.util.Locale.US, "%.2f", s.relevance)}",
            style = MaterialTheme.typography.bodySmall)
        Text(Labels.publishedLine(s), style = MaterialTheme.typography.bodyMedium)
        Text("First received ${TimeFormat.stamp(s.firstReceivedAt, "millisecond")}", style = MaterialTheme.typography.bodyMedium)
        if (s.updatedAt.isNotEmpty()) {
            Text("Updates (listed separately):", style = MaterialTheme.typography.labelLarge)
            s.updatedAt.sorted().forEach { Text("• Updated ${TimeFormat.dateTime(it)}", style = MaterialTheme.typography.bodySmall) }
        }
        OpenOriginal(s.url, TextSafety.clean(s.publisher, 100))
        if (s.syndicated.isNotEmpty()) {
            SectionTitle("Syndicated copies (${s.syndicated.size})")
            s.syndicated.forEach { cp ->
                Column(Modifier.padding(vertical = 4.dp)) {
                    Text("${TextSafety.clean(cp.publisher, 100)} via ${TextSafety.clean(cp.provider, 100)}" +
                        (cp.publishedAt?.let { " · ${TimeFormat.stamp(it.utc, it.precision)}" } ?: ""), style = MaterialTheme.typography.bodyMedium)
                    OpenOriginal(cp.url, TextSafety.clean(cp.publisher, 100))
                }
            }
        }
    }
}

/** The only clickable link control: validated https, opened in the external browser on tap (no in-app browser). */
@Composable
fun OpenOriginal(raw: String, publisher: String) {
    val ctx = LocalContext.current
    val url = LinkValidator.safeHttpsUrl(raw)
    if (url == null) {
        Text("Original link unavailable (not a valid https link)", style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("link_invalid"))
        return
    }
    val host = LinkValidator.displayHost(url) ?: return
    OutlinedButton(
        onClick = {
            try {
                ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } catch (e: ActivityNotFoundException) { /* no browser installed: nothing to open */ }
        },
        modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = "Open original article from $publisher at $host in your browser" },
    ) { Text("Open original at $host") }
}

private fun statusText(iv: IntervalReturn): String = when (iv.status) {
    WindowStatus.OK -> NumberFormat.signedPct(iv.returnPct)
    WindowStatus.PENDING -> "Pending"
    WindowStatus.UNAVAILABLE -> "Unavailable"
    WindowStatus.CROSSES_SESSION -> if (iv.crossing == Crossing.OVERNIGHT) "Overnight" else "Crosses session"
}

@Composable
private fun LinkedSummary(st: StoryState, l: LinkedSeries, onSelect: (String) -> Unit) {
    val link = l.link
    val w = st.window(link.instrumentId)
    val selected = st.selectedId == link.instrumentId
    Card(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp).clickable { onSelect(link.instrumentId) }
        .testTag("linked_${link.instrumentId}")) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row {
                Text((if (selected) "▶ " else "") + link.instrumentId, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                MatchBadge(link, showSymbol = false)
            }
            Text("Why: ${TextSafety.clean(link.reason, 300)} (confidence ${String.format(java.util.Locale.US, "%.2f", link.confidence)})",
                style = MaterialTheme.typography.bodySmall)
            if (link.match == "ambiguous") Text("Ambiguous match — this story may not be about this company.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
            when {
                l.problem != null -> Text("Prices unavailable for this window (${l.problem::class.simpleName})", style = MaterialTheme.typography.bodySmall)
                w == null -> Text("No price data", style = MaterialTheme.typography.bodySmall)
                w.imprecise -> Text("Time unknown — no minute windows", style = MaterialTheme.typography.bodySmall)
                else -> Text(w.windows.joinToString("   ") { "R${it.k} ${statusText(it.interval)}" }, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun WindowDetail(st: StoryState, id: String, onJumpToMinute: (String, Instant) -> Unit) {
    val w = st.window(id) ?: return
    val c = LocalMarketColors.current
    Column(Modifier.padding(horizontal = 16.dp).testTag("window_detail"), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        SectionTitle("Before / after: $id (${if (st.reference == EventReference.PUBLICATION) "publication" else "first receipt"} view)")
        if (w.imprecise) {
            Text(w.notes.firstOrNull() ?: "Time unknown: the story has a date-only timestamp.", Modifier.testTag("time_unknown"))
            return@Column
        }
        w.eventTime?.let { t ->
            Button(onClick = { onJumpToMinute(id, t) }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("jump_minute")) {
                Text("Jump to ${TimeFormat.timeMinute(minutelens.analysis.floorMinute(t))} on the chart")
            }
        }
        w.notes.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
        // Mixed candle, shown separately and labelled.
        val m = w.mixed
        if (m != null) {
            Card(Modifier.fillMaxWidth().testTag("mixed_candle")) {
                Column(Modifier.padding(12.dp)) {
                    Row { Pill("MIXED", c.mixed); Text("  Candle ${TimeFormat.barRange(m.start, m.end)}", fontWeight = FontWeight.SemiBold) }
                    Text("Contains trades from before and after the story; not part of the windows below.", style = MaterialTheme.typography.bodySmall)
                    if (m.interval.status == WindowStatus.OK) ChangeText(NumberFormat.pctChange(m.interval.returnPct), Modifier.testTag("mixed_return"))
                    else Text(statusText(m.interval))
                    m.benchmark?.takeIf { it.status == WindowStatus.OK }?.let { Text("Benchmark ${st.benchmarkId}: ${NumberFormat.signedPct(it.returnPct)}", style = MaterialTheme.typography.bodySmall) }
                }
            }
        } else if (w.onBoundary) Text("Event exactly on a minute boundary: no mixed candle.")
        val b = w.baselineBoundary
        Text(
            "Baseline: close at ${b?.let { TimeFormat.timeMinute(it) } ?: "—"} = ${NumberFormat.price(w.baseClose)}" + when (w.baselineStatus) {
                BaselineStatus.PENDING -> " (pending)"; BaselineStatus.UNAVAILABLE -> " (unavailable: bar missing)"; else -> ""
            },
            modifier = Modifier.testTag("baseline"), fontWeight = FontWeight.SemiBold,
        )
        w.preTrend?.let { p ->
            Text("Preceding 30 minutes: " + (if (p.interval.status == WindowStatus.OK) NumberFormat.pctChange(p.interval.returnPct).let { "${it.text} ${it.label}" } else statusText(p.interval)),
                modifier = Modifier.testTag("pretrend"))
        }
        SectionTitle("Returns after complete minutes")
        Row(Modifier.fillMaxWidth()) {
            listOf("Window", "Return", st.benchmarkId.substringAfter(':').ifBlank { "Bench" }, "Excess").forEach { h ->
                Text(h, Modifier.weight(1f), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
            }
        }
        w.windows.forEach { wr -> WindowRow(wr) }
        SectionTitle("Minute by minute (−30 … +60)")
        MinuteTable(w.minuteTable)
    }
}

@Composable
private fun WindowRow(wr: WindowReturn) {
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp).testTag("R${wr.k}")) {
        Row(Modifier.fillMaxWidth()) {
            Text("R${wr.k}", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
            if (wr.status == WindowStatus.OK) ChangeText(NumberFormat.pctChange(wr.returnPct), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            else Text(statusText(wr.interval), Modifier.weight(1f))
            Text(wr.benchmark?.interval?.let { statusText(it) } ?: "n/a", Modifier.weight(1f))
            Text(wr.benchmark?.excessPct?.let { NumberFormat.signedPct(it) } ?: "—", Modifier.weight(1f))
        }
        when (wr.status) {
            WindowStatus.PENDING -> Text("Window not complete yet.", style = MaterialTheme.typography.bodySmall)
            WindowStatus.UNAVAILABLE -> Text("A needed bar is missing; no value is invented.", style = MaterialTheme.typography.bodySmall)
            WindowStatus.CROSSES_SESSION -> Text(
                (if (wr.interval.crossing == Crossing.OVERNIGHT) "Overnight comparison" else "Leaves the session of the baseline") +
                    (wr.interval.crossSessionReturnPct?.let { " — shown separately: ${NumberFormat.signedPct(it)} (not a window return)" } ?: ""),
                style = MaterialTheme.typography.bodySmall,
            )
            WindowStatus.OK -> Unit
        }
        if (wr.interval.missingInside > 0) Text("Contains ${wr.interval.missingInside} missing minute${if (wr.interval.missingInside == 1) "" else "s"}", style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun MinuteTable(rows: List<MinuteRow>) {
    Column(Modifier.fillMaxWidth().testTag("minute_table")) {
        Row(Modifier.fillMaxWidth()) {
            listOf("Min", "Bar", "Close", "% vs base", "Volume").forEachIndexed { i, h ->
                Text(h, Modifier.weight(if (i == 1) 1.6f else 1f), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelMedium)
            }
        }
        rows.forEach { r ->
            Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                Text(if (r.offset > 0) "+${r.offset}" else r.offset.toString().replace("-", NumberFormat.MINUS), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                Text(TimeFormat.barRange(r.barStart, r.barEnd) + if (r.mixed) " MIXED" else "", Modifier.weight(1.6f), style = MaterialTheme.typography.bodySmall,
                    fontWeight = if (r.mixed) FontWeight.Bold else FontWeight.Normal)
                when (r.status) {
                    RowStatus.OK -> {
                        Text(NumberFormat.price(r.close), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                        Text(NumberFormat.signedPct(r.pctVsBase), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                        Text(NumberFormat.volume(r.volume), Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                    }
                    RowStatus.GAP -> Text("gap — no bar", Modifier.weight(3f), style = MaterialTheme.typography.bodySmall)
                    RowStatus.PARTIAL -> Text("partial — not final", Modifier.weight(3f), style = MaterialTheme.typography.bodySmall)
                    RowStatus.FUTURE -> Text("pending", Modifier.weight(3f), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

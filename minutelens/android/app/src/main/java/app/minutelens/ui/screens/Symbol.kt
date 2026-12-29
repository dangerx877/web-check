package app.minutelens.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.minutelens.AppContainer
import app.minutelens.data.Feed
import app.minutelens.data.Halt
import app.minutelens.data.Instrument
import app.minutelens.data.MarketRepository
import app.minutelens.data.NewsQuery
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.data.Quote
import app.minutelens.data.Story
import app.minutelens.data.StreamEvent
import app.minutelens.data.WireBar
import app.minutelens.domain.BarMerge
import app.minutelens.domain.FeedBadge
import app.minutelens.domain.FeedStatusMapper
import app.minutelens.domain.NumberFormat
import app.minutelens.domain.SourceText
import app.minutelens.domain.TimeFormat
import app.minutelens.security.TextSafety
import app.minutelens.settings.WatchItem
import app.minutelens.ui.components.ChangeText
import app.minutelens.ui.components.FeedStatusBadge
import app.minutelens.ui.components.LabeledValue
import app.minutelens.ui.components.PriceChart
import app.minutelens.ui.components.ProblemCard
import app.minutelens.ui.components.SectionTitle
import app.minutelens.ui.components.SessionBadge
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import minutelens.analysis.floorMinute
import java.time.Instant
import java.time.LocalTime

data class SymbolState(
    val id: String,
    val loading: Boolean = true,
    val isDemo: Boolean = false,
    val instrument: Instrument? = null,
    val quote: Quote? = null,
    val bars: List<WireBar> = emptyList(),
    /** null = the feed does not report halts. */
    val halts: List<Halt>? = null,
    val extended: Boolean = false,
    val listMode: Boolean = false,
    val selected: Instant? = null,
    val stories: List<Story> = emptyList(),
    val problem: Problem? = null,
    val badge: FeedBadge? = null,
    val feed: Feed? = null,
    val watched: Boolean = false,
) {
    val symbol: String get() = instrument?.symbol ?: id.substringAfter(':')

    /** Headlines near the selected minute (±10 min by first receipt or precise publication), in time order. */
    val nearby: List<Story>
        get() {
            val sel = selected ?: return emptyList()
            val lo = sel.minusSeconds(600); val hi = sel.plusSeconds(660)
            fun precisePub(s: Story) = if (s.publishedAt.precision == "day") null else s.publishedAt.utc
            return stories.filter { s ->
                (s.firstReceivedAt >= lo && s.firstReceivedAt < hi) || precisePub(s)?.let { it >= lo && it < hi } == true
            }.sortedBy { s -> precisePub(s)?.let { minOf(it, s.firstReceivedAt) } ?: s.firstReceivedAt }
        }
}

class SymbolViewModel(private val c: AppContainer, id: String, focusAt: Instant?) : ForegroundViewModel() {
    private val _state = MutableStateFlow(SymbolState(id = id, selected = focusAt?.let { floorMinute(it) }))
    val state: StateFlow<SymbolState> = _state
    private val focus = focusAt

    init {
        viewModelScope.launch {
            kotlinx.coroutines.flow.combine(c.settings.filterNotNull(), c.repository.filterNotNull()) { s, r -> s.watchlist(r.isDemo) }
                .collect { list -> _state.update { st -> st.copy(watched = list.any { it.instrumentId == st.id }) } }
        }
    }

    private fun dayRange(repo: MarketRepository): Pair<Instant, Instant> {
        val ref = focus ?: repo.now()
        val date = ref.atZone(TimeFormat.EXCHANGE_ZONE).toLocalDate()
        val from = date.atTime(LocalTime.of(4, 0)).atZone(TimeFormat.EXCHANGE_ZONE).toInstant()
        val to = minOf(date.atTime(LocalTime.of(20, 0)).atZone(TimeFormat.EXCHANGE_ZONE).toInstant(), repo.now().plusSeconds(60))
        return from to to
    }

    override suspend fun onForeground() {
        c.repository.filterNotNull().collectLatest { repo -> run(repo) }
    }

    private suspend fun run(repo: MarketRepository) = coroutineScope {
        load(repo)
        val id = _state.value.id
        launch { everyMinute { refreshQuoteAndTail(repo) } }
        // The server records prices for the ids a device sends when it opens the stream (replacing the previous set),
        // so send the whole watchlist plus this symbol, not just this symbol.
        val watch = c.settings.value?.watchlist(repo.isDemo)?.map { it.instrumentId }.orEmpty()
        val streamIds = (watch + id).distinct().take(50)
        repo.stream(streamIds).collect { ev ->
            if (source !== repo) return@collect
            when (ev) {
                is StreamEvent.BarUpdate -> if (ev.bar.instrumentId == id) acceptBars(listOf(ev.bar))
                is StreamEvent.QuoteUpdate -> if (ev.quote.instrumentId == id) _state.update { it.copy(quote = ev.quote) }
                is StreamEvent.NewsUpdate -> if (ev.story.links.any { it.instrumentId == id })
                    _state.update { st -> st.copy(stories = st.stories.filterNot { it.storyId == ev.story.storyId } + ev.story) }
                is StreamEvent.Connected -> if (ev.resumed) refreshQuoteAndTail(repo)   // backfill missed bars via /v1/bars
                is StreamEvent.Disconnected -> setProblem(repo, ev.problem)
                is StreamEvent.StatusUpdate -> Unit
            }
        }
    }

    private fun acceptBars(incoming: List<WireBar>) {
        val allowed = if (_state.value.extended) MarketRepository.ALL_SESSIONS else MarketRepository.REGULAR_ONLY
        _state.update { it.copy(bars = BarMerge.merge(it.bars, incoming.filter { b -> b.session in allowed })) }
    }

    private fun setProblem(repo: MarketRepository, p: Problem?) {
        _state.update { it.copy(problem = p, badge = FeedStatusMapper.badge(it.quote?.feed ?: it.feed, p, repo.isDemo, repo.now())) }
    }

    /** The repository the data in [state] came from. Data from any other repository is never kept (QA-02). */
    private var source: MarketRepository? = null

    /** Start over with an empty screen when the repository changes (Demo ↔ Live): nothing carries across. */
    private fun adopt(repo: MarketRepository) {
        if (source === repo) return
        source = repo
        _state.update { SymbolState(id = it.id, selected = it.selected, extended = it.extended, listMode = it.listMode, watched = it.watched, isDemo = repo.isDemo) }
    }

    suspend fun load(repoArg: MarketRepository? = null) {
        val repo = repoArg ?: c.repository.value ?: return
        adopt(repo)
        val st = _state.value
        val (from, to) = dayRange(repo)
        _state.update { it.copy(loading = true, isDemo = repo.isDemo) }
        val sessions = if (st.extended) MarketRepository.ALL_SESSIONS else MarketRepository.REGULAR_ONLY
        val inst = repo.searchInstruments(st.symbol, 10)
        val quote = repo.quotes(listOf(st.id))
        val bars = repo.bars(st.id, from, to, sessions)
        val news = repo.searchNews(NewsQuery(ids = listOf(st.id), from = from.minusSeconds(4 * 3600), to = to, limit = 200))
        if (source !== repo) return   // the mode changed while loading: drop these results
        val problem = listOf(quote, bars, news).firstNotNullOfOrNull { (it as? Outcome.Failed)?.problem }
        val page = (bars as? Outcome.Ok)?.value
        val feed = page?.feed ?: (bars as? Outcome.Ok)?.feed
        val q = (quote as? Outcome.Ok)?.value?.firstOrNull()
        // Only what this repository just returned is shown. A failed part shows as missing plus the problem, never as
        // earlier values (which could have come from the other mode).
        _state.update {
            it.copy(
                loading = false,
                instrument = (inst as? Outcome.Ok)?.value?.firstOrNull { i -> i.instrumentId == st.id },
                quote = q,
                bars = page?.bars?.sortedBy { b -> b.start }.orEmpty(),
                halts = page?.halts,
                stories = (news as? Outcome.Ok)?.value?.stories.orEmpty(),
                feed = feed,
                problem = problem,
                badge = FeedStatusMapper.badge(q?.feed ?: feed, problem, repo.isDemo, repo.now()),
            )
        }
    }

    /** Minute fallback and post-reconnect backfill: fetch bars from the last final bar onward and merge. */
    private suspend fun refreshQuoteAndTail(repo: MarketRepository) {
        val st = _state.value
        val (from, _) = dayRange(repo)
        val start = BarMerge.backfillFrom(st.bars, from)
        val sessions = if (st.extended) MarketRepository.ALL_SESSIONS else MarketRepository.REGULAR_ONLY
        val bars = repo.bars(st.id, start, repo.now().plusSeconds(60), sessions)
        val quote = repo.quotes(listOf(st.id))
        if (source !== repo) return
        if (bars is Outcome.Ok) acceptBars(bars.value.bars)
        if (quote is Outcome.Ok) quote.value.firstOrNull()?.let { q -> _state.update { it.copy(quote = q) } }
        setProblem(repo, (bars as? Outcome.Failed)?.problem ?: (quote as? Outcome.Failed)?.problem)
    }

    fun setExtended(on: Boolean) {
        if (_state.value.extended == on) return
        _state.update { it.copy(extended = on, bars = emptyList()) }
        viewModelScope.launch { load() }
    }

    fun setListMode(on: Boolean) = _state.update { it.copy(listMode = on) }
    fun select(t: Instant?) = _state.update { it.copy(selected = t) }

    fun toggleWatch() {
        viewModelScope.launch {
            val st = _state.value
            val demo = c.repository.value?.isDemo ?: return@launch
            if (st.watched) c.settingsStore.removeFromWatchlist(demo, st.id)
            else c.settingsStore.addToWatchlist(demo, WatchItem(st.id, st.symbol, TextSafety.clean(st.instrument?.name, 120), st.id.substringBefore(':')))
        }
    }

    fun retry() { viewModelScope.launch { load() } }
}

@Composable
fun SymbolScreen(vm: SymbolViewModel, onOpenStory: (String) -> Unit, onSettings: () -> Unit) {
    ForegroundEffect(vm)
    val st by vm.state.collectAsStateWithLifecycle()
    LazyColumn(Modifier.fillMaxSize().testTag("symbol_screen")) {
        item { SymbolHeader(st) }
        st.problem?.let { p -> item { ProblemCard(p, Modifier.padding(horizontal = 16.dp), onOpenSettings = onSettings, onRetry = vm::retry) } }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    SegmentedButton(selected = !st.extended, onClick = { vm.setExtended(false) },
                        shape = SegmentedButtonDefaults.itemShape(0, 2), modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp).testTag("session_regular")) { Text("Regular") }
                    SegmentedButton(selected = st.extended, onClick = { vm.setExtended(true) },
                        shape = SegmentedButtonDefaults.itemShape(1, 2), modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp).testTag("session_extended")) { Text("Extended") }
                }
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    SegmentedButton(selected = !st.listMode, onClick = { vm.setListMode(false) },
                        shape = SegmentedButtonDefaults.itemShape(0, 2), modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp).testTag("mode_chart")) { Text("Chart") }
                    SegmentedButton(selected = st.listMode, onClick = { vm.setListMode(true) },
                        shape = SegmentedButtonDefaults.itemShape(1, 2), modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp).testTag("mode_list")) { Text("List") }
                }
            }
        }
        if (!st.listMode) {
            item {
                PriceChart(
                    st.bars, st.selected, vm::select, Modifier.padding(horizontal = 12.dp),
                    newsMinutes = st.stories.map { floorMinute(it.firstReceivedAt) }.toSet(),
                )
            }
        } else {
            item {
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp).testTag("bar_table_header")) {
                    listOf("Minute", "Close", "Δ vs prev", "Volume", "Status").forEachIndexed { i, h ->
                        Text(h, Modifier.weight(if (i == 0) 1.3f else 1f), fontWeight = FontWeight.Bold, style = MaterialTheme.typography.labelLarge)
                    }
                }
            }
            items(barRows(st.bars), key = { "b" + it.key }) { r -> BarListRow(r, st.selected, vm::select) }
        }
        item { NearbyHeadlines(st, onOpenStory) }
        item {
            Button(onClick = vm::toggleWatch, modifier = Modifier.fillMaxWidth().padding(16.dp).heightIn(min = 56.dp).testTag("toggle_watch")) {
                Text(if (st.watched) "Remove from watchlist" else "Add to watchlist")
            }
        }
    }
}

@Composable
private fun SymbolHeader(st: SymbolState) {
    val q = st.quote
    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("${st.symbol} · ${st.id.substringBefore(':')}", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        st.instrument?.let {
            Text("${TextSafety.clean(it.name, 120)} · ${it.exchangeName.ifBlank { it.mic }} · ${it.country} · ${it.currency} · ${it.assetType.uppercase()}",
                style = MaterialTheme.typography.bodyMedium)
        }
        Text(NumberFormat.price(q?.lastPrice, st.instrument?.currency ?: "USD"), style = MaterialTheme.typography.displaySmall,
            modifier = Modifier.semantics { contentDescription = "Last price ${NumberFormat.price(q?.lastPrice)}" })
        ChangeText(NumberFormat.change(q?.change, q?.changePct))
        Text("vs previous regular close ${NumberFormat.price(q?.prevRegularClose)}", style = MaterialTheme.typography.bodySmall)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            st.badge?.let { FeedStatusBadge(it) }
            SessionBadge(q?.session)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
            LabeledValue("Last trade", q?.lastTradeAt?.let { TimeFormat.time(it) } ?: "—")
            LabeledValue("Volume", NumberFormat.volume(q?.dayVolume))
        }
        val badge = st.badge
        Text(
            "Source ${SourceText.who(badge, q)} · as of ${badge?.asOf?.let { TimeFormat.time(it) } ?: "—"}" +
                SourceText.coverage(badge, q).let { if (it.isBlank()) "" else " · $it" },
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.testTag("source_line"),
        )
        val halts = st.halts
        Text(
            when {
                halts == null -> "Halts: not reported by this feed"
                halts.isEmpty() -> "Halts: none reported"
                else -> "Halts: " + halts.joinToString("; ") { h ->
                    "${TimeFormat.timeMinute(h.start)}–${h.end?.let { TimeFormat.timeMinute(it) } ?: "ongoing"} ${TextSafety.clean(h.reason, 80)}"
                }
            },
            style = MaterialTheme.typography.bodySmall, modifier = Modifier.testTag("halts"),
        )
        badge?.outage?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall) }
    }
}

data class BarRowModel(val key: Long, val bar: WireBar?, val gapFrom: Instant? = null, val gapTo: Instant? = null, val changeVsPrev: Double? = null)

/** Bars plus explicit gap rows (never filled), newest first. */
fun barRows(bars: List<WireBar>): List<BarRowModel> {
    val out = ArrayList<BarRowModel>()
    var prev: WireBar? = null
    for (b in bars) {
        val p = prev
        if (p != null && b.start.epochSecond - p.end.epochSecond >= 60) out += BarRowModel(-p.end.epochSecond, null, p.end, b.start)
        val chg = if (p != null && p.status != "partial" && b.status != "partial" && b.start == p.end) 100.0 * (b.close / p.close - 1) else null
        out += BarRowModel(b.start.epochSecond, b, changeVsPrev = chg)
        prev = b
    }
    return out.reversed()
}

@Composable
private fun BarListRow(r: BarRowModel, selected: Instant?, onSelect: (Instant?) -> Unit) {
    val b = r.bar
    if (b == null) {
        Text("${TimeFormat.timeMinute(r.gapFrom!!)} – ${TimeFormat.timeMinute(r.gapTo!!)}: gap, no bars (not filled)",
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), color = MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodyMedium)
        HorizontalDivider()
        return
    }
    val status = when (b.status) { "partial" -> "PARTIAL"; "corrected" -> "corrected"; else -> "final" }
    val chg = NumberFormat.pctChange(r.changeVsPrev)
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable { onSelect(b.start) }
            .semantics(mergeDescendants = true) { this.selected = selected == b.start }
            .padding(horizontal = 16.dp, vertical = 6.dp).testTag("barrow_${b.start.epochSecond}"),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(TimeFormat.timeMinute(b.start), Modifier.weight(1.3f))
        Text(NumberFormat.price(b.close), Modifier.weight(1f))
        ChangeText(chg, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium, showLabel = false)
        Text(NumberFormat.volume(b.volume), Modifier.weight(1f))
        Text(status, Modifier.weight(1f), fontWeight = if (b.status == "partial") FontWeight.Bold else FontWeight.Normal)
    }
    HorizontalDivider()
}

@Composable
private fun NearbyHeadlines(st: SymbolState, onOpenStory: (String) -> Unit) {
    Column(Modifier.padding(horizontal = 16.dp).testTag("nearby")) {
        val sel = st.selected
        if (sel == null) {
            SectionTitle("Headlines")
            Text("Tap a candle (or a row in List view) to see headlines received around that minute.", style = MaterialTheme.typography.bodyMedium)
            return
        }
        SectionTitle("Headlines near ${TimeFormat.barRange(sel, sel.plusSeconds(60))}")
        val near = st.nearby
        if (near.isEmpty()) Text(NO_NEWS_TEXT, Modifier.testTag("no_news"))
        near.forEach { s ->
            Column(Modifier.fillMaxWidth().clickable { onOpenStory(s.storyId) }.heightIn(min = 48.dp).padding(vertical = 8.dp)
                .testTag("nearby_${s.storyId}")) {
                Text(TextSafety.headline(s.headline), fontWeight = FontWeight.SemiBold)
                Text("Received ${TimeFormat.time(s.firstReceivedAt)} · ${app.minutelens.domain.Labels.publishedLine(s)} · ${TextSafety.clean(s.publisher, 80)}",
                    style = MaterialTheme.typography.bodySmall)
            }
            HorizontalDivider()
        }
    }
}

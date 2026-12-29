package app.minutelens.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.minutelens.AppContainer
import app.minutelens.data.MarketRepository
import app.minutelens.data.NewsQuery
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.data.Story
import app.minutelens.data.WireBar
import app.minutelens.domain.AnalysisAdapters
import app.minutelens.domain.Plural
import app.minutelens.domain.TimeFormat
import app.minutelens.settings.WatchItem
import app.minutelens.ui.components.ProblemCard
import app.minutelens.ui.components.SectionTitle
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import minutelens.analysis.Correlation
import minutelens.analysis.CorrelationResult
import minutelens.analysis.NewsCoverage
import minutelens.analysis.TimeInterval
import java.time.Instant
import java.time.LocalTime
import java.util.Locale

enum class CorrRange(val label: String, val tradingDays: Int) { D1("Latest day", 1), D5("5 days", 5), D20("20 days", 20) }

const val NOT_CAUSAL_TEXT = "Correlation is not causation and not a trading signal."

data class CorrelationState(
    val symbols: List<WatchItem> = emptyList(),
    val selected: String? = null,
    val range: CorrRange = CorrRange.D1,
    val horizon: Int = 5,
    val running: Boolean = false,
    val result: CorrelationResult? = null,
    val problem: Problem? = null,
    val rangeText: String = "",
)

class CorrelationViewModel(private val c: AppContainer) : ViewModel() {
    private val _state = MutableStateFlow(CorrelationState())
    val state: StateFlow<CorrelationState> = _state

    init {
        viewModelScope.launch {
            combine(c.settings.filterNotNull(), c.repository.filterNotNull()) { s, r -> s.watchlist(r.isDemo) }.collect { list ->
                _state.update { st -> st.copy(symbols = list, selected = st.selected?.takeIf { id -> list.any { it.instrumentId == id } } ?: list.firstOrNull()?.instrumentId, result = null) }
            }
        }
    }

    fun select(id: String) = _state.update { it.copy(selected = id, result = null) }
    fun setRange(r: CorrRange) = _state.update { it.copy(range = r, result = null) }
    fun setHorizon(h: Int) = _state.update { it.copy(horizon = h) }

    fun run() {
        val id = _state.value.selected ?: return
        viewModelScope.launch {
            val repo = c.repository.value ?: return@launch
            _state.update { it.copy(running = true, problem = null, result = null) }
            val r = compute(repo, id, _state.value.range)
            _state.update { st ->
                when (r) {
                    is Outcome.Ok -> st.copy(running = false, result = r.value.first, rangeText = r.value.second)
                    is Outcome.Failed -> st.copy(running = false, problem = r.problem)
                }
            }
        }
    }

    /** Fetches bars (≤ 5 trading days per call), stories and coverage, then delegates all math to :analysis. */
    private suspend fun compute(repo: MarketRepository, id: String, range: CorrRange): Outcome<Pair<CorrelationResult, String>> {
        val now = repo.now()
        val endDate = now.atZone(TimeFormat.EXCHANGE_ZONE).toLocalDate()
        val cal = when (val r = repo.calendar(endDate.minusDays(range.tradingDays * 2L + 10), endDate)) {
            is Outcome.Ok -> r.value
            is Outcome.Failed -> return r
        }
        val openDays = cal.filter { it.status != "holiday" && it.regularOpenUtc != null && it.regularOpenUtc <= now }
            .sortedBy { it.date }.takeLast(range.tradingDays)
        if (openDays.isEmpty()) return Outcome.Failed(Problem.Api("invalid_input", "No trading days in range"))
        val from = openDays.first().regularOpenUtc!!
        val to = minOf(openDays.last().regularCloseUtc ?: now, now)
        val bars = ArrayList<WireBar>()
        openDays.chunked(5).forEach { chunk ->
            val a = chunk.first().regularOpenUtc!!
            val b = minOf(chunk.last().regularCloseUtc ?: now, now).plusSeconds(16 * 60)  // include h ≤ 15 after the last minute
            when (val r = repo.bars(id, a, b, MarketRepository.REGULAR_ONLY)) {
                is Outcome.Ok -> bars += r.value.bars
                is Outcome.Failed -> return r
            }
        }
        val stories = ArrayList<Story>()
        var cursor: String? = null
        var start = from
        while (start < to) {   // news ≤ 31 days per call
            val end = minOf(start.plusSeconds(31L * 86400), to)
            var pages = 0
            do {
                when (val r = repo.searchNews(NewsQuery(ids = listOf(id), from = start, to = end, limit = 200, cursor = cursor))) {
                    is Outcome.Ok -> { stories += r.value.stories; cursor = r.value.nextCursor }
                    is Outcome.Failed -> return r
                }
            } while (cursor != null && ++pages < 20)
            cursor = null
            start = end
        }
        val coverage = when (val r = repo.coverage(from, to)) {
            is Outcome.Ok -> NewsCoverage.fromProviders(AnalysisAdapters.coverage(r.value))
            is Outcome.Failed -> return r
        }
        // Relevant = direct or context link to this instrument (ambiguous matches are excluded).
        val relevant = stories.distinctBy { it.storyId }.filter { s -> s.links.any { it.instrumentId == id && it.match != "ambiguous" } }
            .mapNotNull { AnalysisAdapters.story(it) }
        val result = Correlation.compute(
            AnalysisAdapters.series(bars), relevant, coverage, TimeInterval(from, to),
            clock = AnalysisAdapters.calendar(cal),
        )
        return Outcome.Ok(result to "${TimeFormat.dateTimeMinute(from)} – ${TimeFormat.dateTimeMinute(to)}")
    }
}

@Composable
fun CorrelationScreen(vm: CorrelationViewModel, onSettings: () -> Unit) {
    val st by vm.state.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize()) {
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).padding(16.dp).testTag("correlation_screen"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("News ↔ price correlation", style = MaterialTheme.typography.headlineMedium)
            Text("$NOT_CAUSAL_TEXT It describes how often news minutes and later price changes moved together.",
                Modifier.testTag("not_causal"), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            st.problem?.let { ProblemCard(it, onOpenSettings = onSettings, onRetry = vm::run) }
            val r = st.result
            if (r == null) {
                Text(if (st.symbols.isEmpty()) "Add symbols to your watchlist to analyse them." else "Choose a symbol, range and horizon below, then tap Compute.")
            } else {
                Text("${st.selected} · ${st.rangeText}", fontWeight = FontWeight.SemiBold)
                Text("Regular-session minutes: ${r.regularMinutes} · confirmed news coverage: ${r.coveragePct?.let { String.format(Locale.US, "%.1f%%", it) } ?: "—"}",
                    Modifier.testTag("coverage_pct"))
                Text("Minimum for a score: ${Plural.of(r.minPairs, "valid pair", "valid pairs")} and ${Plural.of(r.minNewsMinutes, "news-bearing minute", "news-bearing minutes")}.", style = MaterialTheme.typography.bodySmall)
                r.horizons.forEach { h ->
                    Card(Modifier.fillMaxWidth().testTag("horizon_${h.horizon}")) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Horizon ${h.horizon} min" + if (h.horizon == st.horizon) "  (selected)" else "",
                                fontWeight = FontWeight.Bold, modifier = Modifier.semantics { heading() })
                            Text(h.r?.let { "Pearson r = ${String.format(Locale.US, "%+.3f", it).replace("-", "−")}" } ?: "Score suppressed",
                                style = MaterialTheme.typography.titleLarge)
                            Text(Plural.fix(h.explanation), style = MaterialTheme.typography.bodyMedium, modifier = Modifier.testTag("explanation_${h.horizon}"))
                            Text("N = ${Plural.of(h.n, "valid pair", "valid pairs")} · news-bearing minutes = ${h.newsBearingMinutes}")
                            Text("Excluded: ${h.excludedNotCovered} not covered, ${h.excludedSessionCrossing} session crossing, ${h.excludedMissingOrPartial} missing/partial bars",
                                style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
                SectionTitle("Limitations")
                Text(r.limitations, Modifier.testTag("limitations"), style = MaterialTheme.typography.bodyMedium)
            }
        }
        // Controls in the bottom half.
        Column(Modifier.padding(vertical = 4.dp)) {
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                st.symbols.forEach { s -> FilterChip(st.selected == s.instrumentId, { vm.select(s.instrumentId) }, { Text(s.symbol) }, Modifier.heightIn(min = 48.dp)) }
            }
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CorrRange.entries.forEach { r -> FilterChip(st.range == r, { vm.setRange(r) }, { Text(r.label) }, Modifier.heightIn(min = 48.dp)) }
                listOf(1, 5, 15).forEach { h -> FilterChip(st.horizon == h, { vm.setHorizon(h) }, { Text("$h min") }, Modifier.heightIn(min = 48.dp)) }
            }
            Button(onClick = vm::run, enabled = st.selected != null && !st.running,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp).heightIn(min = 56.dp).testTag("compute")) {
                Text(if (st.running) "Computing…" else "Compute")
            }
        }
    }
}

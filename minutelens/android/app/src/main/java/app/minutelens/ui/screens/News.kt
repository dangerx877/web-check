package app.minutelens.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.minutelens.AppContainer
import app.minutelens.data.MarketRepository
import app.minutelens.data.NewsQuery
import app.minutelens.data.Outage
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.data.Story
import app.minutelens.domain.FeedBadge
import app.minutelens.domain.FeedStatusMapper
import app.minutelens.domain.Labels
import app.minutelens.security.TextSafety
import app.minutelens.ui.components.FeedStatusBadge
import app.minutelens.ui.components.OutageLine
import app.minutelens.ui.components.ProblemCard
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.time.Duration

enum class DateRange(val label: String, val duration: Duration) {
    TODAY("Last 24 h", Duration.ofHours(24)), THREE("Last 3 days", Duration.ofDays(3)), WEEK("Last 7 days", Duration.ofDays(7)), MONTH("Last 31 days", Duration.ofDays(31))
}

enum class Relevance(val label: String, val min: Double?) { ANY("Any relevance", null), MEDIUM("Relevance ≥ 0.5", 0.5), HIGH("Relevance ≥ 0.8", 0.8) }

data class NewsState(
    val loading: Boolean = true,
    val stories: List<Story> = emptyList(),
    val outages: List<Outage> = emptyList(),
    val sources: List<String> = emptyList(),
    val selectedSources: Set<String> = emptySet(),
    val kinds: Set<String> = emptySet(),
    val range: DateRange = DateRange.TODAY,
    val relevance: Relevance = Relevance.ANY,
    val problem: Problem? = null,
    val badge: FeedBadge? = null,
) {
    /** Source filter is applied locally so the list of available sources stays visible. */
    val visible: List<Story>
        get() = if (selectedSources.isEmpty()) stories else stories.filter { it.publisher in selectedSources || it.provider in selectedSources }
}

class NewsViewModel(private val c: AppContainer) : ForegroundViewModel() {
    private val _state = MutableStateFlow(NewsState())
    val state: StateFlow<NewsState> = _state

    override suspend fun onForeground() {
        c.repository.filterNotNull().collectLatest { repo -> run(repo) }
    }

    /** News refreshes once per minute while visible (the SSE stream is used by price screens; ≤ 2 streams per device). */
    private suspend fun run(repo: MarketRepository) = coroutineScope {
        load(repo)
        everyMinute { load(repo) }
    }

    private fun matches(s: Story): Boolean {
        val st = _state.value
        return (st.kinds.isEmpty() || s.kind in st.kinds) && (st.relevance.min == null || s.relevance >= st.relevance.min)
    }

    suspend fun load(repoArg: MarketRepository? = null) {
        val repo = repoArg ?: c.repository.value ?: return
        val st = _state.value
        val now = repo.now()
        val r = repo.searchNews(NewsQuery(kinds = st.kinds, from = now.minus(st.range.duration), to = now.plusSeconds(60),
            minRelevance = st.relevance.min, limit = 200))
        _state.update {
            when (r) {
                is Outcome.Ok -> it.copy(
                    loading = false, stories = r.value.stories, outages = r.value.outages, problem = null,
                    sources = (it.sources + r.value.stories.map { s -> s.publisher }).filter { s -> s.isNotBlank() }.distinct().sorted(),
                    badge = FeedStatusMapper.badge(r.value.feed ?: r.feed, null, repo.isDemo, now),
                )
                // Keep nothing from before pretending to be current: show the problem; never substitute demo news.
                is Outcome.Failed -> it.copy(loading = false, problem = r.problem, badge = FeedStatusMapper.badge(null, r.problem, repo.isDemo, now))
            }
        }
    }

    private fun reload() { viewModelScope.launch { load() } }
    fun toggleKind(k: String) { _state.update { it.copy(kinds = if (k in it.kinds) it.kinds - k else it.kinds + k) }; reload() }
    fun toggleSource(s: String) = _state.update { it.copy(selectedSources = if (s in it.selectedSources) it.selectedSources - s else it.selectedSources + s) }
    fun setRange(r: DateRange) { _state.update { it.copy(range = r) }; reload() }
    fun setRelevance(r: Relevance) { _state.update { it.copy(relevance = r) }; reload() }
    fun retry() = reload()
}

@Composable
fun NewsScreen(vm: NewsViewModel, onOpenStory: (String) -> Unit, onSettings: () -> Unit) {
    ForegroundEffect(vm)
    val st by vm.state.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("News", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.weight(1f))
            st.badge?.let { FeedStatusBadge(it) }
        }
        LazyColumn(Modifier.weight(1f).testTag("news_list")) {
            st.problem?.let { p -> item { ProblemCard(p, Modifier.padding(horizontal = 16.dp), onOpenSettings = onSettings, onRetry = vm::retry) } }
            // Outages are listed separately from stories and never hidden.
            if (st.outages.isNotEmpty()) item {
                Column(Modifier.padding(horizontal = 16.dp)) {
                    st.outages.forEach { o -> OutageLine(FeedStatusMapper.outageText(TextSafety.clean(o.provider, 80), o.since, TextSafety.clean(o.message, 300))) }
                }
            }
            if (!st.loading && st.problem == null && st.visible.isEmpty()) item {
                Text(NO_NEWS_TEXT, Modifier.padding(16.dp).testTag("no_news"), style = MaterialTheme.typography.bodyLarge)
            }
            items(st.visible, key = { it.storyId }) { s -> StoryRow(s, onOpenStory); HorizontalDivider() }
        }
        // Filters in the bottom half, within thumb reach.
        Column(Modifier.padding(vertical = 4.dp).testTag("news_filters")) {
            ChipRow { Labels.KINDS.forEach { k -> FilterChip(st.kinds.contains(k), { vm.toggleKind(k) }, { Text(Labels.kind(k)) }, Modifier.heightIn(min = 48.dp)) } }
            ChipRow { st.sources.forEach { s -> FilterChip(s in st.selectedSources, { vm.toggleSource(s) }, { Text(TextSafety.clean(s, 60)) }, Modifier.heightIn(min = 48.dp)) } }
            ChipRow {
                DateRange.entries.forEach { r -> FilterChip(st.range == r, { vm.setRange(r) }, { Text(r.label) }, Modifier.heightIn(min = 48.dp)) }
                Relevance.entries.forEach { r -> FilterChip(st.relevance == r, { vm.setRelevance(r) }, { Text(r.label) }, Modifier.heightIn(min = 48.dp)) }
            }
        }
    }
}

@Composable
private fun ChipRow(content: @Composable () -> Unit) {
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) { content() }
}

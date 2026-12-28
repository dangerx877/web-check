package app.minutelens.ui.screens

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.minutelens.AppContainer
import app.minutelens.data.Instrument
import app.minutelens.data.NewsQuery
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.data.Story
import app.minutelens.security.TextSafety
import app.minutelens.settings.WatchItem
import app.minutelens.ui.components.ProblemCard
import app.minutelens.ui.components.SectionTitle
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class SearchState(
    val query: String = "",
    val searching: Boolean = false,
    val searched: Boolean = false,
    val instruments: List<Instrument> = emptyList(),
    val stories: List<Story> = emptyList(),
    val problem: Problem? = null,
    val watched: Set<String> = emptySet(),
)

class SearchViewModel(private val c: AppContainer) : ViewModel() {
    private val _state = MutableStateFlow(SearchState())
    val state: StateFlow<SearchState> = _state
    private var job: Job? = null

    init {
        viewModelScope.launch {
            combine(c.settings.filterNotNull(), c.repository.filterNotNull()) { s, r -> s.watchlist(r.isDemo).map { it.instrumentId }.toSet() }
                .collect { w -> _state.update { it.copy(watched = w) } }
        }
    }

    fun onQuery(q: String) {
        _state.update { it.copy(query = q.take(200)) }
        job?.cancel()
        job = viewModelScope.launch { delay(400); search() }
    }

    fun submit() { job?.cancel(); job = viewModelScope.launch { search() } }

    private suspend fun search() {
        val q = TextSafety.clean(_state.value.query, 200)
        if (q.isBlank()) { _state.update { it.copy(instruments = emptyList(), stories = emptyList(), searched = false, problem = null) }; return }
        val repo = c.repository.value ?: return
        _state.update { it.copy(searching = true) }
        val inst = repo.searchInstruments(q, 20)
        val news = repo.searchNews(NewsQuery(q = q, limit = 30))
        _state.update {
            it.copy(
                searching = false, searched = true,
                instruments = (inst as? Outcome.Ok)?.value ?: emptyList(),
                stories = (news as? Outcome.Ok)?.value?.stories ?: emptyList(),
                problem = (inst as? Outcome.Failed)?.problem ?: (news as? Outcome.Failed)?.problem,
            )
        }
    }

    fun add(i: Instrument) {
        viewModelScope.launch {
            val demo = c.repository.value?.isDemo ?: return@launch
            c.settingsStore.addToWatchlist(demo, WatchItem(i.instrumentId, i.symbol, TextSafety.clean(i.name, 120), i.mic))
        }
    }

    fun remove(id: String) {
        viewModelScope.launch {
            val demo = c.repository.value?.isDemo ?: return@launch
            c.settingsStore.removeFromWatchlist(demo, id)
        }
    }
}

@Composable
fun SearchScreen(vm: SearchViewModel, onOpenSymbol: (String) -> Unit, onOpenStory: (String) -> Unit, onSettings: () -> Unit) {
    val st by vm.state.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize()) {
        Text("Search", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.padding(16.dp))
        LazyColumn(Modifier.weight(1f).testTag("search_results")) {
            st.problem?.let { p -> item { ProblemCard(p, Modifier.padding(horizontal = 16.dp), onOpenSettings = onSettings, onRetry = vm::submit) } }
            if (st.searched) {
                item { SectionTitle("Instruments (${st.instruments.size})", Modifier.padding(horizontal = 16.dp)) }
                if (st.instruments.isEmpty()) item { Text("No matching instruments", Modifier.padding(horizontal = 16.dp)) }
                items(st.instruments, key = { "i_" + it.instrumentId }) { i ->
                    InstrumentRow(i, i.instrumentId in st.watched, onOpenSymbol, vm::add, vm::remove)
                    HorizontalDivider()
                }
                item { SectionTitle("News (${st.stories.size})", Modifier.padding(horizontal = 16.dp)) }
                if (st.stories.isEmpty()) item { Text(NO_NEWS_TEXT, Modifier.padding(horizontal = 16.dp).testTag("no_news")) }
                items(st.stories, key = { "s_" + it.storyId }) { s -> StoryRow(s, onOpenStory); HorizontalDivider() }
            } else {
                item {
                    Text("Search by ticker, company, industry, keyword or topic. Results are split into instruments and news.",
                        Modifier.padding(16.dp), style = MaterialTheme.typography.bodyLarge)
                }
            }
        }
        // Search field at the bottom, within thumb reach.
        OutlinedTextField(
            value = st.query, onValueChange = vm::onQuery, singleLine = true,
            label = { Text("Ticker, company, industry, keyword") },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
            keyboardActions = KeyboardActions(onSearch = { vm.submit() }),
            modifier = Modifier.fillMaxWidth().padding(16.dp).testTag("search_field"),
        )
    }
}

@Composable
private fun InstrumentRow(i: Instrument, watched: Boolean, onOpen: (String) -> Unit, onAdd: (Instrument) -> Unit, onRemove: (String) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("${i.symbol}  ·  ${i.mic}", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Text(TextSafety.clean(i.name, 120), style = MaterialTheme.typography.bodyMedium)
            Text(listOfNotNull(i.assetType.uppercase(), i.industry, i.currency, i.exchangeName.ifBlank { null }).joinToString(" · "),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        OutlinedButton(onClick = { onOpen(i.instrumentId) }, modifier = Modifier.heightIn(min = 48.dp).padding(end = 8.dp)) { Text("View") }
        if (watched) OutlinedButton(onClick = { onRemove(i.instrumentId) }, modifier = Modifier.heightIn(min = 48.dp)
            .semantics { contentDescription = "Remove ${i.symbol} from watchlist" }.testTag("remove_${i.instrumentId}")) { Text("Added ✓") }
        else Button(onClick = { onAdd(i) }, modifier = Modifier.heightIn(min = 48.dp)
            .semantics { contentDescription = "Add ${i.symbol} to watchlist" }.testTag("add_${i.instrumentId}")) { Text("Add") }
    }
}

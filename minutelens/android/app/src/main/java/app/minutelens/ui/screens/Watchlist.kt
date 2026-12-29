package app.minutelens.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.minutelens.AppContainer
import app.minutelens.data.Feed
import app.minutelens.data.MarketRepository
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.data.Quote
import app.minutelens.data.StreamEvent
import app.minutelens.domain.FeedBadge
import app.minutelens.domain.FeedStatusMapper
import app.minutelens.domain.NumberFormat
import app.minutelens.domain.SourceText
import app.minutelens.domain.TimeFormat
import app.minutelens.settings.WatchItem
import app.minutelens.ui.components.ChangeText
import app.minutelens.ui.components.FeedStatusBadge
import app.minutelens.ui.components.ProblemCard
import app.minutelens.ui.components.SessionBadge
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class WatchRow(val item: WatchItem, val quote: Quote?, val badge: FeedBadge)

data class WatchlistState(
    val loading: Boolean = true,
    val isDemo: Boolean = false,
    val rows: List<WatchRow> = emptyList(),
    val problem: Problem? = null,
    val badge: FeedBadge? = null,
)

class WatchlistViewModel(private val c: AppContainer) : ForegroundViewModel() {
    private val quotes = MutableStateFlow<Map<String, Quote>>(emptyMap())
    private val problem = MutableStateFlow<Problem?>(null)
    private val lastFeed = MutableStateFlow<Feed?>(null)
    private val _state = MutableStateFlow(WatchlistState())
    val state: StateFlow<WatchlistState> = _state

    init {
        viewModelScope.launch {
            combine(c.settings.filterNotNull(), c.repository.filterNotNull(), quotes, problem, lastFeed) { s, repo, q, p, f ->
                val items = s.watchlist(repo.isDemo)
                val now = repo.now()
                WatchlistState(
                    loading = false, isDemo = repo.isDemo, problem = p,
                    badge = FeedStatusMapper.badge(f.takeIf { source === repo }, p, repo.isDemo, now),
                    rows = items.map { item ->
                        val quote = if (source === repo) q[item.instrumentId] else null
                        WatchRow(item, quote, FeedStatusMapper.badge(quote?.feed ?: f.takeIf { source === repo }, p, repo.isDemo, now))
                    },
                )
            }.collect { _state.value = it }
        }
    }

    override suspend fun onForeground() {
        // Re-run whenever the repository (Demo/Live switch) or the watchlist changes.
        combine(c.repository.filterNotNull(), c.settings.filterNotNull()) { r, s -> r to s.watchlist(r.isDemo).map { it.instrumentId } }
            .collectLatest { (repo, ids) -> runFor(repo, ids) }
    }

    /** The repository [quotes] and [lastFeed] came from; never mixed across Demo/Live (QA-02). */
    @Volatile private var source: MarketRepository? = null

    private suspend fun runFor(repo: MarketRepository, ids: List<String>) = kotlinx.coroutines.coroutineScope {
        if (source !== repo) {
            source = repo
            quotes.value = emptyMap()
            lastFeed.value = null
        }
        quotes.value = quotes.value.filterKeys { it in ids }
        problem.value = null
        refresh(repo, ids)
        if (ids.isEmpty()) return@coroutineScope
        launch { everyMinute { refresh(repo, ids) } }
        repo.stream(ids).collect { ev ->
            if (source !== repo) return@collect
            when (ev) {
                is StreamEvent.QuoteUpdate -> if (ev.quote.instrumentId in ids) quotes.update { it + (ev.quote.instrumentId to ev.quote) }
                is StreamEvent.StatusUpdate -> lastFeed.value = ev.feed
                is StreamEvent.Disconnected -> problem.value = ev.problem
                is StreamEvent.Connected -> { if (ev.resumed) refresh(repo, ids) else Unit }
                else -> Unit
            }
        }
    }

    suspend fun refresh(repoArg: MarketRepository? = null, ids: List<String>? = null) {
        val repo = repoArg ?: c.repository.filterNotNull().first()
        val list = ids ?: c.settings.filterNotNull().first().watchlist(repo.isDemo).map { it.instrumentId }
        if (list.isEmpty()) {
            // Nothing to quote: still report whether the backend is reachable/enrolled.
            problem.value = (repo.status() as? Outcome.Failed)?.problem
            return
        }
        val r = repo.quotes(list)
        if (source != null && source !== repo) return
        when (r) {
            is Outcome.Ok -> {
                quotes.update { old -> old + r.value.associateBy { it.instrumentId } }
                lastFeed.value = r.feed ?: r.value.firstNotNullOfOrNull { it.feed }
                problem.value = null
            }
            is Outcome.Failed -> problem.value = r.problem   // keep last real values, show the problem; never demo
        }
    }

    fun remove(id: String) {
        viewModelScope.launch {
            val demo = c.repository.value?.isDemo ?: return@launch
            c.settingsStore.removeFromWatchlist(demo, id)
        }
    }

    fun retry() { viewModelScope.launch { refresh() } }
}

@Composable
fun WatchlistScreen(vm: WatchlistViewModel, onOpen: (String) -> Unit, onAdd: () -> Unit, onSettings: () -> Unit) {
    ForegroundEffect(vm)
    val st by vm.state.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("Watchlist", style = MaterialTheme.typography.headlineMedium, modifier = Modifier.weight(1f))
            st.badge?.let { FeedStatusBadge(it) }
        }
        st.problem?.let { ProblemCard(it, Modifier.padding(horizontal = 16.dp), onOpenSettings = onSettings, onRetry = vm::retry) }
        if (!st.loading && st.rows.isEmpty()) {
            Column(Modifier.weight(1f).fillMaxWidth().padding(24.dp), verticalArrangement = Arrangement.Bottom) {
                Text("Your watchlist is empty. It is stored only on this phone.", style = MaterialTheme.typography.bodyLarge)
            }
        } else {
            LazyColumn(Modifier.weight(1f).testTag("watchlist")) {
                items(st.rows, key = { it.item.instrumentId }) { row -> WatchRowView(row, onOpen, vm::remove); HorizontalDivider() }
            }
        }
        // Primary action in the bottom half, within thumb reach.
        Button(onClick = onAdd, modifier = Modifier.fillMaxWidth().padding(16.dp).heightIn(min = 56.dp)) { Text("Add symbols") }
    }
}

@Composable
private fun WatchRowView(row: WatchRow, onOpen: (String) -> Unit, onRemove: (String) -> Unit) {
    val q = row.quote
    Column(
        Modifier.fillMaxWidth().clickable { onOpen(row.item.instrumentId) }.padding(horizontal = 16.dp, vertical = 12.dp)
            .testTag("row_${row.item.instrumentId}"),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(row.item.symbol, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                // QA-09: the MIC is always visible; only a long name is shortened with an ellipsis.
                Row {
                    Text(row.item.name, Modifier.weight(1f, fill = false), style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(watchMicSuffix(row.item), style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, softWrap = false,
                        modifier = Modifier.testTag("mic_${row.item.instrumentId}"))
                }
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(NumberFormat.price(q?.lastPrice), style = MaterialTheme.typography.headlineMedium,
                    modifier = Modifier.semantics { contentDescription = "Last price ${NumberFormat.price(q?.lastPrice)}" })
                ChangeText(NumberFormat.change(q?.change, q?.changePct), style = MaterialTheme.typography.bodyMedium)
            }
        }
        Spacer(Modifier.padding(2.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            FeedStatusBadge(row.badge)
            SessionBadge(q?.session)
            Text("Vol ${NumberFormat.volume(q?.dayVolume)}", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.weight(1f))
            TextButton(onClick = { onRemove(row.item.instrumentId) }, modifier = Modifier.heightIn(min = 48.dp)
                .semantics { contentDescription = "Remove ${row.item.symbol} from watchlist" }) { Text("Remove") }
        }
        Text(
            buildString {
                append(q?.lastTradeAt?.let { "Last trade ${TimeFormat.time(it)}" } ?: "No trade time")
                append(" · vs prev. close ${NumberFormat.price(q?.prevRegularClose)}")
                append(" · ").append(SourceText.line(row.badge, q))
            },
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        row.badge.outage?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
    }
}

/** " · XNYS" (the MIC of the instrument id when the stored item has none). */
fun watchMicSuffix(item: WatchItem): String {
    val mic = item.mic.ifBlank { item.instrumentId.substringBefore(':', "") }
    return if (mic.isBlank()) "" else if (item.name.isBlank()) mic else " · $mic"
}

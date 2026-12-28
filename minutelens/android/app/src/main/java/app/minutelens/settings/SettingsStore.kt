package app.minutelens.settings

import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import app.minutelens.data.WireJson
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer

enum class ThemeChoice { DARK, LIGHT, SYSTEM }
enum class TimeDisplay { EXCHANGE, DEVICE }

@Serializable
data class WatchItem(val instrumentId: String, val symbol: String, val name: String = "", val mic: String = "")

data class AppSettings(
    val backendUrl: String? = null,
    val demoMode: Boolean = true,
    val theme: ThemeChoice = ThemeChoice.DARK,
    val timeDisplay: TimeDisplay = TimeDisplay.EXCHANGE,
    val watchlistLive: List<WatchItem> = emptyList(),
    val watchlistDemo: List<WatchItem>? = null,
) {
    /** Demo and live watchlists are separate so demo symbols never leak into live requests and vice versa. */
    fun watchlist(demo: Boolean): List<WatchItem> = if (demo) watchlistDemo ?: DEFAULT_DEMO_WATCHLIST else watchlistLive

    companion object {
        val DEFAULT_DEMO_WATCHLIST = listOf(
            WatchItem("XNAS:TEST", "TEST", "Test Example Corp", "XNAS"),
            WatchItem("XNAS:NOVA", "NOVA", "Novagen Therapeutics", "XNAS"),
            WatchItem("XNYS:ACME", "ACME", "Acme Industrial Holdings", "XNYS"),
            WatchItem("ARCX:DMKT", "DMKT", "Demo Broad Market ETF", "ARCX"),
        )
    }
}

/** Local-only settings and watchlist (DataStore, excluded from backup). Nothing here is sent anywhere. */
class SettingsStore(private val store: DataStore<Preferences>) {
    private object K {
        val backend = stringPreferencesKey("backend_url")
        val demo = booleanPreferencesKey("demo_mode")
        val theme = stringPreferencesKey("theme")
        val time = stringPreferencesKey("time_display")
        val wlLive = stringPreferencesKey("watchlist_live")
        val wlDemo = stringPreferencesKey("watchlist_demo")
    }

    private val listSer = ListSerializer(WatchItem.serializer())

    val settings: Flow<AppSettings> = store.data.map { p ->
        AppSettings(
            backendUrl = p[K.backend],
            demoMode = p[K.demo] ?: true,
            theme = p[K.theme]?.let { runCatching { ThemeChoice.valueOf(it) }.getOrNull() } ?: ThemeChoice.DARK,
            timeDisplay = p[K.time]?.let { runCatching { TimeDisplay.valueOf(it) }.getOrNull() } ?: TimeDisplay.EXCHANGE,
            watchlistLive = p[K.wlLive]?.let { decode(it) } ?: emptyList(),
            watchlistDemo = p[K.wlDemo]?.let { decode(it) },
        )
    }

    suspend fun current(): AppSettings = settings.first()

    private fun decode(s: String): List<WatchItem> = runCatching { WireJson.decodeFromString(listSer, s) }.getOrDefault(emptyList())

    suspend fun setBackendUrl(url: String?) = store.edit { if (url == null) it.remove(K.backend) else it[K.backend] = url }
    suspend fun setDemoMode(on: Boolean) = store.edit { it[K.demo] = on }
    suspend fun setTheme(t: ThemeChoice) = store.edit { it[K.theme] = t.name }
    suspend fun setTimeDisplay(t: TimeDisplay) = store.edit { it[K.time] = t.name }

    suspend fun addToWatchlist(demo: Boolean, item: WatchItem) = updateWatchlist(demo) { list ->
        if (list.any { it.instrumentId == item.instrumentId }) list else list + item
    }

    suspend fun removeFromWatchlist(demo: Boolean, instrumentId: String) = updateWatchlist(demo) { list ->
        list.filterNot { it.instrumentId == instrumentId }
    }

    private suspend fun updateWatchlist(demo: Boolean, f: (List<WatchItem>) -> List<WatchItem>) {
        store.edit { p ->
            val cur = AppSettings(
                watchlistLive = p[K.wlLive]?.let { decode(it) } ?: emptyList(),
                watchlistDemo = p[K.wlDemo]?.let { decode(it) },
            ).watchlist(demo)
            val next = f(cur).take(200)
            p[if (demo) K.wlDemo else K.wlLive] = WireJson.encodeToString(listSer, next)
        }
    }

    /** Delete everything (watchlists, settings). */
    suspend fun clearAll() = store.edit { it.clear() }
}

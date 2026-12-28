package app.minutelens

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.preferencesDataStoreFile
import app.minutelens.data.DemoRepository
import app.minutelens.data.LiveRepository
import app.minutelens.data.MarketRepository
import app.minutelens.domain.TimeFormat
import app.minutelens.security.AndroidKeystoreKeyProvider
import app.minutelens.security.AuthManager
import app.minutelens.security.TokenStore
import app.minutelens.security.TokenVault
import app.minutelens.settings.AppSettings
import app.minutelens.settings.SettingsStore
import app.minutelens.settings.TimeDisplay
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import java.io.File
import java.time.ZoneId
import java.util.concurrent.TimeUnit

/** Manual dependency wiring. One instance per process. */
class AppContainer(
    private val context: Context,
    val settingsStore: SettingsStore = SettingsStore(DataStores.settings(context)),
    tokenStore: TokenStore? = null,
    http: OkHttpClient? = null,
) {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    /** Normal OkHttp: platform TLS and certificate checks, no custom TrustManager, no redirects (tokens stay put). */
    val http: OkHttpClient = http ?: OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .callTimeout(30, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    @Volatile private var backendUrl: String? = null

    val tokenStore: TokenStore = tokenStore ?: TokenVault(File(context.noBackupFilesDir, "tokens.bin"), AndroidKeystoreKeyProvider())
    val auth = AuthManager(this.http, this.tokenStore, { backendUrl })
    val live = LiveRepository(this.http, auth, { backendUrl })
    val demo = DemoRepository { context.assets.open("demo/demo.json").bufferedReader().use { it.readText() } }

    private val _settings = MutableStateFlow<AppSettings?>(null)
    /** Null until the local settings have been read once. */
    val settings: StateFlow<AppSettings?> = _settings.asStateFlow()

    private val _repo = MutableStateFlow<MarketRepository?>(null)
    /**
     * The active repository: exactly Demo or Live, chosen ONLY by the user's Demo-mode switch. A live failure
     * never switches this to Demo.
     */
    val repository: StateFlow<MarketRepository?> = _repo.asStateFlow()

    init {
        scope.launch {
            settingsStore.settings.collect { s ->
                backendUrl = s.backendUrl
                TimeFormat.displayZone = if (s.timeDisplay == TimeDisplay.EXCHANGE) TimeFormat.EXCHANGE_ZONE else ZoneId.systemDefault()
                _settings.value = s
                _repo.value = repositoryFor(s)
            }
        }
    }

    fun repositoryFor(s: AppSettings): MarketRepository = if (s.demoMode) demo else live

    /** "Delete all local data" (SR-18): sign out (best effort), delete tokens + key, settings, watchlists, caches. */
    suspend fun deleteAllLocalData(): Boolean {
        val revoked = auth.logout()
        settingsStore.clearAll()
        context.cacheDir.listFiles()?.forEach { it.deleteRecursively() }
        return revoked
    }
}

/** DataStore must be a process singleton per file. */
object DataStores {
    private val stores = HashMap<String, DataStore<Preferences>>()

    fun settings(context: Context): DataStore<Preferences> = synchronized(this) {
        val file = context.applicationContext.preferencesDataStoreFile("minutelens_settings")
        stores.getOrPut(file.absolutePath) { PreferenceDataStoreFactory.create(produceFile = { file }) }
    }
}

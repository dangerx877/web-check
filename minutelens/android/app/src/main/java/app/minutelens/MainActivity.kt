package app.minutelens

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelStore
import androidx.lifecycle.ViewModelStoreOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.LocalViewModelStoreOwner
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import app.minutelens.security.AuthState
import app.minutelens.ui.components.DemoBanner
import app.minutelens.ui.screens.CorrelationScreen
import app.minutelens.ui.screens.CorrelationViewModel
import app.minutelens.ui.screens.NewsScreen
import app.minutelens.ui.screens.NewsViewModel
import app.minutelens.ui.screens.PrivacyScreen
import app.minutelens.ui.screens.SearchScreen
import app.minutelens.ui.screens.SearchViewModel
import app.minutelens.ui.screens.SettingsScreen
import app.minutelens.ui.screens.SettingsViewModel
import app.minutelens.ui.screens.StoryScreen
import app.minutelens.ui.screens.StoryViewModel
import app.minutelens.ui.screens.SymbolScreen
import app.minutelens.ui.screens.SymbolViewModel
import app.minutelens.ui.screens.WatchlistScreen
import app.minutelens.ui.screens.WatchlistViewModel
import app.minutelens.ui.theme.MinuteLensTheme
import java.time.Instant

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // The app never acts on incoming intent extras (SR-22).
        val container = (application as MinuteLensApp).container
        setContent { MinuteLensRoot(container) }
    }
}

/** SR-38: shown after a refresh whose response was lost could not be confirmed within the server's 30 s grace. */
const val RE_ENROLL_BANNER_TEXT = "Connection lost while renewing the session — enroll again to see live data."

private data class Tab(val route: String, val label: String, val icon: Int)

private val TABS = listOf(
    Tab("watchlist", "Watchlist", R.drawable.ic_nav_watchlist),
    Tab("search", "Search", R.drawable.ic_nav_search),
    Tab("news", "News", R.drawable.ic_nav_news),
    Tab("correlation", "Correlation", R.drawable.ic_nav_correlation),
    Tab("settings", "Settings", R.drawable.ic_nav_settings),
)

@Composable
fun MinuteLensRoot(c: AppContainer) {
    val settings by c.settings.collectAsStateWithLifecycle()
    val repo by c.repository.collectAsStateWithLifecycle()
    val auth by c.auth.state.collectAsStateWithLifecycle()
    val s = settings
    MinuteLensTheme(s?.theme ?: app.minutelens.settings.ThemeChoice.DARK) {
        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            val r = repo
            if (s == null || r == null) return@Surface   // first local read (milliseconds)
            // QA-02: everything below is owned by the current data mode. The Demo/Live switch replaces the navigation
            // graph, its back stack and every screen's ViewModel (the old ones are cleared), so no state loaded from
            // one repository can ever be shown while the other is active.
            val modeStores: DataModeStores = viewModel()
            var lastTab by rememberSaveable { mutableStateOf("watchlist") }
            key(r.isDemo) {
                val owner = remember { modeStores.ownerFor(r.isDemo) }
                CompositionLocalProvider(LocalViewModelStoreOwner provides owner) {
                    ModeScopedApp(c, r, auth, lastTab, onTab = { lastTab = it })
                }
            }
        }
    }
}

/**
 * Holds the [ViewModelStore] of the current data mode in the activity's store, so it survives rotation, and clears
 * the previous mode's store (every screen ViewModel and the NavController's back-stack ViewModels) when the mode flips.
 */
class DataModeStores : ViewModel() {
    private var mode: Boolean? = null
    private var owner: ViewModelStoreOwner? = null

    /** Store owner for [demo]; switching mode clears everything owned by the previous one. */
    fun ownerFor(demo: Boolean): ViewModelStoreOwner {
        owner?.takeIf { mode == demo }?.let { return it }
        owner?.viewModelStore?.clear()
        val store = ViewModelStore()
        return object : ViewModelStoreOwner { override val viewModelStore = store }.also { owner = it; mode = demo }
    }

    override fun onCleared() { owner?.viewModelStore?.clear(); owner = null }
}

@Composable
private fun ModeScopedApp(c: AppContainer, repo: app.minutelens.data.MarketRepository, auth: AuthState, lastTab: String, onTab: (String) -> Unit) {
    val nav = rememberNavController()
    val entry by nav.currentBackStackEntryAsState()
    val route = entry?.destination?.route
    val isTab = TABS.any { it.route == route }
    // After a mode switch the graph starts fresh: return to the tab the user was on (e.g. Settings), not to
    // the screen they had open before.
    var tabRestored by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (!tabRestored) {
            tabRestored = true
            if (lastTab != "watchlist" && TABS.any { it.route == lastTab }) nav.navigateTab(lastTab)
        }
    }
    LaunchedEffect(route) { if (isTab && route != null) onTab(route) }
    Scaffold(
        topBar = {
            Column(Modifier.windowInsetsPadding(WindowInsets.statusBars)) {
                if (repo.isDemo) DemoBanner()
                if (!repo.isDemo && (auth == AuthState.Expired || auth == AuthState.ReEnrollRequired)) SessionExpiredBanner(auth) { nav.navigateTab("settings") }
                if (!isTab) Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(onClick = { nav.popBackStack() }, modifier = Modifier.heightIn(min = 48.dp).testTag("back")) { Text("← Back") }
                }
            }
        },
        bottomBar = {
            NavigationBar {
                TABS.forEach { t ->
                    NavigationBarItem(
                        selected = route == t.route,
                        onClick = { nav.navigateTab(t.route) },
                        icon = { Icon(painterResource(t.icon), contentDescription = null) },
                        label = { Text(t.label, maxLines = 1) },
                        modifier = Modifier.testTag("tab_${t.route}"),
                    )
                }
            }
        },
    ) { pad ->
        NavHost(nav, startDestination = "watchlist", modifier = Modifier.padding(pad)) {
            composable("watchlist") {
                WatchlistScreen(viewModel { WatchlistViewModel(c) }, onOpen = { nav.openSymbol(it, null) },
                    onAdd = { nav.navigateTab("search") }, onSettings = { nav.navigateTab("settings") })
            }
            composable("search") {
                SearchScreen(viewModel { SearchViewModel(c) }, onOpenSymbol = { nav.openSymbol(it, null) },
                    onOpenStory = { nav.openStory(it) }, onSettings = { nav.navigateTab("settings") })
            }
            composable("news") {
                NewsScreen(viewModel { NewsViewModel(c) }, onOpenStory = { nav.openStory(it) }, onSettings = { nav.navigateTab("settings") })
            }
            composable("correlation") { CorrelationScreen(viewModel { CorrelationViewModel(c) }, onSettings = { nav.navigateTab("settings") }) }
            composable("settings") { SettingsScreen(viewModel { SettingsViewModel(c) }, onPrivacy = { nav.navigate("privacy") }) }
            composable("privacy") { PrivacyScreen() }
            composable(
                "symbol/{id}?at={at}",
                arguments = listOf(navArgument("id") { type = NavType.StringType }, navArgument("at") { type = NavType.LongType; defaultValue = -1L }),
            ) { e ->
                val id = e.arguments?.getString("id").orEmpty()
                val at = e.arguments?.getLong("at")?.takeIf { it >= 0 }?.let { Instant.ofEpochSecond(it) }
                SymbolScreen(viewModel(key = "symbol_$id$at") { SymbolViewModel(c, id, at) },
                    onOpenStory = { nav.openStory(it) }, onSettings = { nav.navigateTab("settings") })
            }
            composable("story/{id}", arguments = listOf(navArgument("id") { type = NavType.StringType })) { e ->
                val id = e.arguments?.getString("id").orEmpty()
                StoryScreen(viewModel(key = "story_$id") { StoryViewModel(c, id) },
                    onJumpToMinute = { sym, t -> nav.openSymbol(sym, t) }, onSettings = { nav.navigateTab("settings") })
            }
        }
    }
}

@Composable
private fun SessionExpiredBanner(auth: AuthState, onSettings: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp).testTag("session_expired"), verticalAlignment = Alignment.CenterVertically) {
        Text(if (auth == AuthState.ReEnrollRequired) RE_ENROLL_BANNER_TEXT else "Session expired — enroll again to see live data.",
            Modifier.weight(1f), color = MaterialTheme.colorScheme.error)
        TextButton(onClick = onSettings, modifier = Modifier.heightIn(min = 48.dp)) { Text("Settings") }
    }
}

private fun NavHostController.navigateTab(route: String) = navigate(route) {
    popUpTo(graph.findStartDestination().id) { saveState = true }
    launchSingleTop = true
    restoreState = true
}

private fun NavHostController.openSymbol(id: String, at: Instant?) =
    navigate("symbol/${Uri.encode(id)}" + (at?.let { "?at=${it.epochSecond}" } ?: ""))

private fun NavHostController.openStory(id: String) = navigate("story/${Uri.encode(id)}")

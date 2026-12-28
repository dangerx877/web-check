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
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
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
            if (s == null || repo == null) return@Surface   // first local read (milliseconds)
            val nav = rememberNavController()
            val entry by nav.currentBackStackEntryAsState()
            val route = entry?.destination?.route
            val isTab = TABS.any { it.route == route }
            Scaffold(
                topBar = {
                    Column(Modifier.windowInsetsPadding(WindowInsets.statusBars)) {
                        if (repo?.isDemo == true) DemoBanner()
                        if (repo?.isDemo == false && auth == AuthState.Expired) SessionExpiredBanner { nav.navigate("settings") }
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
    }
}

@Composable
private fun SessionExpiredBanner(onSettings: () -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp).testTag("session_expired"), verticalAlignment = Alignment.CenterVertically) {
        Text("Session expired — enroll again to see live data.", Modifier.weight(1f), color = MaterialTheme.colorScheme.error)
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

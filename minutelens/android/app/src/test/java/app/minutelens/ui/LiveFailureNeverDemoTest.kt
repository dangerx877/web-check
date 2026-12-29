package app.minutelens.ui

import android.app.Application
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.minutelens.AppContainer
import app.minutelens.MainActivity
import app.minutelens.MinuteLensApp
import app.minutelens.data.LiveRepository
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.data.TokenResponse
import app.minutelens.domain.BadgeKind
import app.minutelens.security.InMemoryTokenStore
import app.minutelens.settings.WatchItem
import app.minutelens.ui.screens.SymbolViewModel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.rules.TestRule
import org.junit.runner.Description
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import org.robolectric.annotation.Config
import java.io.IOException
import java.time.Instant

/**
 * QA-02 / SR-26: an enrolled phone whose backend cannot be reached. Every live request fails with an I/O error. After
 * Demo mode was used and switched off, no screen may show demo data; each shows Offline instead.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = MinuteLensApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
class LiveFailureNeverDemoTest {
    private val failingHttp = OkHttpClient.Builder()
        .addInterceptor(Interceptor { throw IOException("network down (test)") })
        .build()

    private val factory = object : TestRule {
        override fun apply(base: Statement, description: Description) = object : Statement() {
            override fun evaluate() {
                MinuteLensApp.containerFactory = { app: Application ->
                    val far = Instant.now().plusSeconds(3600)
                    AppContainer(app, tokenStore = InMemoryTokenStore(TokenResponse("A1", far, "R1", far, "dev-test")), http = failingHttp)
                }
                try { base.evaluate() } finally { MinuteLensApp.containerFactory = null }
            }
        }
    }

    private val rule = createAndroidComposeRule<MainActivity>()
    @get:Rule val chain: RuleChain = RuleChain.outerRule(factory).around(rule)

    private val container get() = (rule.activity.application as MinuteLensApp).container

    @Before fun fresh() {
        runBlocking {
            container.settingsStore.clearAll()
            container.settingsStore.setBackendUrl("https://minutelens.example.net")
            container.settingsStore.addToWatchlist(false, WatchItem("XNAS:TEST", "TEST", "", "XNAS"))
        }
        rule.waitForIdle()
    }

    private fun waitTag(tag: String, timeout: Long = 10_000) =
        rule.waitUntil(timeout) { rule.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

    private fun waitText(text: String, timeout: Long = 10_000) =
        rule.waitUntil(timeout) { rule.onAllNodes(hasText(text, substring = true), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

    private fun texts(): List<String> = rule.onAllNodes(isRoot(), useUnmergedTree = true).fetchSemanticsNodes().flatMap { root ->
        val out = ArrayList<String>()
        fun walk(n: SemanticsNode) {
            n.config.getOrNull(SemanticsProperties.Text)?.forEach { out += it.text }
            n.config.getOrNull(SemanticsProperties.EditableText)?.let { out += it.text }
            n.config.getOrNull(SemanticsProperties.ContentDescription)?.let { out += it }
            n.children.forEach { walk(it) }
        }
        walk(root); out
    }

    /** No demo price, source, banner, sample name or demo story anywhere on screen. */
    private fun assertNoDemo(where: String) {
        val t = texts()
        val bad = t.filter { s ->
            s.contains("demo", ignoreCase = true) || s.contains("$100.52") || s.contains("Synthetic") ||
                s.contains("Test Example Corp") || s.contains("Novagen") || s.contains("Acme Industrial")
        }
        assertTrue("$where shows demo data: $bad", bad.isEmpty())
    }

    private fun turnDemoOffInSettings() {
        rule.onNodeWithTag("tab_settings").performClick()
        waitTag("demo_switch")
        rule.onNodeWithTag("demo_switch").performClick()
        rule.waitUntil(5_000) { container.repository.value is LiveRepository }
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("demo_banner").fetchSemanticsNodes().isEmpty() }
    }

    /** Demo ON → open a symbol → Demo OFF while the live backend is failing → Offline, with no demo price or source. */
    @Test fun demoOnOpenSymbolDemoOffWithFailingLiveShowsOfflineOnly() {
        waitTag("row_XNAS:TEST")
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("price_chart"); waitText("$100.52"); waitText("Source Bundled demo")
        turnDemoOffInSettings()
        rule.onNodeWithTag("tab_watchlist").performClick()
        waitText("Offline — cannot reach your MinuteLens backend")
        assertNoDemo("Watchlist")
        // Re-open the same symbol in live mode: Offline, no price, no demo source.
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("symbol_screen")
        waitText("Offline — cannot reach your MinuteLens backend")
        waitTag("feed_badge")
        assertTrue(texts().any { it.startsWith("Feed status Offline") })
        assertNoDemo("Symbol")
        assertTrue(rule.onAllNodesWithTag("price_chart").fetchSemanticsNodes().isEmpty())
    }

    /** A live failure never yields demo data, on every screen. */
    @Test fun liveFailureNeverShowsDemoDataOnAnyScreen() {
        turnDemoOffInSettings()
        rule.onNodeWithTag("tab_watchlist").performClick()
        waitText("Offline — cannot reach"); assertNoDemo("Watchlist")
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("symbol_screen"); waitText("Offline — cannot reach"); assertNoDemo("Symbol")
        rule.onNodeWithTag("tab_search").performClick()
        waitTag("search_field")
        rule.onNodeWithTag("search_field").performTextInput("Novagen")
        waitTag("problem_card"); waitText("Offline — cannot reach")
        // The typed query itself is the only "Novagen" allowed on screen.
        val t = texts().filter { it.contains("demo", true) || it.contains("Novagen Therapeutics") || it.contains("$") }
        assertTrue("Search: $t", t.isEmpty())
        rule.onNodeWithTag("tab_news").performClick()
        waitTag("news_list"); waitText("Offline — cannot reach"); assertNoDemo("News")
        rule.onNodeWithTag("tab_correlation").performClick()
        waitTag("compute")
        rule.onNodeWithTag("compute").performClick()
        waitText("Offline — cannot reach"); assertNoDemo("Correlation")
        assertTrue(rule.onAllNodesWithTag("horizon_1").fetchSemanticsNodes().isEmpty())
    }

    /** The view model itself: demo data loaded first is replaced, not kept, when the live load fails. */
    @Test fun symbolViewModelDropsDemoDataWhenTheLiveLoadFails() {
        rule.waitUntil(5_000) { container.settings.value?.backendUrl != null }
        val vm = SymbolViewModel(container, "XNAS:TEST", null)
        runBlocking { vm.load(container.demo) }
        val demo = vm.state.value
        assertNotNull(demo.quote); assertTrue(demo.bars.isNotEmpty()); assertTrue(demo.isDemo)
        runBlocking { vm.load(container.live) }
        val live = vm.state.value
        assertEquals(false, live.isDemo)
        assertNull(live.quote); assertNull(live.instrument); assertNull(live.feed)
        assertTrue(live.bars.isEmpty()); assertTrue(live.stories.isEmpty())
        assertTrue(live.problem is Problem.Offline)
        assertEquals(BadgeKind.OFFLINE, live.badge!!.kind)
        assertTrue(runBlocking { container.live.quotes(listOf("XNAS:TEST")) } is Outcome.Failed)
    }
}

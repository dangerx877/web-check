package app.minutelens.ui

import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.minutelens.MainActivity
import app.minutelens.MinuteLensApp
import app.minutelens.data.LiveRepository
import app.minutelens.data.Outcome
import app.minutelens.data.Problem
import app.minutelens.ui.components.DEMO_BANNER_TEXT
import app.minutelens.ui.screens.NO_NEWS_TEXT
import app.minutelens.ui.screens.NOT_CAUSAL_TEXT
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config

/** Robolectric Compose tests of the main flows, running the real app in Demo mode (first-launch default). */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
@Config(sdk = [35], application = MinuteLensApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
class AppFlowsTest {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()

    private val container get() = (rule.activity.application as MinuteLensApp).container

    @Before fun freshSettings() {
        runBlocking { container.settingsStore.clearAll() }
        rule.waitForIdle()
    }

    private fun waitTag(tag: String, timeout: Long = 10_000) =
        rule.waitUntil(timeout) { rule.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

    private fun waitText(text: String, timeout: Long = 10_000) =
        rule.waitUntil(timeout) { rule.onAllNodes(hasText(text, substring = true), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

    @Test fun firstLaunchIsDemoWithPersistentBanner() {
        waitTag("demo_banner")
        rule.onNodeWithText(DEMO_BANNER_TEXT).assertIsDisplayed()
        waitTag("row_XNAS:TEST")
        rule.onAllNodesWithTag("feed_badge", useUnmergedTree = true).fetchSemanticsNodes().let { assertTrue(it.isNotEmpty()) }
        // Banner stays on other screens too.
        rule.onNodeWithTag("tab_news").performClick(); waitTag("demo_banner")
        rule.onNodeWithTag("tab_settings").performClick(); waitTag("demo_banner")
    }

    @Test fun watchlistRemoveAndAddPersist() {
        waitTag("row_XNAS:TEST")
        rule.onNode(androidx.compose.ui.test.hasContentDescription("Remove TEST from watchlist")).performClick()
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("row_XNAS:TEST").fetchSemanticsNodes().isEmpty() }
        // Add VOLT through search.
        rule.onNodeWithTag("tab_search").performClick()
        rule.onNodeWithTag("search_field").performTextInput("Voltaic")
        waitTag("add_XNAS:VOLT")
        rule.onNodeWithTag("add_XNAS:VOLT").performClick()
        waitTag("remove_XNAS:VOLT")
        val saved = runBlocking { container.settingsStore.settings.first().watchlist(true).map { it.instrumentId } }
        assertFalse("XNAS:TEST" in saved); assertTrue("XNAS:VOLT" in saved)
        // Survives activity recreation (process-level persistence is in DataStore).
        rule.activityRule.scenario.recreate()
        rule.onNodeWithTag("tab_watchlist").performClick()
        waitTag("row_XNAS:VOLT")
        assertTrue(rule.onAllNodesWithTag("row_XNAS:TEST").fetchSemanticsNodes().isEmpty())
    }

    @Test fun searchSplitsInstrumentsAndNews() {
        rule.onNodeWithTag("tab_search").performClick()
        rule.onNodeWithTag("search_field").performTextInput("Novagen")
        waitTag("remove_XNAS:NOVA")   // NOVA is in the default demo watchlist → shown as "Added ✓"
        rule.onNodeWithText("Instruments (1)").assertIsDisplayed()
        waitText("News (")
        rule.onNodeWithTag("search_results").performScrollToNode(hasTestTag("story_demo-nova-1"))
    }

    @Test fun searchWithNoResultsShowsEmptyState() {
        rule.onNodeWithTag("tab_search").performClick()
        rule.onNodeWithTag("search_field").performTextInput("zzqqxx")
        waitTag("no_news")
        rule.onNodeWithText(NO_NEWS_TEXT).assertIsDisplayed()
    }

    @Test fun symbolDetailHasListAlternativeAndHalts() {
        waitTag("row_XNAS:TEST")
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("price_chart")
        waitText("Halts: not reported by this feed")
        rule.onNodeWithTag("mode_list").performClick()
        waitTag("bar_table_header")
        // 10:03 ET bar of the acceptance example is present as a row (newest first, so scroll to it).
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("barrow_1773064980"))
        rule.onNodeWithTag("barrow_1773064980").performClick()
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("nearby"))
        waitText("Headlines near 10:03–10:04 EDT")
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("nearby_demo-test-1"))
    }

    @Test fun storyDetailReferenceToggle() {
        rule.onNodeWithTag("tab_search").performClick()
        rule.onNodeWithTag("search_field").performTextInput("product line")
        waitTag("story_demo-test-1")
        rule.onNodeWithTag("story_demo-test-1").performClick()
        waitTag("story_screen")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("mixed_candle"))
        waitText("Candle 10:03–10:04 EDT")
        waitText("▲ +2.00%")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("baseline"))
        rule.onNodeWithText("Baseline: close at 10:04 EDT", substring = true).assertIsDisplayed()
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("ref_receipt"))
        rule.onNodeWithTag("ref_receipt").performClick()
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("baseline"))
        waitText("Baseline: close at 10:06 EDT")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("mixed_candle"))
        waitText("Candle 10:05–10:06 EDT")
    }

    @Test fun newsShowsOutagesSeparatelyAndEmptyFilterState() {
        rule.onNodeWithTag("tab_news").performClick()
        waitTag("outage")
        rule.onNodeWithText("Source demo-b unavailable since", substring = true).assertIsDisplayed()
        // World events with relevance ≥ 0.8: none in the demo → explicit empty state.
        rule.onNodeWithText("World event").performClick()
        rule.onNodeWithText("Relevance ≥ 0.8").performClick()
        waitTag("no_news")
        rule.onNodeWithText(NO_NEWS_TEXT).assertIsDisplayed()
    }

    @Test fun correlationShowsNotCausalAndSuppression() {
        rule.onNodeWithTag("tab_correlation").performClick()
        waitTag("not_causal")
        rule.onNodeWithText(NOT_CAUSAL_TEXT, substring = true).assertIsDisplayed()
        rule.onNodeWithTag("compute").performClick()
        waitTag("horizon_1", 15_000)
        waitText("Score suppressed")   // TEST has too few news minutes
        // QA-09: singular for one.
        assertTrue(rule.onAllNodes(hasText("1 news-bearing minutes", substring = true)).fetchSemanticsNodes()
            .none { n -> n.config.getOrNull(androidx.compose.ui.semantics.SemanticsProperties.Text).orEmpty().any { Regex("(?<![0-9])1 news-bearing minutes").containsMatchIn(it.text) } })
        rule.onAllNodes(hasText("buy", substring = true, ignoreCase = true)).fetchSemanticsNodes().let { assertTrue(it.isEmpty()) }
    }

    @Test fun liveModeWithoutBackendIsOfflineNeverDemo() {
        runBlocking { container.settingsStore.setDemoMode(false) }
        waitTag("problem_card")
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("demo_banner").fetchSemanticsNodes().isEmpty() }
        rule.onNodeWithText("Not connected to a backend").assertIsDisplayed()
        val repo = container.repository.value!!
        assertTrue(repo is LiveRepository); assertFalse(repo.isDemo)
        val r = runBlocking { repo.quotes(listOf("XNAS:TEST")) }
        assertEquals(Outcome.Failed(Problem.NotEnrolled), r)
        // The demo symbols' synthetic prices are not on screen.
        assertTrue(rule.onAllNodes(hasText("$100.52")).fetchSemanticsNodes().isEmpty())
    }

    @Test fun settingsHasPrivacyScreenAndDeleteAll() {
        rule.onNodeWithTag("tab_settings").performClick()
        waitTag("settings_screen")
        rule.onNodeWithTag("settings_screen").performScrollToNode(hasTestTag("privacy"))
        rule.onNodeWithTag("privacy").performClick()
        waitTag("privacy_screen")
        waitText("Search queries and per-device symbol history")
        rule.onNodeWithTag("back").performClick()
        rule.onNodeWithTag("settings_screen").performScrollToNode(hasTestTag("delete_all"))
        rule.onNodeWithTag("delete_all").performClick()
        rule.onNodeWithTag("confirm_delete").performClick()
        waitText("All local data deleted")
    }

    @Test fun enrollRejectsNonHttpsBeforeSendingAnything() {
        rule.onNodeWithTag("tab_settings").performClick()
        waitTag("backend_url")
        rule.onNodeWithTag("backend_url").performTextInput("http://example.com")
        rule.onNodeWithTag("enroll_code").performTextInput("ABCD-EFGH-JKMN-PQRS")
        rule.onNodeWithTag("enroll").performClick()
        waitText("Backend URL must be https://host")
    }

    private fun textsOnScreen(): List<String> = rule.onAllNodes(androidx.compose.ui.test.isRoot(), useUnmergedTree = true).fetchSemanticsNodes().flatMap { root ->
        val out = ArrayList<String>()
        fun walk(n: androidx.compose.ui.semantics.SemanticsNode) {
            n.config.getOrNull(androidx.compose.ui.semantics.SemanticsProperties.Text)?.forEach { out += it.text }
            n.config.getOrNull(androidx.compose.ui.semantics.SemanticsProperties.ContentDescription)?.let { out += it }
            n.children.forEach { walk(it) }
        }
        walk(root); out
    }

    private fun assertNoDemoData(where: String) {
        val texts = textsOnScreen()
        listOf("$100.52", "Source demo", "Bundled demo", "Synthetic sample data", "DEMO", "Test Example Corp", "Nasdaq (demo)").forEach { bad ->
            assertTrue("$where shows '$bad': ${texts.filter { it.contains(bad) }}", texts.none { it.contains(bad) })
        }
        assertTrue(rule.onAllNodesWithTag("demo_banner", useUnmergedTree = true).fetchSemanticsNodes().isEmpty())
    }

    /**
     * QA-02 (the QA repro, UI only): Demo ON → open TEST → Settings → Demo OFF → Watchlist. The Demo/Live switch tears
     * down every screen, so nothing loaded from the demo repository is shown; live (not enrolled) says so instead.
     */
    @Test fun demoOffAfterOpeningSymbolLeavesNoDemoDataAnywhere() {
        waitTag("row_XNAS:TEST")
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("price_chart"); waitText("$100.52")
        rule.onNodeWithTag("tab_settings").performClick()
        waitTag("demo_switch")
        rule.onNodeWithTag("demo_switch").performClick()
        rule.waitUntil(5_000) { container.repository.value is LiveRepository }
        rule.waitUntil(5_000) { rule.onAllNodesWithTag("demo_banner").fetchSemanticsNodes().isEmpty() }
        // The user stays on Settings (a fresh one) after the switch.
        waitTag("settings_screen")
        assertNoDemoData("Settings after Demo off")
        rule.onNodeWithTag("tab_watchlist").performClick()
        rule.waitForIdle()
        waitTag("problem_card")
        assertTrue("old symbol screen is gone", rule.onAllNodesWithTag("symbol_screen").fetchSemanticsNodes().isEmpty())
        rule.onNodeWithText("Not connected to a backend").assertIsDisplayed()
        assertNoDemoData("Watchlist after Demo off")
        // Back does not lead to the demo symbol either.
        rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
        rule.waitForIdle()
        if (!rule.activity.isFinishing) assertNoDemoData("after Back")
    }

    /** QA-06: the app (debug variant included) exports nothing but the launcher activity. */
    @Test fun onlyTheLauncherIsExported() {
        val pm = rule.activity.packageManager
        @Suppress("DEPRECATION")
        val info = pm.getPackageInfo(rule.activity.packageName,
            android.content.pm.PackageManager.GET_ACTIVITIES or android.content.pm.PackageManager.GET_RECEIVERS or
                android.content.pm.PackageManager.GET_SERVICES or android.content.pm.PackageManager.GET_PROVIDERS)
        val exported = (info.activities.orEmpty().filter { it.exported }.map { it.name } +
            info.receivers.orEmpty().filter { it.exported }.map { it.name } +
            info.services.orEmpty().filter { it.exported }.map { it.name } +
            info.providers.orEmpty().filter { it.exported }.map { it.name })
        assertEquals(listOf("app.minutelens.MainActivity"), exported)
    }

    /** QA-09: the ACME row keeps its MIC next to the long name. */
    @Test fun watchlistRowsShowTheMic() {
        waitTag("mic_XNYS:ACME")
        rule.onNodeWithTag("mic_XNYS:ACME", useUnmergedTree = true).assertIsDisplayed()
        rule.onNodeWithTag("mic_XNYS:ACME", useUnmergedTree = true).assert(hasText(" · XNYS"))
        val n = rule.onNodeWithTag("mic_XNYS:ACME", useUnmergedTree = true).fetchSemanticsNode()
        assertTrue(n.size.width > 0 && n.boundsInRoot.right <= rule.onAllNodes(androidx.compose.ui.test.isRoot()).fetchSemanticsNodes().first().size.width)
    }
}

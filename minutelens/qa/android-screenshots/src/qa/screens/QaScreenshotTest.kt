package qa.screens

import android.graphics.Bitmap
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextClearance
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.minutelens.MainActivity
import app.minutelens.MinuteLensApp
import app.minutelens.settings.ThemeChoice
import kotlinx.coroutines.runBlocking
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import java.io.File

/**
 * release-qa: renders the real app (Demo mode, bundled demo data) with Robolectric NATIVE graphics and writes PNGs to
 * qa/screenshots. Also writes a per-screen accessibility probe (touch targets < 48 dp, unlabeled clickables, icons
 * without contentDescription) to qa/screenshots/a11y-report.txt. Not part of the product test suite.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], application = MinuteLensApp::class, qualifiers = "w412dp-h915dp-xhdpi")
class QaScreenshotTest {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()
    private val container get() = (rule.activity.application as MinuteLensApp).container
    private val out = File(System.getProperty("qa.screenshots") ?: "build/qa-screenshots").apply { mkdirs() }
    private val a11y = File(out, "a11y-report.txt")

    @Before fun fresh() {
        runBlocking { container.settingsStore.clearAll() }
        rule.waitForIdle()
    }

    private fun waitTag(tag: String, timeout: Long = 15_000) =
        rule.waitUntil(timeout) { rule.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
    private fun waitText(t: String, timeout: Long = 15_000) =
        rule.waitUntil(timeout) { rule.onAllNodes(hasText(t, substring = true), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

    /** Select a bottom tab and pop its restored back stack until [rootTag] is shown. */
    private fun goTab(tab: String, rootTag: String) {
        rule.onNodeWithTag("tab_$tab").performClick()
        repeat(4) {
            rule.waitForIdle()
            if (rule.onAllNodesWithTag(rootTag, useUnmergedTree = true).fetchSemanticsNodes().isEmpty())
                rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
        }
        waitTag(rootTag)
    }

    private fun shot(name: String) {
        rule.waitForIdle()
        Thread.sleep(300); rule.mainClock.advanceTimeBy(500); rule.waitForIdle()
        val bmp = rule.onRoot().captureToImage().asAndroidBitmap()
        File(out, "$name.png").outputStream().use { bmp.compress(Bitmap.CompressFormat.PNG, 100, it) }
        probe(name)
    }

    /** Touch-target / label probe over the merged semantics tree of what is currently composed. */
    private fun probe(screen: String) {
        val density = rule.activity.resources.displayMetrics.density
        val nodes = rule.onAllNodes(androidx.compose.ui.test.isRoot()).fetchSemanticsNodes()
        val lines = mutableListOf<String>()
        var clickables = 0
        fun walk(n: SemanticsNode) {
            val cfg = n.config
            val click = cfg.getOrNull(SemanticsActions.OnClick) != null
            val label = (cfg.getOrNull(SemanticsProperties.ContentDescription)?.joinToString() ?: "") +
                (cfg.getOrNull(SemanticsProperties.Text)?.joinToString { it.text } ?: "")
            val tag = cfg.getOrNull(SemanticsProperties.TestTag) ?: ""
            val disabled = cfg.contains(SemanticsProperties.Disabled)
            val w = n.size.width / density; val h = n.size.height / density
            val inView = n.boundsInRoot.bottom > 0 && n.boundsInRoot.top < rule.onRoot().fetchSemanticsNode().size.height
            if (click && !disabled && inView) {
                clickables++
                if (w < 47.5f || h < 47.5f) lines += "  SMALL TARGET %.0fx%.0f dp tag='%s' label='%s'".format(w, h, tag, label.take(60))
                if (label.isBlank()) lines += "  UNLABELED CLICKABLE tag='$tag' %.0fx%.0f dp".format(w, h)
            }
            n.children.forEach { walk(it) }
        }
        nodes.forEach { walk(it) }
        a11y.appendText("[$screen] clickables in viewport=$clickables issues=${lines.size}\n" + lines.joinToString("\n") + (if (lines.isEmpty()) "" else "\n"))
    }

    @Test fun allScreens() {
        a11y.writeText("release-qa accessibility probe (Robolectric, 412x915 dp, merged semantics, enabled clickables in viewport)\n")
        // 1. Watchlist (dark, demo)
        waitTag("demo_banner"); waitTag("row_XNAS:TEST")
        shot("01-watchlist-dark")

        // 2. Symbol detail chart (acceptance instrument TEST)
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("price_chart"); waitText("Halts")
        shot("02-symbol-chart-dark")
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("price_chart"))
        shot("02b-symbol-chart-scrolled-dark")

        // 3. Symbol detail list view
        rule.onNodeWithTag("mode_list").performScrollTo().performClick()
        waitTag("bar_table_header")
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("bar_table_header"))
        shot("03-symbol-list-dark")
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("barrow_1773064980"))
        rule.onNodeWithTag("barrow_1773064980").performClick()
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("nearby"))
        waitText("Headlines near 10:03")
        shot("03b-symbol-list-nearby-headlines-dark")

        // 4. News
        rule.onNodeWithTag("tab_news").performClick()
        waitTag("news_list")
        shot("04-news-dark")
        rule.onNodeWithTag("tab_news").performClick()

        // 5. Story detail: acceptance story, publication then receipt
        rule.onNodeWithTag("tab_search").performClick()
        rule.onNodeWithTag("search_field").performTextInput("product line")
        waitTag("story_demo-test-1")
        shot("05-search-results-dark")
        rule.onNodeWithTag("story_demo-test-1").performClick()
        waitTag("story_screen")
        shot("06-story-top-dark")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("ref_publication"))
        shot("06b-story-reference-switch-dark")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("mixed_candle"))
        waitText("Candle 10:03–10:04")
        shot("07-story-publication-mixed-dark")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("R60"))
        shot("07b-story-publication-returns-dark")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("ref_receipt"))
        rule.onNodeWithTag("ref_receipt").performClick()
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("mixed_candle"))
        waitText("Candle 10:05–10:06")
        shot("08-story-receipt-mixed-dark")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("baseline"))
        waitText("Baseline: close at 10:06")
        shot("08b-story-receipt-baseline-dark")

        // 6. Correlation (NOVA has a real r; then TEST suppressed)
        rule.onNodeWithTag("tab_correlation").performClick()
        waitTag("correlation_screen")
        rule.onNodeWithText("NOVA").performClick()
        rule.onNodeWithTag("compute").performClick()
        waitTag("horizon_1", 30_000)
        shot("09-correlation-nova-dark")
        rule.onNodeWithTag("correlation_screen").performScrollToNode(hasTestTag("limitations"))
        shot("09b-correlation-limitations-dark")
        rule.onNodeWithText("TEST").performClick()
        rule.onNodeWithTag("compute").performClick()
        rule.waitUntil(30_000) { rule.onAllNodes(hasText("suppressed", substring = true, ignoreCase = true), useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }
        rule.onNodeWithTag("correlation_screen").performScrollToNode(hasTestTag("horizon_1"))
        shot("10-correlation-test-suppressed-dark")

        // 7. Settings + What the server keeps
        rule.onNodeWithTag("tab_settings").performClick()
        waitTag("settings_screen")
        shot("11-settings-dark")
        rule.onNodeWithTag("privacy").performScrollTo()
        shot("11b-settings-lower-dark")
        rule.onNodeWithTag("privacy").performClick()
        waitTag("privacy_screen")
        shot("12-what-the-server-keeps-dark")

        // 8. Search empty state ("No matching news in covered sources")
        rule.onNodeWithTag("tab_search").performClick()
        repeat(3) {   // the Search tab restores its back stack (story detail); go back to the search root
            rule.waitForIdle()
            if (rule.onAllNodesWithTag("search_field").fetchSemanticsNodes().isEmpty())
                rule.runOnUiThread { rule.activity.onBackPressedDispatcher.onBackPressed() }
        }
        waitTag("search_field")
        rule.onNodeWithTag("search_field").performTextClearance()
        rule.onNodeWithTag("search_field").performTextInput("zzqqxx")
        waitTag("no_news")
        shot("13-search-empty-state-dark")

        // 9. Light theme
        runBlocking { container.settingsStore.setTheme(ThemeChoice.LIGHT) }
        goTab("watchlist", "row_XNAS:TEST")
        shot("14-watchlist-light")
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("price_chart")
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("price_chart"))
        shot("15-symbol-chart-light")

        // 10. Live mode, no backend configured: must say "Not connected", no demo prices
        runBlocking { container.settingsStore.setTheme(ThemeChoice.DARK); container.settingsStore.setDemoMode(false) }
        rule.waitForIdle(); Thread.sleep(500); rule.waitForIdle()
        rule.onNodeWithTag("tab_watchlist").performClick()
        repeat(2) { rule.waitForIdle(); rule.runOnUiThread { if (rule.onAllNodesWithTag("tab_watchlist").fetchSemanticsNodes().isEmpty()) rule.activity.onBackPressedDispatcher.onBackPressed() } }
        rule.onNodeWithTag("tab_watchlist").performClick()
        rule.waitForIdle(); Thread.sleep(1000); rule.waitForIdle()
        shot("16-live-not-connected-dark")
        a11y.appendText("[16] demo banner nodes in live mode = " +
            rule.onAllNodesWithTag("demo_banner", useUnmergedTree = true).fetchSemanticsNodes().size + "\n")
    }

    /** Repro for the demo-leak defect using only UI actions (no programmatic settings writes). */
    @Test fun demoOffViaSettingsUiThenBackToSymbol() {
        waitTag("row_XNAS:TEST")
        rule.onNodeWithTag("row_XNAS:TEST").performClick()
        waitTag("price_chart")
        rule.onNodeWithTag("tab_settings").performClick()
        waitTag("demo_switch")
        rule.onNodeWithTag("demo_switch").performClick()          // Demo OFF via the real switch
        rule.waitForIdle(); Thread.sleep(500); rule.waitForIdle()
        shot("17-settings-after-demo-off")
        rule.onNodeWithTag("tab_watchlist").performClick()          // restores Watchlist back stack (TEST detail)
        rule.waitForIdle(); Thread.sleep(1000); rule.waitForIdle()
        shot("18-repro-demo-prices-after-demo-off")
        val demoPriceVisible = rule.onAllNodes(hasText("$100.52", substring = true), useUnmergedTree = true).fetchSemanticsNodes().size
        val sourceDemo = rule.onAllNodes(hasText("Source demo", substring = true), useUnmergedTree = true).fetchSemanticsNodes().size
        val banner = rule.onAllNodesWithTag("demo_banner", useUnmergedTree = true).fetchSemanticsNodes().size
        val live = container.repository.value?.javaClass?.simpleName
        a11y.appendText("[18 repro] repository=$live demo_banner=$banner nodes_with_\$100.52=$demoPriceVisible nodes_with_'Source demo'=$sourceDemo\n")
    }
}

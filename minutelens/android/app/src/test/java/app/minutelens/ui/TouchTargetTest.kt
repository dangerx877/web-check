package app.minutelens.ui

import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import app.minutelens.MainActivity
import app.minutelens.MinuteLensApp
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * QA-05 accessibility probe (48 dp touch targets). Native graphics so text is measured as on a device; the default
 * Robolectric graphics mode measures text widths far too small.
 */
@OptIn(ExperimentalTestApi::class)
@RunWith(AndroidJUnit4::class)
@GraphicsMode(GraphicsMode.Mode.NATIVE)
@Config(sdk = [35], application = MinuteLensApp::class, qualifiers = "w411dp-h891dp-xxhdpi")
class TouchTargetTest {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()
    private val container get() = (rule.activity.application as MinuteLensApp).container

    @Before fun freshSettings() {
        runBlocking { container.settingsStore.clearAll() }
        rule.waitForIdle()
    }

    private fun waitTag(tag: String, timeout: Long = 10_000) =
        rule.waitUntil(timeout) { rule.onAllNodesWithTag(tag, useUnmergedTree = true).fetchSemanticsNodes().isNotEmpty() }

    /** QA-05: every enabled clickable on the main screens measures at least 48 × 48 dp. */
    @Test fun touchTargetsAreAtLeast48dp() {
        val small = ArrayList<String>()
        fun probe(screen: String) {
            rule.waitForIdle()
            val density = rule.activity.resources.displayMetrics.density
            val rootH = rule.onAllNodes(androidx.compose.ui.test.isRoot()).fetchSemanticsNodes().first().size.height
            fun walk(n: androidx.compose.ui.semantics.SemanticsNode) {
                val cfg = n.config
                val click = cfg.getOrNull(androidx.compose.ui.semantics.SemanticsActions.OnClick) != null
                val disabled = cfg.contains(androidx.compose.ui.semantics.SemanticsProperties.Disabled)
                val inView = n.boundsInRoot.bottom > 0 && n.boundsInRoot.top < rootH
                val w = n.size.width / density; val h = n.size.height / density
                if (click && !disabled && inView && (w < 47.5f || h < 47.5f))
                    small += "$screen ${cfg.getOrNull(androidx.compose.ui.semantics.SemanticsProperties.TestTag)} '" +
                        (cfg.getOrNull(androidx.compose.ui.semantics.SemanticsProperties.ContentDescription)?.joinToString() ?: "") +
                        (n.children.flatMap { c -> c.config.getOrNull(androidx.compose.ui.semantics.SemanticsProperties.Text).orEmpty() }.joinToString { it.text }) +
                        (cfg.getOrNull(androidx.compose.ui.semantics.SemanticsProperties.Text)?.joinToString { it.text } ?: "") +
                        "' ${"%.0fx%.0f".format(w, h)} at ${n.boundsInRoot}"
                n.children.forEach { walk(it) }
            }
            rule.onAllNodes(androidx.compose.ui.test.isRoot()).fetchSemanticsNodes().forEach { walk(it) }
        }
        waitTag("row_XNAS:TEST"); probe("watchlist")
        rule.onNodeWithTag("row_XNAS:TEST").performClick(); waitTag("session_extended"); probe("symbol")
        rule.onNodeWithTag("symbol_screen").performScrollToNode(hasTestTag("mode_list")); probe("symbol-scrolled")
        rule.onNodeWithTag("tab_settings").performClick(); waitTag("demo_switch"); probe("settings")
        rule.onNodeWithTag("tab_search").performClick()
        rule.onNodeWithTag("search_field").performTextInput("product line")
        waitTag("story_demo-test-1"); rule.onNodeWithTag("story_demo-test-1").performClick()
        waitTag("story_screen"); rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("ref_receipt")); probe("story")
        assertTrue("small targets: $small", small.isEmpty())
    }
}

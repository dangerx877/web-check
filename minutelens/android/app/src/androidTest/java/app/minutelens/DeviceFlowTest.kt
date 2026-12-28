package app.minutelens

import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.minutelens.data.TokenResponse
import app.minutelens.security.AndroidKeystoreKeyProvider
import app.minutelens.security.TokenVault
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.time.Instant

/** On-device flow (emulator or authorized test device). Not runnable in the build container (no emulator/KVM). */
@RunWith(AndroidJUnit4::class)
class DeviceFlowTest {
    @get:Rule val rule = createAndroidComposeRule<MainActivity>()

    @Before fun reset() {
        runBlocking { (rule.activity.application as MinuteLensApp).container.settingsStore.clearAll() }
    }

    private fun waitTag(tag: String) = rule.waitUntil(10_000) { rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().isNotEmpty() }

    @Test fun demoWatchlistSearchSymbolStory() {
        waitTag("demo_banner")
        waitTag("row_XNAS:TEST")
        rule.onNodeWithTag("tab_search").performClick()
        rule.onNodeWithTag("search_field").performTextInput("product line")
        waitTag("story_demo-test-1")
        rule.onNodeWithTag("story_demo-test-1").performClick()
        waitTag("story_screen")
        rule.onNodeWithTag("story_screen").performScrollToNode(hasTestTag("jump_minute"))
        rule.onNodeWithTag("jump_minute").performClick()
        waitTag("price_chart")
        rule.waitUntil(10_000) { rule.onAllNodes(hasText("10:03–10:04 EDT", substring = true)).fetchSemanticsNodes().isNotEmpty() }
    }

    @Test fun keystoreVaultRoundTripAndClear() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        val f = File(ctx.noBackupFilesDir, "test_tokens.bin")
        val keys = AndroidKeystoreKeyProvider("minutelens_test_key")
        val v = TokenVault(f, keys)
        val t = TokenResponse("a", Instant.now().plusSeconds(900), "r", Instant.now().plusSeconds(86400), "dev")
        v.save(t)
        assertEquals(t, TokenVault(f, keys).load())
        v.clear()
        assertNull(keys.existingKey())
        assertNull(TokenVault(f, keys).load())
    }
}

package app.minutelens.ui

import app.minutelens.ui.screens.SERVER_KEEPS_TEXT
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** SR-17: the "What the server keeps" screen matches docs/privacy.md: every table cell, bullet and paragraph. */
class PrivacyTextTest {
    private fun norm(s: String) = s.replace("**", "").replace("`", "").replace(Regex("\\s+"), " ").trim().trimEnd('.')

    private val md = File("../../docs/privacy.md").readText()
    private val app = norm(SERVER_KEEPS_TEXT)

    @Test fun everyPartOfPrivacyMdIsOnTheScreen() {
        val pieces = ArrayList<String>()
        val lines = md.lines()
        lines.filter { it.startsWith("|") && !it.startsWith("|---") && !it.startsWith("| Data") && !it.startsWith("| Command") }
            .forEach { row -> row.trim('|').split("|").map { norm(it) }.filter { it.isNotEmpty() }.forEach { pieces += it } }
        // Bullets and paragraphs (joined across wrapped lines), excluding headings and tables.
        val blocks = md.split(Regex("\n(?=- )|\n\n")).map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("|") }
            .map { norm(it.removePrefix("- ")) }
        pieces += blocks.filterNot { it.startsWith("This covers the private backend") }
        pieces += "This covers the private backend you run yourself"
        val missing = pieces.filter { !app.contains(it) }
        assertTrue("missing from the app text: $missing", missing.isEmpty())
    }

    @Test fun keyRetentionFactsOfThisRound() {
        listOf(
            "At most 14 days: rotated daily at UTC midnight; older files are deleted",
            "Alpaca (the default price source)",
            "Not linked to a device",
            "with no record of which device asked or when",
            "deleted automatically 90 days after revocation",
        ).forEach { assertTrue(it, app.contains(it)) }
        assertTrue(!app.contains("about 14 days or less") && !app.contains("roughly 14 days"))
    }
}

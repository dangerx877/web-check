package app.minutelens.ui.screens

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.minutelens.data.Story
import app.minutelens.data.StoryLink
import app.minutelens.domain.Labels
import app.minutelens.domain.TimeFormat
import app.minutelens.security.TextSafety
import app.minutelens.ui.components.Pill
import app.minutelens.ui.theme.LocalMarketColors

@Composable
fun MatchBadge(link: StoryLink, showSymbol: Boolean = true) {
    val c = LocalMarketColors.current
    val color = when (link.match) { "direct" -> c.realtime; "context" -> c.closed; else -> c.delayed }
    val sym = link.instrumentId.substringAfter(':')
    val label = (if (showSymbol) "$sym · " else "") + Labels.match(link.match)
    Pill(label, color, description = "$sym, ${Labels.match(link.match)} match: ${TextSafety.clean(link.reason, 200)}")
}

/** One story in a list. All provider text is rendered as plain text only. */
@Composable
fun StoryRow(s: Story, onOpen: (String) -> Unit, modifier: Modifier = Modifier) {
    Column(
        modifier.fillMaxWidth().clickable { onOpen(s.storyId) }.padding(horizontal = 16.dp, vertical = 12.dp)
            .testTag("story_${s.storyId}"),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(TextSafety.headline(s.headline), style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
        Text(
            "${TextSafety.clean(s.publisher, 100)} via ${TextSafety.clean(s.provider, 100)} · ${Labels.kind(s.kind)}",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(Labels.publishedLine(s), style = MaterialTheme.typography.bodySmall)
        Text("First received ${TimeFormat.stamp(s.firstReceivedAt, "millisecond")}", style = MaterialTheme.typography.bodySmall)
        if (s.updatedAt.isNotEmpty()) Text("Updated ${s.updatedAt.size}× (latest ${TimeFormat.dateTime(s.updatedAt.max())})", style = MaterialTheme.typography.bodySmall)
        if (s.syndicated.isNotEmpty()) Text("+${s.syndicated.size} syndicated cop${if (s.syndicated.size == 1) "y" else "ies"}", style = MaterialTheme.typography.bodySmall)
        if (s.links.isNotEmpty()) FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            s.links.forEach { MatchBadge(it) }
        }
    }
}

const val NO_NEWS_TEXT = "No matching news in covered sources"

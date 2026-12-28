package app.minutelens.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import app.minutelens.data.Problem
import app.minutelens.domain.ChangeDisplay
import app.minutelens.domain.FeedBadge
import app.minutelens.domain.Labels
import app.minutelens.domain.TimeFormat
import app.minutelens.ui.theme.LocalMarketColors
import app.minutelens.ui.theme.forBadge
import app.minutelens.ui.theme.forDirection

const val DEMO_BANNER_TEXT = "DEMO — synthetic data · not real prices or news"

/** Persistent banner on every screen while Demo mode is on. */
@Composable
fun DemoBanner(modifier: Modifier = Modifier) {
    val c = LocalMarketColors.current
    Box(
        modifier
            .fillMaxWidth()
            .background(c.demo)
            .padding(horizontal = 12.dp, vertical = 6.dp)
            .testTag("demo_banner")
            .semantics { heading(); contentDescription = "Demo mode. Synthetic data, not real prices or news." },
    ) {
        Text(DEMO_BANNER_TEXT, color = c.onBadge, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun Pill(text: String, color: androidx.compose.ui.graphics.Color, modifier: Modifier = Modifier, description: String? = null) {
    val c = LocalMarketColors.current
    Box(
        modifier
            .background(color, RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp)
            .then(if (description != null) Modifier.clearAndSetSemantics { contentDescription = description } else Modifier),
    ) {
        Text(text, color = c.onBadge, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun FeedStatusBadge(badge: FeedBadge, modifier: Modifier = Modifier) {
    val c = LocalMarketColors.current
    val asOf = badge.asOf?.let { ", as of ${TimeFormat.time(it)}" } ?: ""
    Pill(badge.label, c.forBadge(badge.kind), modifier.testTag("feed_badge"), "Feed status ${badge.label}. ${badge.description}$asOf")
}

@Composable
fun SessionBadge(session: String?, modifier: Modifier = Modifier) {
    val label = Labels.session(session)
    Box(
        modifier
            .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(50))
            .padding(horizontal = 10.dp, vertical = 4.dp)
            .clearAndSetSemantics { contentDescription = "Session $label" },
    ) { Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
}

/** Change with sign, arrow, word label and colour, so it never depends on colour alone. */
@Composable
fun ChangeText(change: ChangeDisplay, modifier: Modifier = Modifier, style: TextStyle = MaterialTheme.typography.bodyLarge, showLabel: Boolean = true) {
    val c = LocalMarketColors.current
    Text(
        if (showLabel && change.label != "no data") "${change.text} ${change.label}" else change.text,
        modifier = modifier.semantics { contentDescription = change.contentDescription },
        color = c.forDirection(change.direction),
        style = style,
        fontWeight = FontWeight.SemiBold,
    )
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text, modifier = modifier.padding(top = 16.dp, bottom = 6.dp).semantics { heading() },
        style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold,
    )
}

/** Outage line, shown separately from data and never replaced by other data. */
@Composable
fun OutageLine(text: String, modifier: Modifier = Modifier) {
    val c = LocalMarketColors.current
    Row(modifier.fillMaxWidth().padding(vertical = 4.dp).testTag("outage"), verticalAlignment = Alignment.CenterVertically) {
        Pill("Outage", c.stale)
        Text(text, modifier = Modifier.padding(start = 8.dp), style = MaterialTheme.typography.bodyMedium)
    }
}

fun problemTitle(p: Problem): String = when (p) {
    is Problem.Offline -> "Offline — cannot reach your MinuteLens backend"
    Problem.NotEnrolled -> "Not connected to a backend"
    Problem.SessionExpired -> "Session expired — enroll this phone again"
    is Problem.Outage -> if (p.notConfigured) "Source ${p.provider} is not configured on the backend" else "Source ${p.provider} unavailable"
    is Problem.RateLimited -> "Rate limited — try again shortly"
    is Problem.Api -> "Backend error (${p.code})"
}

fun problemDetail(p: Problem): String = when (p) {
    is Problem.Offline -> "No live data is shown. Sample data is never substituted. Check your connection; MinuteLens retries while open."
    Problem.NotEnrolled -> "Open Settings to enroll with your backend's one-time code, or turn on Demo mode to explore synthetic data."
    Problem.SessionExpired -> "Your backend no longer accepts this phone's session. Open Settings and enroll with a new one-time code."
    is Problem.Outage -> p.message
    is Problem.RateLimited -> p.retryAfterSeconds?.let { "Retry after ${it.toInt()} s." } ?: "Retry in a minute."
    is Problem.Api -> p.message
}

@Composable
fun ProblemCard(problem: Problem, modifier: Modifier = Modifier, onOpenSettings: (() -> Unit)? = null, onRetry: (() -> Unit)? = null) {
    Card(
        modifier.fillMaxWidth().padding(vertical = 8.dp).testTag("problem_card"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(problemTitle(problem), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onErrorContainer, modifier = Modifier.semantics { heading() })
            Text(problemDetail(problem), color = MaterialTheme.colorScheme.onErrorContainer)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (onRetry != null) OutlinedButton(onClick = onRetry, modifier = Modifier.heightIn(min = 48.dp)) { Text("Retry") }
                if (onOpenSettings != null && (problem is Problem.NotEnrolled || problem is Problem.SessionExpired))
                    Button(onClick = onOpenSettings, modifier = Modifier.heightIn(min = 48.dp)) { Text("Open Settings") }
            }
        }
    }
}

@Composable
fun LabeledValue(label: String, value: String, modifier: Modifier = Modifier) {
    Column(modifier) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyLarge)
    }
}

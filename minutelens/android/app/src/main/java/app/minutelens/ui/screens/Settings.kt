package app.minutelens.ui.screens

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import app.minutelens.AppContainer
import app.minutelens.data.Outcome
import app.minutelens.domain.FeedStatusMapper
import app.minutelens.domain.NumberFormat
import app.minutelens.domain.SourceText
import app.minutelens.domain.TimeFormat
import app.minutelens.security.AuthState
import app.minutelens.security.EnrollmentInput
import app.minutelens.security.LinkValidator
import app.minutelens.security.TextSafety
import app.minutelens.settings.AppSettings
import app.minutelens.settings.ThemeChoice
import app.minutelens.settings.TimeDisplay
import app.minutelens.ui.components.SectionTitle
import app.minutelens.ui.components.problemTitle
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class SettingsUi(
    val settings: AppSettings = AppSettings(),
    val auth: AuthState = AuthState.NotEnrolled,
    val urlInput: String = "",
    val codeInput: String = "",
    val busy: Boolean = false,
    val message: String? = null,
    val confirm: EnrollmentInput? = null,
    val confirmDelete: Boolean = false,
    val liveCheck: List<String> = emptyList(),
)

class SettingsViewModel(private val c: AppContainer) : ViewModel() {
    private val _ui = MutableStateFlow(SettingsUi())
    val ui: StateFlow<SettingsUi> = _ui

    init {
        viewModelScope.launch {
            combine(c.settings, c.auth.state) { s, a -> s to a }.collect { (s, a) ->
                _ui.update { u -> u.copy(settings = s ?: u.settings, auth = a, urlInput = if (u.urlInput.isEmpty()) s?.backendUrl.orEmpty() else u.urlInput) }
            }
        }
    }

    fun onUrl(v: String) = _ui.update { it.copy(urlInput = v.take(2048)) }
    fun onCode(v: String) = _ui.update { it.copy(codeInput = v.take(2200)) }

    /** Step 1 (SR-23): parse and validate, then ask the user to confirm the host before the code is sent. */
    fun requestEnroll() {
        val u = _ui.value
        val input = EnrollmentInput.parseCombined(u.codeInput)
            ?: LinkValidator.safeBackendUrl(u.urlInput)?.let { EnrollmentInput(it, u.codeInput.filter { ch -> ch.isLetterOrDigit() }.uppercase()) }
        when {
            input == null -> _ui.update { it.copy(message = "Backend URL must be https://host (no IP address, port 443, no query).") }
            input.code.length !in 8..80 -> _ui.update { it.copy(message = "Enter the one-time code printed by the server admin CLI.") }
            else -> _ui.update { it.copy(confirm = input, message = null) }
        }
    }

    fun cancelEnroll() = _ui.update { it.copy(confirm = null) }

    fun confirmEnroll() {
        val input = _ui.value.confirm ?: return
        _ui.update { it.copy(confirm = null, busy = true, message = null) }
        viewModelScope.launch {
            val p = c.auth.enroll(input.baseUrl, input.code, (Build.MODEL ?: "Android").take(64))
            if (p == null) {
                c.settingsStore.setBackendUrl(input.baseUrl)
                c.settingsStore.setDemoMode(false)
                _ui.update { it.copy(busy = false, codeInput = "", urlInput = input.baseUrl, message = "Enrolled with ${input.host}. Demo mode is off; checking the first live result…") }
                checkLive()
            } else _ui.update { it.copy(busy = false, message = "Enrollment failed: ${problemTitle(p)}") }
        }
    }

    /** Verify the first live result: provider status plus one benchmark quote with its feed mode and as-of time. */
    fun checkLive() {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true) }
            val lines = ArrayList<String>()
            when (val s = c.live.status()) {
                is Outcome.Ok -> s.value.forEach { p ->
                    lines += "${TextSafety.clean(p.name, 60)} (${p.kind}): ${if (!p.configured) "not configured" else if (p.healthy) "healthy" else "unhealthy"}" +
                        (p.mode?.let { " · $it" } ?: "") + (p.asOf?.let { " · as of ${TimeFormat.time(it)}" } ?: "")
                }
                is Outcome.Failed -> lines += "Status: ${problemTitle(s.problem)}"
            }
            when (val q = c.live.quotes(listOf(c.live.benchmarkId))) {
                is Outcome.Ok -> q.value.firstOrNull()?.let { quote ->
                    val badge = FeedStatusMapper.badge(quote.feed ?: q.feed, null, false, c.live.now())
                    lines += "First live result: ${quote.instrumentId} ${NumberFormat.price(quote.lastPrice)} · ${badge.label}" +
                        (quote.lastTradeAt?.let { " · last trade ${TimeFormat.time(it)}" } ?: "") + " · " + SourceText.line(badge, quote)
                } ?: run { lines += "No quote returned for ${c.live.benchmarkId}" }
                is Outcome.Failed -> lines += "Quote: ${problemTitle(q.problem)}"
            }
            _ui.update { it.copy(busy = false, liveCheck = lines) }
        }
    }

    fun signOut() {
        viewModelScope.launch {
            _ui.update { it.copy(busy = true) }
            val revoked = c.auth.logout()
            _ui.update { it.copy(busy = false, liveCheck = emptyList(), message = if (revoked) "Signed out. The server revoked this phone's session; local tokens and key deleted."
                else "Local tokens and key deleted. The server could not be reached to revoke the session — revoke it with the admin CLI if needed.") }
        }
    }

    fun askDelete() = _ui.update { it.copy(confirmDelete = true) }
    fun cancelDelete() = _ui.update { it.copy(confirmDelete = false) }
    fun deleteAll() {
        _ui.update { it.copy(confirmDelete = false, busy = true) }
        viewModelScope.launch {
            c.deleteAllLocalData()
            _ui.update { SettingsUi(message = "All local data deleted: watchlists, settings, caches, tokens and the Keystore key.") }
        }
    }

    fun setDemo(on: Boolean) = viewModelScope.launch { c.settingsStore.setDemoMode(on) }
    fun setTheme(t: ThemeChoice) = viewModelScope.launch { c.settingsStore.setTheme(t) }
    fun setTime(t: TimeDisplay) = viewModelScope.launch { c.settingsStore.setTimeDisplay(t) }
}

@Composable
fun SettingsScreen(vm: SettingsViewModel, onPrivacy: () -> Unit) {
    val u by vm.ui.collectAsStateWithLifecycle()
    val s = u.settings
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp).testTag("settings_screen"), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Settings", style = MaterialTheme.typography.headlineMedium)
        u.message?.let { Text(it, Modifier.testTag("settings_message"), color = MaterialTheme.colorScheme.primary) }

        SectionTitle("Data source")
        // QA-05: the whole row (≥ 56 dp tall, full width) is the touch target; the Switch itself only shows the state.
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)
                .toggleable(value = s.demoMode, role = Role.Switch, onValueChange = { vm.setDemo(it) })
                .semantics(mergeDescendants = true) { contentDescription = "Demo mode" }
                .testTag("demo_switch"),
        ) {
            Column(Modifier.weight(1f)) {
                Text("Demo mode", style = MaterialTheme.typography.bodyLarge)
                Text("Offline synthetic data, clearly labelled. Never used when live data fails.", style = MaterialTheme.typography.bodySmall)
            }
            Switch(checked = s.demoMode, onCheckedChange = null, modifier = Modifier.minimumInteractiveComponentSize())
        }
        Text(
            when (val a = u.auth) {
                is AuthState.Enrolled -> "Enrolled with ${s.backendUrl?.let { LinkValidator.displayHost(it) } ?: "backend"} (device ${a.deviceId.take(8)}…)"
                AuthState.Expired -> "Session expired — enroll again with a new one-time code."
                AuthState.ReEnrollRequired -> RE_ENROLL_SETTINGS_TEXT
                AuthState.NotEnrolled -> "Not enrolled with a backend."
            },
            Modifier.testTag("auth_state"),
        )

        SectionTitle("Connect your MinuteLens backend")
        OutlinedTextField(u.urlInput, vm::onUrl, label = { Text("Backend URL (https://…)") }, singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri), modifier = Modifier.fillMaxWidth().testTag("backend_url"))
        OutlinedTextField(u.codeInput, vm::onCode, label = { Text("One-time code or enrollment string") }, singleLine = true,
            keyboardOptions = ENROLL_CODE_KEYBOARD,   // no visual transformation: the code stays readable
            modifier = Modifier.fillMaxWidth().testTag("enroll_code"))
        Button(onClick = vm::requestEnroll, enabled = !u.busy, modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp).testTag("enroll")) { Text("Enroll this phone") }
        if (u.auth is AuthState.Enrolled) {
            OutlinedButton(onClick = vm::checkLive, enabled = !u.busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("Check live connection") }
            OutlinedButton(onClick = vm::signOut, enabled = !u.busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("sign_out")) { Text("Sign out") }
        }
        u.liveCheck.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }

        SectionTitle("Display")
        Text("Theme")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ThemeChoice.entries.forEach { t -> FilterChip(s.theme == t, { vm.setTheme(t) }, { Text(t.name.lowercase().replaceFirstChar { it.uppercase() }) }, Modifier.heightIn(min = 48.dp)) }
        }
        Text("Times")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(s.timeDisplay == TimeDisplay.EXCHANGE, { vm.setTime(TimeDisplay.EXCHANGE) }, { Text("Exchange (New York)") }, Modifier.heightIn(min = 48.dp))
            FilterChip(s.timeDisplay == TimeDisplay.DEVICE, { vm.setTime(TimeDisplay.DEVICE) }, { Text("This device") }, Modifier.heightIn(min = 48.dp))
        }
        Text("Times always show the zone abbreviation, e.g. EDT/EST.", style = MaterialTheme.typography.bodySmall)

        SectionTitle("Privacy")
        Text("Your watchlist and settings stay on this phone and are excluded from backups.", style = MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick = onPrivacy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("privacy")) { Text("What the server keeps") }
        HorizontalDivider()
        OutlinedButton(onClick = vm::askDelete, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("delete_all")) { Text("Delete all local data") }
    }

    u.confirm?.let { c ->
        AlertDialog(
            onDismissRequest = vm::cancelEnroll,
            title = { Text("Send code to ${c.host}?") },
            text = { Text("Only continue if ${c.host} is your own MinuteLens server. The one-time code will be sent there over HTTPS.") },
            confirmButton = { TextButton(onClick = vm::confirmEnroll, modifier = Modifier.testTag("confirm_enroll")) { Text("Enroll") } },
            dismissButton = { TextButton(onClick = vm::cancelEnroll) { Text("Cancel") } },
        )
    }
    if (u.confirmDelete) {
        AlertDialog(
            onDismissRequest = vm::cancelDelete,
            title = { Text("Delete all local data?") },
            text = { Text("Signs out (revoking the server session if reachable) and deletes the watchlists, settings, caches, tokens and encryption key on this phone.") },
            confirmButton = { TextButton(onClick = vm::deleteAll, modifier = Modifier.testTag("confirm_delete")) { Text("Delete") } },
            dismissButton = { TextButton(onClick = vm::cancelDelete) { Text("Cancel") } },
        )
    }
}

/**
 * SR-45: the one-time code is a secret. A password keyboard turns off suggestions and keeps IMEs from learning it;
 * the code stays visible (no masking) so it can be checked against the admin CLI output.
 */
val ENROLL_CODE_KEYBOARD = KeyboardOptions(
    capitalization = KeyboardCapitalization.Characters,
    autoCorrectEnabled = false,
    keyboardType = KeyboardType.Password,
)

/** SR-38: Settings text after an unconfirmed token refresh outlived the server's 30 s grace window. */
const val RE_ENROLL_SETTINGS_TEXT = "Enroll again: a session renewal was interrupted and could not be confirmed within 30 s. " +
    "To avoid the server treating a retry as token reuse (which revokes this phone), the old session was set aside. " +
    "Ask the admin for a new one-time code, and revoke the old device with the admin CLI."

/**
 * SR-17: plain-text rendering of docs/privacy.md (server retention defaults; the operator can configure them). Kept in
 * step with that file by PrivacyTextTest: every table cell, bullet and paragraph of it must appear here.
 */
const val SERVER_KEEPS_TEXT = """This covers the private backend you run yourself; the app shows the same text under Settings → "What the server keeps". Only you, the server operator, can read this data. Nobody else operates the server.

Stored on the server (default retention, configurable):
• Device record: id, the name you gave at enrollment, enrollment time, last refresh time, revocation time and reason — Why: Sessions and revocation. Kept: While the device is enrolled. A revoked device's record, token hashes and watched ids are deleted automatically 90 days after revocation, or at once with admin purge --device <id>.
• SHA-256 hashes of access tokens, refresh tokens and enrollment codes. Plaintext tokens are never stored. — Why: Authentication. Kept: 1 day after expiry. Sessions end at most 90 days after enrollment.
• News stories from the configured sources: headline, summary, publisher, link, times, matched instruments — Why: News views and correlation. Kept: 90 days after first receipt.
• Coverage records: when each provider was polled successfully or was down — Why: "Confirmed coverage" and outage display. Kept: 90 days.
• Watched instrument ids per device: the watchlist ids the app sends when it opens the live stream (e.g. XNAS:AAPL), with the time last sent — Why: The server streams prices for the union of all enrolled devices' watchlists and, with MINUTELENS_PRICE_PROVIDER=finnhub (no minute history), records 1-minute bars from it. Kept: Replaced each time the device connects. Deleted 30 days after it was last sent, when the device is revoked, or by admin purge --device.
• One-minute bars: fetched from Alpaca (the default price source) or an optional alternate provider, or built by the server from the Finnhub real-time trade stream when Finnhub is chosen for prices — Why: Charts, event windows and correlation. Kept: 30 days.
• Price-recording coverage: when the trade stream was up or down, per provider and per watched instrument — Why: Showing recording gaps instead of hiding them. Kept: 90 days.
• Last quotes — Why: Showing the last real price, marked stale, during an outage. Kept: 7 days.
• Instrument reference data: symbol, MIC, name and SEC CIK for every instrument id the server has seen (watchlists, MINUTELENS_WATCH_IDS, and ids asked for in quotes, bars and news requests), plus SEC's public ticker list (cached daily). Not linked to a device. — Why: Company matching for news links, without a price key. Kept: 90 days after last update.
• Server logs (/data/logs): method, path without query string, status, duration, device id, provider errors with secrets redacted. No client IP addresses and no request bodies. The Caddy fallback writes no access log. — Why: Operations and security events. Kept: At most 14 days: rotated daily at UTC midnight; older files are deleted.

Not stored:
• Watchlist names, order or settings. The full watchlist stays on the phone. The server keeps only the instrument ids listed above (needed to monitor prices while the phone is closed). Other ids the phone asks for (/v1/quotes?ids=…, /v1/bars, news ids=) are added to the shared instrument reference data, with no record of which device asked or when.
• Search queries and per-device symbol history. The only per-device counters are the in-memory rate-limit and daily provider-budget counters. They are lost on restart and reset daily.
• Provider API keys. They are not in the database, logs or backups; they live in Docker secrets or environment variables.
• Analytics, crash reports, location or advertising identifiers.

Who else sees what: Data providers see the symbols and search terms the backend forwards to them, plus the server's IP address. The price provider (Alpaca by default, Finnhub if chosen) sees the watched symbols the server subscribes to on its stream. SEC sees the server download its public ticker files once a day (no symbols are sent). Each provider's own privacy terms apply; they are listed in docs/providers-prices.md and docs/providers-news.md. The backend never opens article links. Your phone opens them only when you tap "Open original".

Deleting data:
• Phone: Settings → Sign out revokes the server session, then deletes the tokens and the Keystore key. Delete all data also clears the watchlist, caches and settings.
• Server, as operator: these commands are in deploy/README.md §8.
• admin revoke <id>: Revokes one device.
• admin revoke --all: Revokes every device.
• admin purge: Applies retention now.
• admin purge --device <id>: Deletes one device record and its token hashes.
• admin purge --all-caches: Deletes all cached news and prices.
• docker compose down -v: Deletes everything.

Backups you make of the database contain the data above, including token hashes but no keys. Store them encrypted, or delete them."""

@Composable
fun PrivacyScreen() {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp).testTag("privacy_screen")) {
        Text("What the server keeps", style = MaterialTheme.typography.headlineMedium)
        Text(SERVER_KEEPS_TEXT, Modifier.padding(top = 12.dp), style = MaterialTheme.typography.bodyLarge)
    }
}

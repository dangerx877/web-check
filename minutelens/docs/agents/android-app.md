# android-app — native Kotlin + Jetpack Compose app (`android/app/**`)

Agent: android-app. I edited only `android/app/**` and this file. Nothing is committed.

## Screens implemented
All screens use bottom navigation (Watchlist · Search · News · Correlation · Settings). Primary actions sit in the
bottom half: the Add button, the search field, news filters, correlation controls and Compute. Touch targets are at
least 48 dp, with 56 dp for primary buttons. Dark theme is the default, with Light and System options. Numbers use
tabular figures. Every change carries a sign (+/−), an arrow (▲▼■), a word ("up/down/unchanged") **and** a colour.
TalkBack content descriptions are set on prices, changes, badges, the chart and links.

1. **Watchlist** (`ui/screens/Watchlist.kt`). The list is local. Each row shows symbol, name, MIC, last price,
   change vs previous regular close (absolute and %), volume, last trade time with zone, session badge, source, a feed
   badge (Realtime / Delayed Xm / Stale / Closed / Offline / DEMO) and an outage line. Remove button per row.
2. **Search** (`Search.kt`). Matches ticker, company, industry, keyword or topic. Results are split into
   *Instruments* (Add / Added ✓ / View) and *News*. Empty state: "No matching news in covered sources".
3. **Symbol detail** (`Symbol.kt`, `ui/components/PriceChart.kt`).
   - Header: price, last trade time with zone, change, volume, session, source, feed badge and as-of, coverage note,
     "Halts: not reported by this feed" (or the halts list when the response carries one), and outage.
   - Chart: a 1-min candle and volume chart drawn on Compose Canvas, with time on the x axis.
     - Missing minutes are empty space, never bridged. Multi-minute gaps get a dashed outline.
     - The partial last candle is drawn hollow and dashed, with a "PARTIAL" tag.
     - News-receipt minutes are marked.
     - Gestures: one finger scrubs or taps (crosshair and OHLC/volume readout, with partial and corrected labels). Two
       fingers pinch-zoom and pan. Zoom +/−/Reset buttons are there for one-handed use.
   - **Regular/Extended** session toggle.
   - **Chart/List** toggle: the accessible table has minute, close, Δ vs previous minute, volume and status. Explicit
     gap rows read "gap, no bars (not filled)".
   - Tapping a candle or row shows nearby headlines (±10 min) in time order.
4. **News** (`News.kt`).
   - Covers company announcements, filings, earnings, economic releases, world events and general news.
   - Filters: kind, source (publisher/provider), date range (24 h / 3 d / 7 d / 31 d) and relevance (any, ≥0.5, ≥0.8).
   - Each story shows publisher, provider, publication time with its precision ("time unknown" for date-only), and the
     time_basis label: "Seen by GDELT at …" or "Scheduled release …".
   - Also per story: first receipt, update count, syndicated-copy count, and Direct / Context / Ambiguous match badges.
   - Outages appear separately ("Source X unavailable since …").
   - Empty state: "No matching news in covered sources".
5. **Story detail** (`StoryDetail.kt`).
   - Story section:
     - Headline and summary as plain text, publisher, provider, kind and relevance.
     - Publication time (with basis), first receipt, and updates listed separately.
     - Syndicated copies, each with its own source and link.
     - "Open original at ‹punycode host›" opens the browser via `ACTION_VIEW` + `CATEGORY_BROWSABLE`, on tap only.
   - **Reference switch** between Publication and First receipt. A date-only story defaults to receipt; publication
     view then shows "time unknown".
   - **Linked stocks after this story** (start-from-headline flow): every linked instrument shows its match kind, the
     "why" reason, confidence, an ambiguity warning, and R1/R5/R15/R30/R60.
   - Window detail for the selected stock:
     - "Jump to HH:MM on the chart" opens Symbol detail at that minute.
     - The **MIXED** candle sits in its own card with its return.
     - Baseline boundary and close; 30-minute pre-trend.
     - Return table with status labels: Pending, Unavailable, Crosses session, Overnight. The cross-session value is
       shown separately and labelled "not a window return". Missing minutes inside a window show as "Contains N
       missing minutes".
     - Benchmark R_k and excess.
     - Minute table −30…+60 with close, % vs base and volume; MIXED, gap, partial and pending rows are labelled.
   - All of this math comes from `:analysis` `EventWindow.compute` with a `MarketCalendar` from `/v1/calendar`. The demo
     uses its bundled calendar.
6. **Correlation** (`CorrelationScreen.kt`).
   - Inputs: symbol (from the watchlist), range (latest day / 5 / 20 trading days) and horizon chip (1/5/15).
   - Output for all three horizons: r, or "Score suppressed" with the explanation. Also N, news-bearing minutes,
     exclusion counts, regular-minute coverage % and the library's limitations text.
   - States explicitly "Correlation is not causation and not a trading signal." There is no buy/sell wording anywhere
     (a UI test checks for "buy").
   - Data: bars in chunks of ≤ 5 trading days, news paged by cursor in chunks of ≤ 31 days, coverage via
     `NewsCoverage.fromProviders`, then `Correlation.compute(…, clock = MarketCalendar)`. Ambiguous links are excluded
     from "relevant" stories.
7. **Settings** (`Settings.kt`).
   - Demo mode switch.
   - Backend URL, which must be https with no IP literal, port 443, no userinfo, no query.
   - One-time code, or the combined enrollment string `https://host/#CODE` (SR-23). The host is shown in a confirmation
     dialog before the code is sent.
   - Enrollment state; "Check live connection" (`/v1/status` plus a first live quote of ARCX:SPY with feed mode and
     as-of time); Sign out.
   - Theme; time display (exchange New York or device zone, always with the zone abbreviation).
   - **"What the server keeps"** screen: a plain-text version of `docs/privacy.md` (SR-17).
   - **Delete all local data**, behind a confirmation dialog.

A persistent purple **"DEMO — synthetic data · not real prices or news"** banner shows on every screen while Demo mode
is on. A "Session expired — enroll again" banner shows in live mode when the server rejected the session.

## Architecture
- `AppContainer` (manual DI, one per process).
  - `repository: StateFlow<MarketRepository?>` is exactly **DemoRepository or LiveRepository**, chosen only by the
    user's Demo switch. Nothing ever falls back: a live failure becomes a `Problem` (Offline / NotEnrolled /
    SessionExpired / Outage / RateLimited / Api) and is shown as a card plus an Offline/Stale badge.
  - Demo and live keep **separate watchlists**.
- `data/`
  - `Wire.kt`: kotlinx.serialization models mirroring the contract, with `Instant` everywhere (UTC).
  - `LiveRepository`:
    - OkHttp with platform TLS, no custom TrustManager, redirects off, bodies capped at 10 MiB.
    - Tolerant envelope decoding.
    - SSE parser (`Http.kt`), Bearer header only, `Last-Event-ID` (validated as ≤ 20 digits), reconnect with backoff.
      Emits `Connected(resumed = true)` after a reconnect or a server `resync`, and the screens then backfill through
      `/v1/bars` from the last final bar.
  - `DemoRepository`: bundled asset with a fixed clock (2026-03-09 15:45:30 ET; the last candle is partial).
- `security/`
  - `AuthManager`:
    - Enrollment, plus refresh rotation behind **one Mutex** with single flight: if another coroutine already rotated,
      the new token is reused, so an old refresh token is never sent twice.
    - A rejected refresh means `Expired`: tokens and key are deleted and the user goes to sign-in, never to Demo.
    - Logout makes a best-effort server revoke (5 s), then **always** deletes the tokens and the Keystore key.
  - `TokenVault`:
    - AES-256-GCM key in Android Keystore, alias `minutelens_token_key_v1`. StrongBox is tried first, with a fallback
      on `StrongBoxUnavailableException`. Keystore generates random IVs.
    - The blob is `ver|idLen|device_id|ivLen|iv|ct`, with AAD `minutelens/tokens/v1|device_id`, stored in
      `noBackupFilesDir`.
    - A bad tag, missing key or parse error counts as signed out: the blob and key are deleted. No plaintext fallback,
      no security-crypto.
  - `LinkValidator`: the §12 URL rule, plus a punycode display host.
  - `TextSafety`: strips control, zero-width and bidi characters, caps length, NFC. Text is rendered only with
    `Text(String)`.
- `settings/SettingsStore`: Preferences DataStore holding watchlists, theme, time display, demo flag and backend URL.
  It is local only and excluded from backup.
- `ui/screens/Common.kt` `ForegroundViewModel` + `ForegroundEffect`: the stream and the ≥1/min fallback refresh run
  only while the screen is STARTED. They are cancelled on background, and there is no WorkManager or background
  polling. Only one screen streams at a time (SR-04: ≤ 2 streams per device). News refreshes once per minute without
  a stream.
  - Per the updated `docs/privacy.md`, the server records prices for the ids sent when the stream opens and replaces
    the previous set. So Symbol detail streams the whole watchlist plus its own symbol, not just the one symbol.
- `domain/`: `FeedStatusMapper`, `Format` (signs, arrows, zone-labelled times, precision-aware stamps), `BarMerge`
  (revision/partial-aware, never fills) and `AnalysisAdapters` (wire → `minutelens.analysis` types; invalid records are
  dropped).
- Demo data: `src/main/assets/demo/demo.json` (209 KB), generated deterministically by `android/app/tools/gen_demo.py`.
  - Contents: seven fictional instruments (benchmark `ARCX:DMKT`) and about 20 stories.
  - Edge cases covered: the acceptance story `demo-test-1` (published 10:03:25, received 10:05:10; closes 100 / 102 /
    103.02), a 3-copy syndicated cluster, updates, a date-only filing, a minute-precision story, ambiguous and context
    matches, an economic release linked to several stocks, an outage (demo-b, 13:10–13:40 ET), a trading-halt gap
    (GRDN), a corrected bar (ACME), thin pre-market minutes with absent bars, and a partial last candle.
  - Enough NOVA news minutes for a real r; TEST shows the suppressed case.
- Manifest and config:
  - Only `INTERNET` is requested. The merged manifest also has androidx.core's signature-level
    `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`.
  - `allowBackup=false` **and** `dataExtractionRules` **and** `fullBackupContent`, excluding every domain.
  - NSC: cleartext off, system CAs only.
  - Only the launcher activity is exported. androidx `ProfileInstallReceiver` is removed with `tools:node="remove"`.
  - No WebView, deep links, accessibility service or device admin.
  - Adaptive vector launcher icon with a monochrome layer.
- Release build type: `isMinifyEnabled`, `isShrinkResources`, `isDebuggable=false`, and R8 strips `Log.v/d/i`.
  - Signing comes **only** from the user-supplied `MINUTELENS_KEYSTORE_FILE`, `MINUTELENS_KEYSTORE_PASSWORD`,
    `MINUTELENS_KEY_ALIAS` and `MINUTELENS_KEY_PASSWORD`, as Gradle properties (e.g. `~/.gradle/gradle.properties`) or
    environment variables.
  - Without them the release APK is unsigned. Debug uses the default debug key.

## Commands and actual results (2026-12-28, JDK 21, Gradle 9.9.4 wrapper, AGP 9.5.3, Kotlin 2.5.0)
```
cd minutelens
./gradlew --no-daemon --init-script android/app/tools/mirror.init.gradle \
  :android:app:assembleDebug :android:app:testDebugUnitTest :android:app:assembleRelease :android:app:compileDebugAndroidTestKotlin
→ BUILD SUCCESSFUL in 1m 31s (final run)
```
Unit and Robolectric tests, from `build/test-results/testDebugUnitTest/*.xml`: **63 tests, 0 failures, 0 skipped.**

| Class | Tests | What |
|---|---|---|
| LiveRepositoryTest | 17 | MockWebServer: bearer header; 401 → one refresh → retry with rotated token; 6 parallel 401s → exactly 1 refresh; rejected refresh → SessionExpired, tokens deleted, state Expired; `session_expired` code; proactive refresh; unreachable → Offline; provider_unavailable → Outage; not enrolled → no request; malformed JSON → error (never repaired); bars query params; SSE with Bearer only, no token in URL, `Last-Event-ID` resume, `Connected(resumed)`; status notices are not mistaken for feeds, and resync → backfill; news outages from `feeds`, cluster → syndicated; enroll refuses http; logout always deletes tokens; logout revokes on server |
| DemoRepositoryTest | 4 | demo labelled with `demo` feed; **acceptance example through the app path** (mixed 10:03–10:04 +2 %, R1 +1 %, receipt B = 10:06 close 103.3, live news count 0/0/1); demo covers all edge cases; correlation gives a real r for NOVA and a suppressed one for TEST |
| FeedStatusMapperTest | 4 | every mode; realtime/delayed with no update for > 2 min → Stale; a live feed claiming `demo` is rejected (Offline); problems and outages |
| FormatTest | 5 | sign + arrow + label; no "−0.00"; prices and volume; zone abbreviation incl. EST→EDT (2026-03-08) and the repeated 01:30 on 2026-11-01; precision-preserving stamps, date-only "(time unknown)" |
| LinkValidatorTest | 6 | rejects http, `javascript:`, intent, file, content, data, userinfo, port ≠ 443, IP literals, whitespace, bidi, > 2048 chars; punycode host; backend URL; combined enrollment string; TextSafety |
| TokenVaultTest | 5 | round trip, no plaintext on disk, fresh IV per save, tamper or missing key → signed out and blob + key deleted, clear |
| BarMergeTest / SseParserTest | 3 / 2 | corrections, partial → final, gaps stay gaps, backfill start; SSE parsing |
| ManifestSecurityTest | 6 | INTERNET only; backup rules for every domain; NSC; only the launcher exported; release minify/shrink/not debuggable/no committed secrets/R8 log stripping; no WebView/fromHtml/Linkify/ClickableText/parseUri/EncryptedSharedPreferences in sources |
| AppFlowsTest (Robolectric, SDK 35, Compose UI, v2 rule) | 11 | first launch = Demo with banner on every tab; watchlist remove + add persist in DataStore and survive activity recreation; search splits Instruments/News; search empty state; symbol detail Chart → List table, halts text, tapping the 10:03 row shows "Headlines near 10:03–10:04 EDT" incl. the story; story detail mixed candle +2.00 %, baseline 10:04, then the receipt toggle gives baseline 10:06 and mixed 10:05–10:06; news outage line and filter empty state; correlation not-causal text plus suppression, no "buy"; Demo off with no backend gives "Not connected", no banner, a LiveRepository, `NotEnrolled`, no demo prices; privacy screen plus delete-all; enroll with http rejected before sending |

APKs:
- Debug: `android/app/build/outputs/apk/debug/app-debug.apk` (39.6 MB, `app.minutelens` 1.0.0-debug, debuggable,
  v2-signed with the debug key, verified with apksigner). SHA-256 at the time of writing:
  `fcf9a31c0e500b3f3c43b9e9356ac9dfebb522d83c2733e80282635f3e23ad36`. It changes on every rebuild, so QA should
  record the final hash.
  - Debug cert SHA-256: `e46aa2e0a4c50d5333c4bf60898297afcc56bf25c891095adba02b5eced83bdd`.
- Release: `android/app/build/outputs/apk/release/app-release-unsigned.apk` (3.35 MB, R8-minified, **unsigned**).
  SHA-256 `46d611e1a193dee87be785414fc99c34642e6364b665a9cfdb2eef870ee3bb22`. Sign it with your own key through the
  properties above.
- `aapt2 dump badging` on the release APK: package `app.minutelens`, targetSdk 36. Merged release manifest: one
  exported component (MainActivity), and the provider `androidx.startup` with `exported=false`.

## Environment changes and workarounds (needed to reproduce)
- **compileSdk 37.2.** The verified-latest AndroidX set fails `checkDebugAarMetadata` against android-36:
  compose-bom 2026.12.00 → foundation 1.13.1 / material3 1.5.0, navigation 2.10.2, core 1.20.0, lifecycle 2.11.1 and
  okhttp 5.5.1 all require compileSdk ≥ 37, and some require ≥ 37.1.
  - I set `compileSdk { version = release(37) { minorApiLevel = 2 } }` in `android/app/build.gradle.kts`.
    targetSdk stays 36 and minSdk 29.
  - I installed `platforms/android-37.0` and `platforms/android-37.2` into `/opt/android-sdk` with
    `/opt/android-sdk/cmdline-tools/latest/bin/android --sdk=/opt/android-sdk sdk install platforms/android-37.2`.
    QA and CI need android-37.2 too. The unused android-37.0 can be removed.
  - The alternative is to downgrade AndroidX to versions that compile against 36. I did not do that.
- **Maven Central HTTP 429.** `repo.maven.apache.org` rate-limited the large Robolectric artifacts (e.g.
  `nativeruntime-dist-compat-1.0.20.jar`).
  - I did not touch the root files. The local init script `android/app/tools/mirror.init.gradle` serves
    `org.robolectric*` from Google's official Maven Central mirror (`maven-central.storage-download.googleapis.com`).
  - Without it, `./gradlew --no-daemon :android:app:assembleDebug :android:app:testDebugUnitTest` failed here at
    `testDebugUnitTest` dependency resolution, because Gradle's cache is per repository. It works once Central stops
    returning 429.
  - Optional root change for the lead: add that mirror (content-filtered to `org.robolectric`) in
    `settings.gradle.kts`, or leave it as an opt-in init script.

## Not verified / open
- **No emulator or device here.** The instrumented tests (`src/androidTest/.../DeviceFlowTest.kt`: demo flow
  search → story → jump to minute, and the real AndroidKeyStore vault round trip and clear) compile
  (`compileDebugAndroidTestKotlin` OK) but were **not run**. The same goes for install/update/uninstall, TalkBack, the
  pinch gesture and the release APK at runtime (R8 + kotlinx.serialization). The `-keep` rules are in
  `proguard-rules.pro`.
- Live backend integration is tested only against MockWebServer fixtures shaped after `backend/minutelens_api/core.py`.
  - Shapes: `{"quotes","feed"}`, `{"bars","feed","adjustment"}`, `{"days"}`, `{"stories","next_cursor","feeds",
    "coverage"}`, `{"story","cluster"}`, `{"coverage"}`, `{"providers"}`, and SSE status `{connected,resumed,resync}` /
    `{closing}`.
  - Decoding is tolerant: bare arrays or wrapped lists both work.
  - **Contract request:** document these envelopes in CONTRACT §8.
- The live benchmark is hard-coded to `ARCX:SPY` (contract §9). Demo uses `ARCX:DMKT`.
- The SR-27 options (screen-lock gate, FLAG_SECURE on the enrollment screen) are not implemented. Both are optional
  in the review.
- NSC certificate transparency: I relied on platform defaults (no explicit `<certificateTransparency>` element).
- The Robolectric tests use the deprecated-free v2 Compose rule. One harmless Kotlin warning remains in the test
  sources (redundant casts).

## Fix round 2026-12-29 (QA-02, QA-05, QA-06, QA-09, SR-37, SR-38, SR-41, SR-42, SR-45, privacy text)

Price source is now **Alpaca** (IEX real-time, provider 1-min history); Finnhub is news only. The app has no built-in
provider names on price screens: `SourceText` (`domain/FeedStatus.kt`) shows `Source <feed.provider> (<quote.source>)
· <feed.coverage_note>` exactly as the backend sends them (Symbol header, Watchlist rows, Settings live check).
`DisplayTextTest.noHardCodedProviderNamesInAppSourcesOrServerKeepsText` scans `src/main/java` for provider names.
The one exception is the "What the server keeps" text (below).

| Item | Fix | Test |
|---|---|---|
| QA-02 (High) | `MainActivity`: everything under the root is keyed by data mode. `key(repo.isDemo)` gives a new `NavController` and back stack, and `DataModeStores` (an activity-scoped ViewModel) holds one `ViewModelStore` per mode, provided as `LocalViewModelStoreOwner` to the `NavHost`. On a Demo↔Live flip it clears the old store, which clears every screen ViewModel and the back-stack entries. After the flip the user stays on the same tab (e.g. Settings), not on the old detail screen. As defence in depth, `SymbolViewModel` tracks the repository its data came from, resets on a change, drops results that arrive after one, and no longer has `?: it.quote / bars / halts / stories / instrument / feed` fallbacks. A failed part is shown as missing plus the problem. `WatchlistViewModel` scopes its quotes and feed to their repository in the same way. | `AppFlowsTest.demoOffAfterOpeningSymbolLeavesNoDemoDataAnywhere` (the QA UI repro, not enrolled). `LiveFailureNeverDemoTest`: enrolled phone, every request fails with I/O. `demoOnOpenSymbolDemoOffWithFailingLiveShowsOfflineOnly`: Demo on → TEST → Demo off → Offline, and no `$100.52`, "demo", sample names or price chart. `liveFailureNeverShowsDemoDataOnAnyScreen`: Watchlist, Symbol, Search, News and Correlation. `symbolViewModelDropsDemoDataWhenTheLiveLoadFails` |
| QA-05 | SegmentedButtons (Regular/Extended, Chart/List, Publication/First receipt) use `minimumInteractiveComponentSize().heightIn(min = 48.dp)`. The Demo row is now one `toggleable(role = Switch)` target, full width and ≥ 56 dp; the Switch only shows the state. | `TouchTargetTest` (native graphics; the default Robolectric mode measures text widths far too small): every enabled clickable on Watchlist, Symbol (top and scrolled), Settings and Story is ≥ 48 × 48 dp |
| QA-06 | `src/debug/AndroidManifest.xml` merges `exported="false"` (`tools:replace`) onto `androidx.compose.ui.tooling.PreviewActivity` and `androidx.activity.ComponentActivity`. The libraries stay, for previews and Compose tests. | `AppFlowsTest.onlyTheLauncherIsExported` (PackageManager over the merged manifest) plus `aapt2` below |
| QA-09 | The watchlist MIC is a separate, non-shrinking `Text`, and only the name is ellipsized. The chart's "PARTIAL" tag is drawn last, on a backing pill, always inside the canvas and left of a right-edge candle (`partialTagLeft`). Correlation texts use `Plural` ("1 news-bearing minute", "1 valid pair"); the `:analysis` sentence is fixed for display only. | `DisplayTextTest.watchRowMic`, `partialTagStaysInsideTheCanvas`, `pluralsInCorrelationTexts`; `AppFlowsTest.watchlistRowsShowTheMic`; the correlation flow test asserts no "1 news-bearing minutes" |
| SR-37 | `LinkValidator.isIpLiteral` mirrors the backend's `_is_ip_literal`: any IPv6 literal, or a last label that is decimal or `0x` hex (`127.1`, `0x7f.0.0.1`, `2130706433`, `example.123`). It also rejects `localhost`, `*.local` and `*.localhost`, as the backend does. | `LinkValidatorTest.rejectsShorthandHexAndDecimalIpv4Hosts` |
| SR-38 | See "Refresh with a lost response" below. | `RefreshLostResponseTest` (4 tests) |
| SR-41 | `TokenResponse`, `RefreshRequest` and `EnrollRequest` override `toString()` to `[REDACTED]`; serialization is unchanged. | `WireRedactionTest` |
| SR-42 | `SseParser` caps the accumulated `data` of one event at `MAX_SSE_EVENT_BYTES` = 1 MiB (UTF-8 bytes). An oversize event is discarded whole, its later lines are skipped, and parsing continues with the next event (`droppedOversize` counts them). The reader uses `readUtf8LineStrict(1 MiB + 16)`, so one endless line is never buffered in full; that throws and the stream reconnects. | `SseParserCapTest` (3) |
| SR-45 | Enrollment code field: `ENROLL_CODE_KEYBOARD` = `KeyboardType.Password`, no autocorrect, caps. There is no masking (default visual transformation), so the code stays readable. | `DisplayTextTest.enrollmentCodeKeyboard` |
| Privacy text | `SERVER_KEEPS_TEXT` is now a plain-text rendering of the updated `docs/privacy.md`: logs at most 14 days, rotated daily; Alpaca the default price source; requested ids kept as shared reference data, not linked to a device; revoked devices purged after 90 days. Because it mirrors the doc word for word, it names Alpaca and Finnhub. | `PrivacyTextTest`: every table cell, bullet and paragraph of `docs/privacy.md` (markdown stripped) must appear in the app text, plus this round's key facts |

### Refresh with a lost response (SR-38)
The server returns the same new pair for the immediately-previous refresh token within 30 s, and treats any later
reuse as theft and revokes the device. `AuthManager.refresh` (still behind the one mutex) now works like this:
- Refresh calls use their own client with an 8 s call timeout and `retryOnConnectionFailure(false)`, so OkHttp
  never retries silently.
- **Not delivered** (`UnknownHost`, `Connect`, `NoRouteToHost`, `SSLHandshake`, connect timeout): the server never
  saw the request, so the token is unchanged. The result is Offline, with no grace bookkeeping.
- **Lost** (any other I/O error after sending, or an unreadable 2xx): the phone records `{refresh token, first send
  time}`. It retries with the **same** token at +2 s and +10 s after the first send, while inside a 25 s safety
  window (the server allows 30 s). A later refresh call inside the window makes one more attempt with the same token.
- When a lost refresh is still unresolved after the window, the old token is **never sent again**. The phone deletes
  its tokens and Keystore key and sets `AuthState.ReEnrollRequired`. The banner and Settings say to enroll again and
  to revoke the old device id with the admin CLI. The server does not revoke the device on its own.
- A 401/403 on any attempt still means `Expired` (the server failed closed).
- Residual risks:
  - The pending record is in memory only. If the process dies within the 30 s, the next start sends the old token.
    If the server had rotated, that is reuse and revokes the device.
  - The phone cannot tell "server never got it" from "response lost" for errors after the connection opens, so it
    may ask to re-enroll when the server never rotated.

### Commands and actual results (2026-12-29)
```
cd /home/user/web-check/minutelens
./gradlew --no-daemon -I android/app/tools/mirror.init.gradle :android:app:testDebugUnitTest :android:app:assembleDebug :android:app:assembleRelease
→ BUILD SUCCESSFUL in 1m 34s (no Kotlin warnings in main sources)
```
Tests, from `android/app/build/test-results/testDebugUnitTest/*.xml`: **87 tests, 0 failures, 0 errors, 0 skipped**
(63 before this round):

| Class | Tests | Class | Tests |
|---|---|---|---|
| AppFlowsTest | 14 | LiveRepositoryTest | 17 |
| LiveFailureNeverDemoTest | 3 | RefreshLostResponseTest | 4 |
| TouchTargetTest | 1 | LinkValidatorTest | 7 |
| PrivacyTextTest | 2 | SseParserTest / SseParserCapTest | 2 / 3 |
| DisplayTextTest | 6 | WireRedactionTest | 1 |
| ManifestSecurityTest | 6 | TokenVaultTest | 5 |
| DemoRepositoryTest | 4 | FeedStatusMapperTest / FormatTest / BarMergeTest | 4 / 5 / 3 |

APKs:
- Debug: `android/app/build/outputs/apk/debug/app-debug.apk` (39 455 326 B).
  - `sha256sum`: `ea6fc05a057e7199c6d9cc80b89e47a7b372b43d6a581a5c66b266a0b363d462`.
  - The hash changes on every rebuild.
- Release: `android/app/build/outputs/apk/release/app-release-unsigned.apk` (3 351 414 B, unsigned).
  - `sha256sum`: `1750f26fe7a3fb9a5dff1237df0fbc2ea9cc34927ca3fef93ec8b1e463f13cb1`.

`/opt/android-sdk/build-tools/36.1.0/aapt2 dump xmltree --file AndroidManifest.xml <apk>`, component and exported lines:
```
debug:   activity androidx.compose.ui.tooling.PreviewActivity   exported=false
         activity androidx.activity.ComponentActivity           exported=false
         activity app.minutelens.MainActivity                   exported=true   (MAIN/LAUNCHER)
         provider androidx.startup.InitializationProvider       exported=false
release: activity app.minutelens.MainActivity                   exported=true   (MAIN/LAUNCHER)
         provider androidx.startup.InitializationProvider       exported=false
```

QA screenshot test, run unmodified:
```
./gradlew --no-daemon -I android/app/tools/mirror.init.gradle -I qa/android-screenshots/qa-screenshots.init.gradle \
  :android:app:testDebugUnitTest --tests 'qa.screens.*'
→ BUILD SUCCESSFUL, 2 tests, 0 failures
```
- `qa/screenshots/a11y-report.txt` now reads `[18 repro] repository=LiveRepository demo_banner=0 nodes_with_$100.52=0
  nodes_with_'Source demo'=0`.
- There are no `SMALL TARGET` lines (QA-05).
- Screenshot 18 shows the live Watchlist with "Not connected to a backend" and Offline. It shows no demo price and no
  demo candles.
- Screenshot 02 shows the "PARTIAL" tag in full.
- The run rewrote QA's PNGs and the report in `qa/screenshots/`, which is that script's normal output.

### Open after this round
- `docs/privacy.md` names Alpaca/Finnhub, and the in-app text mirrors it word for word. If the operator picks another
  provider, the doc and the app text need changing together; the live screens need no change.
- The SR-38 pending-refresh record does not survive process death (see above). A server-side "lost response"
  allowance, the optional SR-38 server item, would remove the residual risk.
- Still not run on a device or emulator (none here): install, TalkBack, and the release APK at runtime.
- Still open from Phase 2 and not in this round: SR-19/SR-29 CT element and SR-44 init-script comment.

# MinuteLens — release QA report

Agent: **release-qa** (independent). Date: 2026-12-28 (UTC). Environment: Linux sandbox, JDK 21, Gradle 9.9.4 wrapper,
Android SDK `/opt/android-sdk` (build-tools 36.1.0), Python 3.13 backend venv. There is **no emulator, KVM or USB
device**, so nothing was run on Android hardware. Prices: Finnhub free (no key present here). News live-checked here: SEC
EDGAR, BLS and the Federal Reserve. GDELT is network-blocked in this sandbox.

QA wrote only under `qa/**`, this file and `docs/agents/release-qa.md`. No product code or build file was edited, and
nothing was committed. Every result below was produced in this session. Raw outputs are in `qa/backend-results/`,
`qa/screenshots/` and the Gradle test-result XML files.

## APKs and checksums

| APK | Size | SHA-256 (`sha256sum`) | Signature |
|---|---|---|---|
| `android/app/build/outputs/apk/debug/app-debug.apk` | 39 564 402 B (39.6 MB) | `fcf9a31c0e500b3f3c43b9e9356ac9dfebb522d83c2733e80282635f3e23ad36` | v2, 1 signer, `CN=Android Debug`, cert SHA-256 `e46aa2e0a4c50d5333c4bf60898297afcc56bf25c891095adba02b5eced83bdd` |
| `android/app/build/outputs/apk/release/app-release-unsigned.apk` | 3 351 414 B (3.35 MB) | `46d611e1a193dee87be785414fc99c34642e6364b665a9cfdb2eef870ee3bb22` | **unsigned** (by design) |

Both files are from `assembleDebug assembleRelease`. My run reported them UP-TO-DATE: sources were unchanged since
the lead's 01:02 build, so these hashes equal the ones in `docs/agents/android-app.md`. The debug build is a
**debug build**. A release you can distribute must be signed with your own key (see android-app.md); its hash will
differ.

## Check table

### 1. Independent math (contract §9–§10)

| # | Check | Result | Evidence |
|---|---|---|---|
| 1.1 | Own implementation written from CONTRACT.md only, without reading `analysis/src/main` or `analysis/reference` | PASS | `qa/independent_math.py` (stdlib only). I read the library's public API in `docs/agents/market-analysis.md` and `Correlation.kt`/`NewsCount.kt` signatures only **after** the Python was written and passing, to wire the comparison. |
| 1.2 | Acceptance: publication mixed 10:03–10:04 = +2 %, R1 = +1 % | PASS | `python3 qa/independent_math.py` → `PASS contract/fixtures/acceptance_example.json`; dump: `"mixed": {"start": "…14:03:00Z", "end": "…14:04:00Z", "return_pct": 2.0}`, `"R": {"1": {"status": "ok", "return_pct": 1.0}}` |
| 1.3 | Acceptance: receipt baseline = 10:06 close (103.3) | PASS | `"baseline_boundary": "2026-03-09T14:06:00Z"`, `"baseline_close": 103.3` |
| 1.4 | Acceptance: not in the live count before 10:05 | PASS | Python: counts 14:03→0, 14:04→0, 14:05→1. Kotlin `acceptanceLiveCountNotBefore1005`: as of 10:05:09.999 `early=[0, 0, 0, 0, 0, 0]`; later only `start=14:05:00Z, count=1` |
| 1.5 | 14 hand-computed edge fixtures (`qa/fixtures/*.json`, made by `make_fixtures.py`; expected values are literals with the arithmetic in comments) | PASS | boundary event, minute precision, date-only (publication suppressed, receipt works), missing end bar plus gap inside, partial bar, window crossing 16:00, story at exactly 16:00:00 and 09:30:00, Pearson <30 pairs, <5 news minutes, constant x, constant y, perfect r = 1 with 5 uncovered minutes, syndicated copy in a later minute. `15/15 fixtures passed` |
| 1.6 | Kotlin library agrees with my fixtures **and** with the Python's full output (all horizons) | PASS (after 1 adjudicated disagreement) | Standalone project `qa/kotlin-check` compiles `../../analysis/src/main/kotlin` as sources (no product build file touched). `./gradlew --no-daemon -p qa/kotlin-check test` → `tests="2" failures="0"`, `AGREE` × 15. First run: 9 disagreements (see the note below). |
| 1.7 | Product test suites (forced rerun with `--rerun`) | PASS | `:analysis:test` 29 tests, 0 failures; `:android:app:testDebugUnitTest` 63 tests, 0 failures (timestamps 2026-12-28T14:57) |

Disagreement note (1.6): for the windows R15/R30/R60 in `cross_1600`, `at_1600_exact` and `at_0930_exact`, the end bar is
beyond the fixture's data. Kotlin returned `crosses_session` because intermediate bars already show the post or regular
session. My first Python returned `unavailable` because it checked only the end bar. The crossing is evidenced by real
bars, so `crosses_session` is the better-informed answer. I adjudicated in Kotlin's favour (no defect) and updated the
Python, which is marked "QA rev 2". A second interpretation point was aligned **before** the comparison: the news count
uses each cluster's earliest receipt ("unique stories first received in each minute"). The `syndicated_late_copy`
fixture covers it.

### 2. Backend flows (real server, `python -m minutelens_api`, 127.0.0.1:8765, no price key)

Start command (from deploy/README.md §9): `MINUTELENS_DB_PATH=<scratch>/minutelens.db MINUTELENS_PORT=8765
MINUTELENS_EGRESS_PROXY=<sandbox proxy> MINUTELENS_SEC_USER_AGENT="MinuteLens-QA qa@example.invalid"
MINUTELENS_NEWS_POLL_S=30 MINUTELENS_WATCH_IDS=XNAS:AAPL,XNAS:MSFT backend/.venv/bin/python -m minutelens_api`.
Driver: `qa/backend_flows.py` (stdlib HTTP; codes come from the real admin CLI; tokens are redacted in all output).

| # | Check | Result | Evidence (`qa/backend-results/*.json`) |
|---|---|---|---|
| 2.1 | Enroll with an admin-CLI code | PASS | `admin enroll --name qa-auth-1` → `POST /v1/auth/enroll` 200, `device_id dev_987eab11d9fd828d`, access expiry +15 min, refresh +30 d |
| 2.2 | Reusing the code is rejected; an unknown code gives the identical error | PASS | both 401 `{"code":"unauthenticated","message":"Invalid or expired enrollment code."}` |
| 2.3 | Refresh rotation and 30 s grace | PASS | R1 → pair 2 (200); R1 again → identical pair 2 (`grace pair identical? true`); R2 → pair 3 |
| 2.4 | Reuse revocation | PASS | an older R1 reused → 401; A3 → 401; R3 → 401; `admin list`: `revoked … (refresh_token_reuse)`; log `security_event=device_revoked … reason=refresh_token_reuse` |
| 2.5 | Logout | PASS | 204, then access 401 and refresh 401; `admin list`: `revoked … (logout)` |
| 2.6 | Expired session | PASS | QA set `access_tokens.expires_ms` to the past for one token (by hash) → 401 `session_expired` "The access token expired; refresh it."; refresh → 200; new access → 200 |
| 2.7 | No token or garbage token | PASS | 401 `unauthenticated` "Authentication required." |
| 2.8 | Admin revoke plus SSE close | PASS | `admin revoke dev_1672c9f3dfc4fab3` → next request 401; the open `/v1/stream` received `data: {"closing":"revoked"}` at t = 15.0 s (revoke at about 3 s) and closed |
| 2.9 | `/v1/status` | PASS | 200; finnhub `configured:false`; sec_edgar, bls_calendar and fed_press `configured:true, healthy:true, mode:"realtime"`; gdelt `mode:"stale"` with outage "provider unavailable" |
| 2.10 | `/v1/calendar` | PASS | 2026-12-24 `early_close` (close 18:00Z), 12-25 `holiday`; 11-26 `holiday`, 11-27 `early_close`; DST: 03-06 open 14:30Z → 03-09 open 13:30Z |
| 2.11 | `/v1/quotes` without a key → `provider_not_configured`, NOT sample data | PASS | 503 `{"code":"provider_not_configured","message":"No price provider is configured on the server…","provider":"finnhub"}`; `/v1/bars` and `/v1/instruments/search` return the same |
| 2.12 | Live SEC/BLS/Fed stories through ingestion | PARTIAL | Over about 10 min of monitor polling (3 runs), the **background** polls recorded coverage `covered` for sec_edgar, bls_calendar and fed_press but produced **0 stories**: the first poll looks back only 15 min. One real story arrived through on-demand ingestion (run 3): `sec_edgar filing "MICROSOFT CORP files Form 8-K: Item 5.07 Shareholder Vote Results"`, `published_at 2026-12-09T21:11:18Z (second)`, **`first_received_at 2026-12-28T14:56:00.874Z`**, url `https://www.sec.gov/Archives/edgar/data/789019/000119312526492053/d189247d8k.htm`, **`links: []`** (see QA-03). BLS and Fed: 0 stories in the windows polled. |
| 2.13 | `/v1/news/search` with `q=` or `ids=` while one provider is slow | **FAIL** | `q=Federal%20Reserve` → **500 `internal` after 30 011 ms**; `ids=XNAS:AAPL` → **500 after 30 014 ms** (QA-01). Same requests with GDELT disabled → 200 in 2 ms and 396 ms. |
| 2.14 | Outage (egress pointed at a dead proxy) | PASS | `/v1/status`: every news provider `healthy:false, mode:"stale"`, outage `{since:"2026-12-28T14:54:29.459Z", message:"provider unavailable"}`; news search 200 with 0 stories and per-feed outages (no substituted data); coverage `outage`/`partial` with gap reasons "not monitored" and "The data provider is unavailable right now." |
| 2.15 | Rate limits | PASS | per device: 119 × 200 then 429 `rate_limited` "Too many requests from this device." `retry_after_s:1` (request 120 in the minute); enroll per IP: attempts 1–4 → 401, attempts 5–7 → 429 "Too many enrollment attempts." `Retry-After: 12`; log `security_event=enroll_lockout` |
| 2.16 | Input limits | PASS | 400 `invalid_input` for: id without MIC, lowercase id, 51 ids, q of 201 chars (200 OK), q with BEL, limit 0 and 201, search limit 51, bad `from`, a 61-day news range, bars >5 trading days, forged cursor, token in query string, 21-digit Last-Event-ID, device_name of 65 chars, unknown field; 17 KB body → 413; `/docs` and `/openapi.json` → 404; foreign Host → 400 |
| 2.17 | Unknown and wrong ticker | PASS (limited) | Without a price key, `XNAS:ZZZZZQ` and wrong-MIC `XNYS:AAPL` both return `provider_not_configured` before any lookup, so the unknown-symbol paths **could not be exercised live**. Ambiguous `XNYS:ALL` news → 200, 0 stories. |
| 2.18 | Stale | NOT RUN live | Needs a stored real quote, which needs a price key. Covered only by unit tests (`test_outage_with_last_real_quote_is_stale_and_flagged`, `test_stale_feed_when_no_update_for_two_intervals`, `test_stream_stale_detection`), all in the 298 passing tests. News `stale` + outage was observed live (2.9, 2.14). |
| 2.19 | Teardown and deletion with documented commands | PASS | `qa/backend-results/teardown.txt`: before, devices 11 / stories 1 / coverage 11; `purge --device` → devices 10, tokens 14→11; `revoke --all --yes` → "revoked 8 device(s)"; `purge --all-caches --yes` → stories 0, coverage 0; `purge`; `wipe --all` → "database deleted", the directory is empty (no `-wal`/`-shm`) |
| 2.20 | No secrets in server logs | PASS | `grep -ciE "mla_|mlr_|ML1-[0-9A-Z]{5}"` over the run-1 log → 0 |
| 2.21 | Backend unit and integration suite | PASS | `.venv/bin/python -m pytest -q` → `298 passed in 10.29s` |
| 2.22 | Docker image / Caddy / Tailscale | NOT RUN | No Docker daemon in the sandbox (as service-api also reports) |

### 3. APK checks

| # | Check | Result | Evidence |
|---|---|---|---|
| 3.1 | `assembleDebug` + `assembleRelease` | PASS | `./gradlew --no-daemon -I android/app/tools/mirror.init.gradle :analysis:test :android:app:assembleDebug :android:app:assembleRelease :android:app:testDebugUnitTest` → `BUILD SUCCESSFUL`, `qa gradle exit=0` (102 tasks up to date) |
| 3.2 | Debug signature | PASS | `apksigner verify --print-certs -v` → `Verifies`, v2 true, `Number of signers: 1`, `CN=Android Debug`, cert SHA-256 `e46aa2e0…3bdd` |
| 3.3 | Release is unsigned | PASS | `apksigner verify -v` → `DOES NOT VERIFY / ERROR: Missing META-INF/MANIFEST.MF`; 0 `META-INF/*.RSA/.SF/.EC` entries |
| 3.4 | Release debuggable=false | PASS | `aapt2 dump badging`: debug shows `application-debuggable`, release does not; `xmltree`: debug `android:debuggable=true`, release has no debuggable attribute (default false) |
| 3.5 | Permissions | PASS | Both: `android.permission.INTERNET` plus the app's own signature-level `app.minutelens.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` (androidx.core). No ACCESS_NETWORK_STATE. |
| 3.6 | Exported components | PASS (release) / note (debug) | Release: only `MainActivity` exported=true; `InitializationProvider` exported=false. Debug additionally exports `androidx.compose.ui.tooling.PreviewActivity` and `androidx.activity.ComponentActivity` (QA-06). |
| 3.7 | Backup and cleartext | PASS | `allowBackup=false`, `fullBackupContent=@xml/backup_rules`, `dataExtractionRules=@xml/data_extraction_rules` (cloud-backup and device-transfer exclude root, file, database, sharedpref, external), `usesCleartextTraffic=false`, NSC `cleartextTrafficPermitted="false"`, system trust anchors only |
| 3.8 | Secret scan: APKs | PASS | Unzipped both APKs and ran `strings -n 8`; grepped AWS/GitHub/OpenAI/Slack/Google-key/private-key/`mla_`/`mlr_`/`ML1-`/`token=`/Bearer patterns → 0 hits; "finnhub" → 0 hits in both; no keystore passwords. The only 20-char lowercase+digit string is a unit table (`mmm2cm2km2mm3cm3km3m`). No backend URL is baked in. |
| 3.9 | Secret scan: repo | PASS | Same patterns over the tree (excluding build, .venv, .gradle) → 1 hit: `backend/tests/prices/prices_helpers.py:16` `FAKE_ALPACA_ENV` (an obviously fake test value). Finnhub-shaped tokens → 0. No `.env`, keystore or `secrets/` files; `local.properties` contains only `sdk.dir` and is gitignored. `deploy/.env.example` has names only. |
| 3.10 | APK size | PASS (info) | debug 39.6 MB (includes ui-tooling and test-manifest), release 3.35 MB (R8 minified + shrunk) |
| 3.11 | Install, update, uninstall, reinstall | **NOT RUN** | No device. Exact adb plan: `qa/device-test-plan.md` (every step marked NOT RUN). |
| 3.12 | Instrumented tests (`src/androidTest`) | NOT RUN | No device or emulator |

### 4. UI flows and screenshots

| # | Check | Result | Evidence |
|---|---|---|---|
| 4.1 | Robolectric UI tests | PASS | `AppFlowsTest` 11/11 (part of 63/63, forced rerun) |
| 4.2 | Real PNG screenshots, Robolectric `GraphicsMode.NATIVE`, 412×915 dp (xhdpi), demo data | PASS | `qa/android-screenshots/src/qa/screens/QaScreenshotTest.kt`, wired by `qa/android-screenshots/qa-screenshots.init.gradle` (adds a test source dir; no product file edited): `./gradlew --no-daemon -I android/app/tools/mirror.init.gradle -I qa/android-screenshots/qa-screenshots.init.gradle :android:app:testDebugUnitTest --tests 'qa.screens.*'` → 2 tests, 0 failures. 25 PNGs, each viewed by QA. |
| 4.3 | Rendering correctness | PASS with notes | No blank or garbled screen. Values on screen match the math: mixed 10:03–10:04 "▲ +2.00% up", "Baseline: close at 10:04 EDT = $102.00", R1 "+1.00%"; receipt "Candle 10:05–10:06 EDT ▲ +0.27% up", "Baseline: close at 10:06 EDT = $103.30". Cosmetic issues: QA-09. |
| 4.4 | Demo isolation when Demo is switched off | **FAIL** | `18-repro-demo-prices-after-demo-off.png`: with `LiveRepository` active and no DEMO banner, Symbol detail still shows **$100.52, "Source demo", the demo candles**, badge "Offline" (QA-02). Probe line: `[18 repro] repository=LiveRepository demo_banner=0 nodes_with_$100.52=1 nodes_with_'Source demo'=1` |

Screenshots (`qa/screenshots/`): `01-watchlist-dark`, `02-symbol-chart-dark`, `02b-symbol-chart-scrolled-dark`
(identical to 02 because the chart was already in view), `03-symbol-list-dark`, `03b-symbol-list-nearby-headlines-dark`,
`04-news-dark`, `05-search-results-dark`, `06-story-top-dark`, `06b-story-reference-switch-dark`,
`07-story-publication-mixed-dark`, `07b-story-publication-returns-dark`, `08-story-receipt-mixed-dark`,
`08b-story-receipt-baseline-dark`, `09-correlation-nova-dark`, `09b-correlation-limitations-dark`,
`10-correlation-test-suppressed-dark`, `11-settings-dark`, `11b-settings-lower-dark`, `12-what-the-server-keeps-dark`,
`13-search-empty-state-dark`, `14-watchlist-light`, `15-symbol-chart-light`, `16-live-not-connected-dark`,
`17-settings-after-demo-off`, `18-repro-demo-prices-after-demo-off` (all `.png`).

### 5. One-handed use and accessibility

| # | Check | Result | Evidence |
|---|---|---|---|
| 5.1 | ≥ 48 dp touch targets | **FAIL (minor)** | Semantics probe (`qa/screenshots/a11y-report.txt`): all enabled clickables on the Watchlist, News, Search, Correlation, Story (lower part) and Privacy screens are ≥ 48 dp, but the segmented buttons measure **191×40 dp** (Regular/Extended, Chart/List, Publication/First receipt) and the Demo switch **52×32 dp** (QA-05) |
| 5.2 | Signs and labels as well as colour | PASS | e.g. "▲ +2.12 (+2.15%) up", "▼ −7.54 (−4.03%) down", "■ 0.00%"; returns "▲ +1.00% up"; benchmark and excess columns carry explicit signs |
| 5.3 | Content descriptions | PASS | 23 `contentDescription` uses; the chart has a summary description (`PriceChart.kt:97`); zoom buttons labelled; tab icons use `contentDescription = null` next to visible text labels (acceptable). No unlabeled clickable found by the probe. |
| 5.4 | List alternative to the chart | PASS | Chart/List toggle; `03-symbol-list-dark.png` shows minute, close, Δ vs prev, volume and status (PARTIAL/final) |
| 5.5 | Demo banner on every demo screen | PASS | Banner present in every demo screenshot 01–15; absent in live mode (16/18) |
| 5.6 | "No matching news in covered sources" | PASS | `NO_NEWS_TEXT` in `NewsCommon.kt:56`; shown in `13-search-empty-state-dark.png` |
| 5.7 | Outage texts | PASS | News: "Outage · Source demo-b unavailable since Mar 9, 13:10:00 EDT — …" (`04-news-dark.png`); live: "Not connected to a backend" problem card with Retry and Open Settings (`16`) |
| 5.8 | One-handed layout | PASS | Primary actions (Add symbols, search field, news filters, correlation chips, Compute) sit in the bottom third above the bottom navigation (screenshots 01, 04, 09, 13) |
| 5.9 | No buy/sell language; not-causal statement | PASS | "Correlation is not causation and not a trading signal." plus the limitations text (`09b`) |
| 5.10 | TalkBack, pinch zoom, real touch | NOT RUN | No device |

## Defects

| ID | Severity | Owner | Summary | Repro |
|---|---|---|---|---|
| **QA-01** | **High** | service-api (`backend/minutelens_api/core.py:339`), news-feed (`providers/news/gdelt.py:65` `TIMEOUT = httpx.Timeout(30.0, connect=30.0)`) | Any `/v1/news/search` with `q=` or `ids=` returns **500 `internal`** after 30 s when one keyword/symbol provider is slow, and the other providers' results are discarded. `asyncio.wait_for(gather(...), timeout=30)` raises an uncaught `TimeoutError`, and GDELT's own 30 s connect timeout with 3 retries cannot finish inside it. The contract wants the outage reported and the other data kept. | Start the backend with default providers where GDELT is unreachable or slow (here, network-blocked). `GET /v1/news/search?q=Federal%20Reserve&limit=20` → 500 `{"error":{"code":"internal","message":"Internal error.","retryable":true}}` in 30 011 ms; server log: `unhandled error on /v1/news/search: TimeoutError` (core.py:325 → gdelt.py:87). With `MINUTELENS_NEWS_PROVIDERS=sec_edgar,bls_calendar,fed_press` → 200 in 2 ms. Expected: 200 with stored stories and `feeds[gdelt].outage` set. |
| **QA-02** | **High** | android-app (`ui/screens/Symbol.kt:123` and `:169-180`) | **Demo prices leak into live mode.** After Demo mode is turned off, a Symbol detail screen from the back stack keeps the demo quote, bars, stories and instrument (`q ?: it.quote`, `page?.bars … ?: it.bars`, `… ?: it.stories`, `… ?: it.instrument`) and labels them "Offline" with no DEMO banner. This breaks "Keep demo data isolated" and shows sample prices outside Demo. | UI only (`QaScreenshotTest.demoOffViaSettingsUiThenBackToSymbol`): Demo on → Watchlist → tap TEST → Settings tab → tap the Demo switch (off) → Watchlist tab. The screen shows "$100.52 … Source demo … Offline" and demo candles (`qa/screenshots/18-repro-demo-prices-after-demo-off.png`). Expected: state cleared on repository change (or when `isDemo` flips), so the screen shows only "Not connected to a backend". |
| **QA-03** | Medium | service-api (`ingest.py:64-79` `seed_instruments`), news-feed (matching) | With no price key the instrument universe is empty, so **every story has `links: []`**. `ids=` news search, the "linked stocks" view and correlation then find nothing, even for a filing carrying CIK and provider symbol. The universe is also seeded only from `MINUTELENS_WATCH_IDS` and instrument searches, not from phone watchlists. | Run 3: the live story `MICROSOFT CORP files Form 8-K` has `cik 0000789019`, `provider_symbols ["MSFT"]`, `links []`; `GET /v1/news/search?ids=XNAS:MSFT&from=2026-12-01T00:00:00Z&to=2026-12-28T23:59:59Z` → 0 stories, while the same story is returned without `ids`. `instruments` table count = 0. |
| QA-04 | Low | news-feed / service-api (`ingest.py:87`, `config.py:64` `news_lookback_s = 15*60`, not read from env) | A fresh server backfills only 15 min of news, so the News view starts empty and stays empty until something new is published. In about 10 min of polling, 0 SEC/BLS/Fed stories arrived through background polling. | Start a fresh DB; poll for 10 min; `stories` count stays 0 while coverage shows `covered`. |
| QA-05 | Low | android-app (`Symbol.kt:229-237`, `StoryDetail.kt:167-169`, `Settings.kt:174`) | Touch targets under 48 dp, contrary to android-app.md's "at least 48 dp": SegmentedButtons are 40 dp tall and the Demo Switch is 32 dp tall. Compose may widen the hit area, but layout and semantic size are below spec. | `qa/screenshots/a11y-report.txt` lines `SMALL TARGET 191x40 dp tag='session_extended'` … and `52x32 dp tag='demo_switch'` |
| QA-06 | Low | android-app (`build.gradle.kts` `debugImplementation(ui-tooling, ui-test-manifest)`) | The **debug** APK, the only installable build today, exports `androidx.compose.ui.tooling.PreviewActivity` and `androidx.activity.ComponentActivity` (`exported=true`). Other apps on the phone can launch them. The release build is clean. | `aapt2 dump xmltree --file AndroidManifest.xml app-debug.apk` → activity lines 46 and 75 `exported=true` |
| QA-07 | Low | service-api | The TrustedHost rejection returns plain text `Invalid host header` (400), not the §7 JSON error envelope. | `GET /v1/status` with `Host: evil.example` |
| QA-08 | Cosmetic | service-api (validation message) | A >5-trading-day bars request is rejected (correct), but the message says "The range may span at most 9 days." | `GET /v1/bars?id=XNAS:AAPL&from=2026-12-01T14:30:00Z&to=2026-12-20T15:00:00Z` |
| QA-09 | Cosmetic | android-app | The ACME watchlist row loses its MIC ("Acme Industrial Holdings ·"); the "PARTIAL" chart tag is clipped at the right edge; "Only 1 news-bearing minutes" (plural). | Screenshots 01, 02, 10 |

Observations, not defects:
- After rotation the previous access token stays valid until its 15-minute expiry. The contract does not require
  revoking it.
- `/v1/calendar?from=D&to=D` is rejected ("'to' must be after 'from'"), so a single day needs `to=D+1`.
- One GDELT failure was logged as `ProviderError (invalid_input)` (14:50:02) while the host was simply unreachable.
  All the others were `provider_unavailable`.
- `MINUTELENS_GDELT_ENABLED` exists in `.env.example`, which gives operators a switch for QA-01's trigger. It is not a
  fix.

## Not verified (and why)

- Install, update, uninstall and reinstall, instrumented tests, TalkBack, pinch and touch on the phone: no device or
  emulator. The plan is in `qa/device-test-plan.md`.
- Live Finnhub prices, recorded bars, stale quotes, unknown and wrong ticker lookup: no Finnhub key here (unit tests
  only).
- GDELT live: network-blocked. Docker, Caddy and Tailscale deployment: no Docker daemon.
- The release APK at runtime (R8 + kotlinx.serialization keep rules): it is unsigned, and there is no device.

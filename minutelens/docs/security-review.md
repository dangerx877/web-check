# MinuteLens security review

Reviewer: security-review agent. I had read-only access to code and wrote only this file and
`docs/agents/security-review.md`. Fixes go through the lead to the owning agent.

---

## Phase 1: design review (2026-12-28)

### Scope and inputs

What I reviewed: `docs/REQUIREMENTS.md` (especially "Security and privacy"), `contract/CONTRACT.md` v1,
`backend/minutelens_api/providers/base.py`, `docs/agents/README.md`, the root Gradle files and `.gitignore`.

When I reviewed, nobody had written any implementation code yet. `android/` did not exist and `backend/` had only
`base.py` plus a local `.venv` containing fastapi, uvicorn, httpx and websockets. So this review covers the design and
contract. It does not review code. Phase 2 will review the code.

**Guidance used** (I checked the dates on 2026-12-28):

| Source | URL | Notes |
|---|---|---|
| Android security-crypto release notes | https://developer.android.com/jetpack/androidx/releases/security | Fetched. Since 1.1.0-alpha07 / 1.1.0-beta01, "all APIs" are **deprecated in favour of platform APIs and direct use of Android Keystore". Stable 1.1.0 shipped 2025-07-30. The page was last updated 2026-12-02, and there is no newer security-crypto release. |
| Android backup best practices | https://developer.android.com/privacy-and-security/risks/backup-best-practices | Fetched. Use `dataExtractionRules` on API 31+ and `fullBackupContent` on ≤ 30. "If the `<device-transfer>` [section] is not set, all the application data will be transferred during a D2D migration." |
| Android 12 backup behaviour change | https://developer.android.com/about/versions/12/behavior-changes-12#backup-restore | For apps targeting 31+, `allowBackup="false"` turns off cloud backup but **not** device-to-device transfer. |
| Auto Backup config syntax | https://developer.android.com/identity/data/autobackup | |
| Network Security Configuration | https://developer.android.com/privacy-and-security/security-config | Fetched. Targets 28+ default to no cleartext and system CAs only. Pinning requires a backup pin, and pin expiry "may enable attackers to bypass". CT is opt-in on API 36 and on by default for apps targeting API 37. |
| Android Keystore | https://developer.android.com/privacy-and-security/keystore | |
| Exported components | https://developer.android.com/privacy-and-security/risks/android-exported | |
| Unsafe intents and deep links | https://developer.android.com/privacy-and-security/risks/unsafe-use-of-deeplinks | |
| Log info disclosure | https://developer.android.com/privacy-and-security/risks/log-info-disclosure | |
| WebView risks (we avoid WebView entirely) | https://developer.android.com/privacy-and-security/risks/unsafe-uri-loading | |
| R8 / app optimization | https://developer.android.com/topic/performance/app-optimization/enable-app-optimization | |
| App signing | https://developer.android.com/studio/publish/app-signing | |
| OWASP MASVS v2.1 / MASTG | https://mas.owasp.org/MASVS/ , https://mas.owasp.org/MASTG/ | See the note below. |
| OWASP ASVS 5.0.0 | https://owasp.org/www-project-application-security-verification-standard/ | See the note below. |
| OAuth 2.0 Security BCP (RFC 9700, Jan 2025), §4.14 refresh token protection | https://www.rfc-editor.org/rfc/rfc9700 | Basis for refresh-token rotation and reuse detection. |
| Gradle dependency verification / locking | https://docs.gradle.org/current/userguide/dependency_verification.html , https://docs.gradle.org/current/userguide/dependency_locking.html | |
| pip-audit, OSV-Scanner | https://github.com/pypa/pip-audit , https://google.github.io/osv-scanner/ | |
| Tailscale HTTPS certificates | https://tailscale.com/kb/1153/enabling-https | Tailnet machine names show up in public CT logs. |
| defusedxml | https://github.com/tiran/defusedxml | |

> Note: the sandbox's network policy blocks `owasp.org` and `mas.owasp.org`, so I could not fetch them on 2026-12-28.
> I cite MASVS v2.1 control IDs (MASVS-STORAGE/CRYPTO/AUTH/NETWORK/PLATFORM/CODE/RESILIENCE/PRIVACY) and ASVS 5.0.0
> chapter names (V1 Encoding & Sanitization, V2 Validation & Business Logic, V4 API & Web Service, V6 Authentication,
> V7 Session Management, V8 Authorization, V9 Self-contained Tokens, V11 Cryptography, V12 Secure Communication,
> V13 Configuration, V14 Data Protection, V15 Secure Coding & Architecture, V16 Security Logging & Error Handling)
> from memory. I deliberately did not cite individual requirement numbers. Phase 2 should recheck these citations if
> the host is allowed. I fetched the Android pages above live.

### Architecture as I understand it

```
[Samsung phone: Compose app] --HTTPS + Bearer access token (15 min)--> [MinuteLens backend (FastAPI)] --HTTPS, allow-listed hosts--> [price + news providers]
   tokens: Keystore AES-GCM                                                  provider keys: env / Docker secrets
   watchlist: local DB                                                       SQLite: devices, token hashes, caches, coverage
   demo data: bundled, phone-only                                            admin CLI: enrollment codes, revoke
```

Trust boundaries:
1. phone ↔ network
2. network ↔ backend
3. backend ↔ providers
4. provider content (news text/URLs) ↔ phone UI
5. operator shell ↔ backend data

### Threat model (STRIDE)

**Assets:**
- **A1** provider API keys
- **A2** device access/refresh tokens and enrollment codes
- **A3** watchlist and search interests (privacy)
- **A4** server data: caches, device registry, logs
- **A5** integrity of displayed prices/news/timestamps (the user makes decisions on them)
- **A6** release signing key
- **A7** provider quota and money

| Actor | S (spoofing) | T (tampering) | R (repudiation) | I (info disclosure) | D (denial of service) | E (elevation of privilege) |
|---|---|---|---|---|---|---|
| **Lost or stolen phone** (locked or unlocked) | Reuses stored tokens as the device | — | Owner can't tell which device acted unless requests are attributed by device_id | Watchlist and cached news on the device; tokens if extracted (Keystore makes the key non-exportable, but an unlocked phone can use it) | — | Uses the phone's session to burn provider quota (A7) |
| **Network attacker** (café Wi-Fi, hostile DNS) | Fake backend through a mis-issued cert or user-installed CA; phishing the enrollment URL | Changes prices/news in transit if TLS is weak | — | Tokens or enrollment code in transit; SNI shows the backend hostname | Blocks traffic. The app must show `offline` and **not** switch to demo | — |
| **Malicious news content** (headline, summary, URL, publisher) | Look-alike URLs (IDN, userinfo `https://bank.com@evil`), bidi text making headlines mislead | Markup or escape sequences that try to break rendering or logs | — | Tracking links once opened | Huge or deeply nested payloads, regex/HTML-parser blowups, XML entity bombs | Intent/scheme injection (`intent:`, `javascript:`), SQL/FTS injection through stored text, terminal escapes in the CLI |
| **Compromised or misbehaving provider response** | — | False prices or timestamps; NaN/negative values; redirects to other hosts | — | Redirect leaks API key (query-string keys) to another host | Decompression bombs, slow-loris responses, unbounded pagination | — |
| **Other enrolled devices** | Acts as another device | Revokes another device | Actions not attributable to a device | Reads another device's session data (there is little per-device data) | Refresh storms, stream floods | Reaches admin functions over HTTP |
| **Internet scanner** (if the backend is public) | Brute-forces enrollment codes, guesses tokens | — | — | `/docs`, `/openapi.json`, stack traces, `/v1/status` provider list | Hammers auth/stream endpoints | Exploits outdated dependencies |
| **Operator** (the user, or anyone with the server shell) | — | Edits the DB | No audit trail | Reads all server data and keys (inherent; must be disclosed) | — | — |
| **Supply chain** (Gradle/PyPI deps, CI) | — | Malicious dependency version | — | Secrets in CI logs | — | Code execution at build time |

The findings below cover each cell that applies.

### Key design decisions (recommendations)

1. **Deployment: private network, with TLS on top.** This is the safest option for a single user.
   - Run the backend reachable **only over Tailscale or a WireGuard private network**, and still serve **HTTPS with a
     publicly trusted cert**. `tailscale cert` issues a Let's Encrypt cert for `host.tailnet.ts.net`, so the phone's
     normal CA checks pass with no custom trust anchors and no cleartext exception.
   - This removes the internet-scanner actor entirely: no exposed port, no brute force, no 0-day scanning. The
     WireGuard layer adds device-level authentication under the app's own token auth.
   - Cost: the phone needs the Tailscale app, and the tailnet hostname is published in CT logs, which is acceptable
     and should be documented.
   - Fallback: public HTTPS through a reverse proxy (Caddy/nginx with ACME) works if the user does not want Tailscale.
     Then the auth-endpoint rate limits and enrollment-code entropy below are **mandatory, not optional**.
   - Never use plain HTTP, even over the tailnet. The requirement is "authenticated HTTPS", and the app's network
     config forbids cleartext.
2. **Certificates: normal CA validation plus CT. No pinning.**
   - With ACME certs that rotate every ≤ 90 days (and moving to shorter lifetimes), pinning a leaf or intermediate
     risks locking the user out.
   - The only user is also the operator, and the network-attacker risk is covered by system-CA-only trust plus the
     private network.
   - Set `<certificateTransparency enabled="true"/>` in `base-config`. It takes effect from API 36 and is the default
     at API 37. Do not trust user CAs in release builds.
   - Revisit pinning only if the backend gets a stable self-managed key. Even then, pin the SPKI with a backup pin and
     no expiry, per the NSC doc.
3. **Token storage: direct Android Keystore AES-256-GCM** (the contract's choice) is the right call.
   - EncryptedSharedPreferences / `security-crypto` is deprecated (all APIs, since 1.1.0) and must not be used.
   - DataStore + Tink (Android Keystore–wrapped keyset) is an acceptable alternative, but it adds a dependency and
     brings no benefit for two small strings.
   - Store the ciphertext in Preferences DataStore under `noBackupFilesDir` or a dedicated file that the backup rules
     exclude.
4. **Opaque server tokens.** Use 256-bit random opaque tokens, stored server-side only as SHA-256 hashes, rather than
   JWTs. Revocation and logout then take effect immediately with no deny-list, and there is no `alg` confusion (ASVS
   V7/V9).
5. **No LLM anywhere.** Matching, clustering and analysis are deterministic, and no component should add an LLM,
   summarizer or agent. News text is data. It is never executed or interpreted, and nothing may act on instructions
   inside it. If the lead ever wants AI summaries, that needs a new review: prompt-injection isolation, no tools, and
   output rendered as untrusted text.

### Findings

Severity:
- **High**: must be fixed before the first live data or APK handoff.
- **Med**: fix before release.
- **Low**: recommended hardening.
- **Info**: confirmation or decision record.

| ID | Sev | Component | Finding | Required change (acceptance criteria) | Owner |
|---|---|---|---|---|---|
| SR-01 | High | Enrollment (`/v1/auth/enroll`, admin CLI) | The contract fixes neither the code's entropy nor its format, nor any attempt limit. A 6–8 digit code is brute-forceable within its 10-minute life on a public endpoint. | Generate the code with `secrets` at **≥ 100 bits**, e.g. 20 Crockford-base32 chars shown as `XXXXX-XXXXX-XXXXX-XXXXX`, case-insensitive with hyphens ignored. Store only `SHA-256(code)`. Consume atomically: `UPDATE … SET used_at=now WHERE hash=? AND used_at IS NULL AND expires_at>now`, then check that exactly one row changed. Compare in constant time. Return one generic `unauthenticated` ("invalid or expired code") whether the code is unknown, used or expired. Limit to ≤ 5 failed enrolls per IP per 10 min and ≤ 20 per hour globally, with a lockout logged. The CLI prints the code once and never logs it. Allow at most 3 outstanding codes, plus `codes revoke`. | service-api |
| SR-02 | High | Token format and storage (server) | The contract does not say whether tokens are opaque or JWT, nor how they are stored. JWT access tokens cannot be revoked within their 15 minutes, which conflicts with "revocable sessions" and lost-phone response. | Lead adds to contract §8: access and refresh tokens are **opaque**: `secrets.token_urlsafe(32)` with prefixes `mla_` / `mlr_` so they are easy to find in leak scans. The server stores only SHA-256 hashes, along with `device_id`, `family_id`, `generation`, `expires_at` and `revoked_at`. Every request looks up the hash, and logout or revoke is effective on the next request. | lead, service-api |
| SR-03 | Med | Refresh rotation and reuse detection | "Reuse revokes the whole device" is correct per RFC 9700 §4.14, but concurrent refreshes from the app (two coroutines after a 401, or SSE and REST together) will falsely trigger reuse and log the user out. Also, the 30-day sliding refresh has no absolute cap. | Server: rotate atomically inside a transaction. Presenting a non-current generation of a family revokes that family and all its access tokens, and logs `security_event=refresh_reuse device_id=…`. Absolute session lifetime is **90 days from enrollment**, after which the user re-enrolls (ASVS V7). Phone: route every refresh through a single process-wide `Mutex`/single-flight. Retry the original request once with the new token. On `session_expired` or `unauthenticated` from refresh, clear tokens and show the sign-in screen, **never Demo**. Test both: (a) parallel refresh triggers no reuse; (b) replaying an old refresh revokes the family. | service-api, android-app |
| SR-04 | Med | SSE `/v1/stream` auth | A long-lived stream authenticated once at connect keeps running after the access token expires or the device is revoked (lost phone). Putting tokens in query strings, which some SSE clients do, would leak them into access logs. | Authenticate only with `Authorization: Bearer`. Reject `?access_token=` with 400. The server records the token's `expires_at` and closes the stream at expiry, or within ≤ 60 s of revocation (recheck on each heartbeat). The phone reconnects with a fresh token and `Last-Event-ID`, then backfills via `/v1/bars`. Limits: ≤ 2 concurrent streams per device, `ids` ≤ 50 (same regex as SR-10), heartbeat every 15–30 s, `Last-Event-ID` ≤ 64 chars matching `[A-Za-z0-9:_-]`, and a resume buffer bounded by time (e.g. 10 min) rather than unbounded. Streams stop when the app goes to background (no background polling or FGS). | service-api, android-app |
| SR-05 | High | Backend exposure / deployment | Nothing yet stops uvicorn from listening on `0.0.0.0:8000` over plain HTTP on a public host, and nothing turns off FastAPI's `/docs`, `/redoc`, `/openapi.json`. | Bind uvicorn to `127.0.0.1` behind Caddy/`tailscale serve`, or to the tailnet IP only. TLS terminates at a proxy with an ACME cert, TLS ≥ 1.2. Set `docs_url=None, redoc_url=None, openapi_url=None` in production. Add no CORS middleware (no browser clients). Use `TrustedHostMiddleware` with the configured hostname. Expose an unauthenticated `/healthz` that returns only `ok` and is reachable only locally. `/v1/status` requires auth. Errors never contain stack traces. The Docker container runs as non-root with a read-only root FS and data on a volume with mode 0700. The deploy docs recommend Tailscale (decision 1) and document the public-proxy fallback. | service-api |
| SR-06 | High | Egress allow-list (backend) | `PriceProvider.hosts` / `NewsProvider.hosts` exist, but nothing enforces them yet. Adapters receive an `httpx.AsyncClient` from the core and could also build their own. Following redirects would let a provider, or a compromised one, send requests (and query-string API keys) to arbitrary hosts. | Core builds **one** shared `httpx.AsyncClient` with `follow_redirects=False`, `verify=True` (default certifi; never `False`), explicit timeouts (connect 5 s, read 15 s, overall budget per call), `limits`, and a request event hook or custom transport that **rejects** any request whose scheme isn't `https`, whose port isn't 443, or whose host isn't in the union of `hosts` of enabled providers. Rejections are logged and counted. Adapters must use only the injected client, and a unit test greps adapters for `httpx.AsyncClient(` / `requests` / `urllib`. A 3xx from a provider is treated as `provider_unavailable`. Optional defence in depth: firewall egress at the container or host level to 443 only. | service-api (enforcement), price-feed, news-feed (comply; declare complete `hosts`) |
| SR-07 | High | Secrets in logs | httpx logs `HTTP Request: GET <full URL>` at INFO. Many affordable market-data APIs take the key as a query parameter (`apikey=`, `token=`). uvicorn's access log records query strings. Tracebacks can include headers. | Set the `httpx`/`httpcore` loggers to WARNING. Add a logging filter that redacts `(api[_-]?key|token|apikey|access_token|refresh_token|enrollment_code|secret|password)=[^&\s]+` and `Authorization: …` in every record. Prefer header-based auth where the provider supports it (document per provider). Never log request bodies of `/v1/auth/*`. Attribute requests by `device_id` or the first 8 hex chars of the token hash, never the token. Add a test that captures logs during an adapter call carrying a dummy key `TESTSECRET123` and asserts it never appears. Phone: never `Log.*` tokens, codes or URLs with credentials. Strip `Log.v/d/i` in release with R8 `-assumenosideeffects`. No crash-reporting or analytics SDK. | service-api, price-feed, news-feed, android-app |
| SR-08 | Med | Phone token encryption details | The contract says "Keystore AES-GCM" without the parameters that matter. | Key: `KeyGenParameterSpec` with alias `minutelens_token_key_v1`, `PURPOSE_ENCRYPT|DECRYPT`, `BLOCK_MODE_GCM`, `ENCRYPTION_PADDING_NONE`, 256-bit, `setRandomizedEncryptionRequired(true)` (Keystore generates the IV; store IV‖ciphertext). Use `setIsStrongBoxBacked(true)` with a fallback when `StrongBoxUnavailableException` is thrown. Use AAD = `"minutelens/tokens/v1|" + device_id`. Do **not** require user auth per use; it would break refresh during a session. `setUnlockedDeviceRequired(true)` (API 28+) is acceptable, because the app does no background work. Any `KeyPermanentlyInvalidatedException`, `AEADBadTagException` or missing key (e.g. after restore or transfer) counts as signed out: delete blob and key, then show enrollment. Never fall back to plaintext storage. **Do not use `androidx.security:security-crypto` (EncryptedSharedPreferences/EncryptedFile); it is deprecated.** | android-app |
| SR-09 | Med | Backup and device transfer | Contract §11 says "`allowBackup=false`, **or** backup rules exclude all data". On targetSdk ≥ 31, `allowBackup=false` does not stop device-to-device transfer, so the "or" is insufficient. | Manifest: `android:allowBackup="false"` **and** `android:dataExtractionRules="@xml/data_extraction_rules"` (API 31+), whose `<cloud-backup>` and `<device-transfer>` each `<exclude>` the domains `root`, `file`, `database`, `sharedpref` and `external`. **Also** set `android:fullBackupContent="@xml/backup_rules"` with the same exclusions for API ≤ 30. Tokens would fail to decrypt on another device anyway (SR-08), but they must not leave the device. Lead decision: whether the watchlist may be transferred. My recommendation is to exclude it too, which keeps things simple and matches "local by default". The lead corrects the contract wording. Release QA checks with `adb shell bmgr backupnow` / `adb backup` that nothing is produced. | lead, android-app |
| SR-10 | Med | Input limits (all endpoints) | §8 limits `ids` ≤ 50 and bars ≤ 5 days but doesn't set other bounds. Unbounded `q`, `limit`, `cursor`, `device_name` and date ranges enable DoS, cache-key explosion and provider-quota burn. | Add an input-limits table to the contract and enforce it with Pydantic, returning `invalid_input` on violation:<br>• `instrument_id` matches `^[A-Z]{4}:[A-Z0-9][A-Z0-9.\-]{0,11}$`<br>• `q` is 1–100 chars, NFC, control chars rejected<br>• `limit` is 1–100, default 25<br>• `cursor` is opaque, HMAC-signed by the server, ≤ 256 chars<br>• `kinds` and `sources` are members of enums or configured lists<br>• `from`/`to` are RFC 3339, `from < to`, news range ≤ 31 days, calendar ≤ 366 days, `/v1/coverage` ≤ 31 days<br>• `min_relevance` is 0..1<br>• `device_name` is 1–64 printable chars<br>• request body ≤ 8 KiB<br>• unknown JSON fields are rejected on `/v1/auth/*`<br>Rate limits per device: e.g. 120 req/min overall, 30/min on search, refresh ≤ 10/hour. Add a per-device daily provider-call budget so a stolen token can't burn paid quota (A7). Return `rate_limited` with `retry_after_s`. | lead (contract), service-api |
| SR-11 | Med | Outbound query construction | `q` and symbols from users get forwarded to providers. String-building URLs would allow parameter or path injection (`q=x&apikey=…`, `../`) to other provider endpoints. | Adapters pass user values only through httpx `params=`, or through path segments that are validated against the SR-10 regex and percent-encoded. Never use f-string URLs with user input. Add a unit test with `q="a&b=c/../d#e"` that asserts the query is encoded. | price-feed, news-feed |
| SR-12 | Med | SSRF via article URLs | Story `url` and `syndicated[].url` are attacker-influenced. Any server-side fetch (link previews, redirect resolution such as Google News `rss/articles/...`, favicons, OG images, full-text extraction) would be SSRF and would leak the server IP. | The backend **never** fetches, resolves or prefetches article URLs. They are stored and returned as opaque validated strings. If a provider gives only a redirector URL, return it as-is, with its host shown in the UI. SR-06 also blocks such fetches because article hosts aren't on the allow-list. news-feed documents this in `docs/providers-news.md`. | news-feed, service-api |
| SR-13 | Med | URL validation and opening (backend + phone) | The contract says "https only" but doesn't define the validation. Without it the app is open to look-alike URLs (userinfo, IDN homographs, control chars) and non-http schemes (`intent:`, `javascript:`, `file:`, `content:`). | Apply the same rule on the backend (drop the link and keep the story) and again on the phone (defence in depth): parse with a real URL parser; scheme must be exactly `https`; host present and not an IP literal; **no userinfo**; port absent or 443; length ≤ 2 048; no whitespace or control chars; convert the host to punycode, and if it differs from its Unicode form, show the punycode. Phone: links open **only on an explicit tap** of an "Open original at ‹host›" control. Use `Intent(ACTION_VIEW, uri).addCategory(CATEGORY_BROWSABLE)` (or Custom Tabs, which adds a dependency) to the default browser. **No WebView anywhere** in the app. No `Intent.parseUri`. Catch `ActivityNotFoundException`. | news-feed, service-api, android-app |
| SR-14 | Med | Untrusted text rendering (Compose) | Headlines, summaries, publisher names, `links[].reason` and `outage.message` come from third parties. HTML interpretation, autolinking or bidi tricks could mislead the user or create clickable links. | Backend: strip HTML with a real parser (e.g. `html.parser`/`selectolax`/`lxml.html` text extraction, not regex), unescape entities **once**, strip C0/C1 control chars, zero-width chars and bidi overrides/isolates (U+200B–U+200F, U+202A–U+202E, U+2066–U+2069, U+FEFF), NFC-normalize, collapse whitespace, truncate to 500/4 000 **after** cleaning, and cap the raw input at 64 KiB before parsing. Phone: render with `Text(String)` only. Never use `AnnotatedString.fromHtml`, `HtmlCompat.fromHtml`, `Html.fromHtml`, `Linkify`, `autoLink`, `LinkAnnotation` or `ClickableText` on provider text. Apply the same bidi/control-char stripping on the phone too. The only clickable element is the SR-13 control. Test fixtures should include `<script>`, `<a href=javascript:>`, `&lt;b&gt;`, RLO characters and a 1 MB headline. | news-feed, android-app |
| SR-15 | Med | XML/RSS/Atom parsing | Several affordable news sources (SEC EDGAR Atom, press-wire RSS, central-bank and BLS release feeds) are XML. Stdlib XML parsers are exposed to entity-expansion and resource bombs. | Parse XML only with `defusedxml` (or `feedparser` on top of a size-capped body, checking that it does not resolve external entities). Cap response bodies (SR-16). Never use `lxml` with `resolve_entities=True` or `load_dtd`. | news-feed |
| SR-16 | Med | Compromised or malformed provider responses | Responses are untrusted. Risks: decompression bombs (httpx decodes gzip transparently), slow drip, invalid numbers, timestamps out of range. | Stream the body and abort past a decoded-size cap (e.g. 10 MiB for bars, 5 MiB for news). Validate with Pydantic or strict schemas: prices finite and > 0, `high ≥ max(open, close)`, `low ≤ min(open, close)`, volume ≥ 0 integer, timestamps within [2000-01-01, now + 1 day], minute-aligned bar starts. Drop invalid records and count them in `/v1/status`, without inventing replacements (consistent with the "never fill" rule). Never pass provider JSON straight through to the phone. Re-serialize only contract fields. | price-feed, news-feed |
| SR-17 | Med | Server data retention / privacy disclosure | "Keep the watchlist local by default" is only partly true: `/v1/quotes?ids=`, `/v1/stream?ids=` and news searches show the server, and the providers, which symbols and topics the user cares about. The server also keeps caches, device records and logs. | `docs/` (and an in-app "What the server keeps" screen in Settings) must state: server stores device name, enroll time, last-seen time, token hashes, cached bars/quotes/news (with retention, e.g. news 90 days, bars per provider ToS), coverage records, and logs with rotation ≤ 14 days. Log access **without query strings**, or record only the path template. The server does **not** persist per-device symbol or query history beyond the in-memory rate-limit window. Providers see the symbols and queries the backend forwards. Add an admin CLI `purge --device <id>` and `purge --all-caches`. | service-api, android-app, lead |
| SR-18 | Med | Sign-out and data deletion semantics | The requirement asks for "data deletion and sign-out", but no semantics are defined. | **Sign out:** call `/v1/auth/logout` (best effort, 5 s timeout), then **always** delete the token blob and the Keystore key alias and cancel streams, then show enrollment. Watchlist is kept. **Delete all data:** sign out, then clear Room/DataStore (watchlist, settings, caches), `cacheDir` and the Keystore alias, then show first-run. It needs one confirmation dialog. Server: logout revokes the device's token family. Admin CLI: `devices list`, `devices revoke <id>`, `devices revoke --all` (lost phone). Uninstall and "Clear storage" also remove Keystore keys; document this. QA tests that after sign-out the old refresh token gets `unauthenticated` from the server. | android-app, service-api |
| SR-19 | Med | Release build configuration | Nothing exists yet. The requirement says signing must stay under the user's control and keys must stay out of the repo and logs. | Release build type: `isMinifyEnabled = true`, `isShrinkResources = true`, `isDebuggable = false` (the default; assert it in a test or check the merged manifest), no `android:usesCleartextTraffic`, `networkSecurityConfig` with `base-config cleartextTrafficPermitted="false"`, system trust anchors only, CT enabled, and `debug-overrides` only if needed. Read signing config from `keystore.properties` or env vars **outside the repo**. Do not commit a debug-signed "release". Set no backend URL and no default credential in `BuildConfig`. The user types the URL and code. `.gitignore` adds `keystore.properties`, `*.p12`, `*.pem`, `*.key`, `secrets.*`, `release/`. Verify with `apksigner verify --print-certs -v` (v2/v3) and publish the SHA-256 of the APK and of the signing cert. CI (if any) never echoes secrets and uses masked variables. Before handoff, run a secret scan over the repo and APK (e.g. `gitleaks` or `trufflehog`, plus `strings`/`apkanalyzer` over `classes*.dex` for key-like patterns). | android-app, lead |
| SR-20 | Med | Dependency supply chain | Root Gradle files already restrict `google()` to `com.android`/`com.google`/`androidx` groups and set `FAIL_ON_PROJECT_REPOS`, which is good. There is no verification metadata, no lockfiles, no Python pinning, and the Gradle wrapper checksum is not checked. | Gradle: `gradle --write-verification-metadata sha256` → commit `gradle/verification-metadata.xml`. Turn on `dependencyLocking { lockAllConfigurations() }` and commit lockfiles. Set `distributionSha256Sum` in `gradle-wrapper.properties`. Python: pin with hashes (`uv lock` or `pip-compile --generate-hashes`) and install with `--require-hashes`. Docker base image pinned by digest. Scanning: run `osv-scanner` over Gradle lockfiles and the Python lock (one tool for both ecosystems), plus `pip-audit`. OWASP dependency-check is optional: it is slow and needs an NVD API key. Keep the dependency set minimal: no analytics, ads or crash SDKs, and no WebView libraries. Record results in Phase 2. | lead, service-api, android-app |
| SR-21 | Low | Permissions and merged manifest | The intent is INTERNET only, but libraries can add permissions and components (WorkManager adds `RECEIVE_BOOT_COMPLETED`, `WAKE_LOCK`, `FOREGROUND_SERVICE`; others add more). | Declared permissions: `INTERNET`, and optionally `ACCESS_NETWORK_STATE` for the offline indicator. **No `POST_NOTIFICATIONS`** (no notifications in v1), no FGS, no location/camera/contacts/accessibility/device-admin. Enrollment uses paste or typed input, so no CAMERA permission. If QR is ever wanted, use the Google code scanner, which needs no CAMERA permission. Do not use WorkManager; nothing needs background work. Inspect `build/intermediates/merged_manifests/release/AndroidManifest.xml`, remove anything unexpected with `tools:node="remove"`, and attach the merged manifest to the QA report. | android-app |
| SR-22 | Low | Exported components / intents | — | Only the launcher `MainActivity` has `exported="true"`, with only the MAIN/LAUNCHER filter. No custom schemes, deep links or App Links in v1. Every other component has `exported="false"`. No `FileProvider` unless needed (then not exported, and with narrow paths). The app never acts on incoming intent extras. | android-app |
| SR-23 | Low | Enrollment phishing / relay | The user types a backend URL and a code separately. If tricked into typing an attacker URL, they send the code to the attacker, who can relay it to the real server within 10 minutes. | The admin CLI prints one **enrollment string** containing both the URL and the code (e.g. `https://host.tailnet.ts.net/#ML1-XXXXX-…`). The app parses it, shows the host for confirmation before sending, and requires https. Optionally the CLI also prints the server's cert SPKI hash so the user can compare. Private-network deployment (decision 1) makes relay impractical anyway. | service-api, android-app |
| SR-24 | Low | Admin CLI terminal injection | `device_name` (chosen by the client) and provider error strings get printed in the operator's terminal and could contain ANSI/OSC escape sequences. | Escape non-printables (`repr`-style) before printing in the CLI and logs. The SR-10 printable-only rule for `device_name` also applies. | service-api |
| SR-25 | Low | Local search over cached news (SQLite FTS) | If the backend uses SQLite FTS5 `MATCH` with raw `q`, FTS query syntax (`NEAR`, `*`, column filters, unbalanced quotes) can cause errors or expensive queries. | Use parameterized SQL everywhere. Tokenize `q` and quote each term as an FTS string (`"term"`) before `MATCH`. Return `invalid_input` on parse errors, never a 500. | service-api, news-feed |
| SR-26 | Low | Demo mode integrity | A server or network response must not be able to make the phone show demo data or label live data as demo (A5). | `mode=demo` is set only by the phone's explicit Demo toggle. If the server sends `mode` values `demo` or `offline`, the phone rejects them and treats the response as malformed. Demo data lives in a separate module or DB and is never merged into the live caches. A persistent "DEMO" banner shows while it is on. A connection failure shows `offline` and never demo. | android-app |
| SR-27 | Low | Lost unlocked phone | Anyone holding the unlocked phone has the session. The data is low-sensitivity, but provider quota is at risk. | Document the response: run the admin CLI `devices revoke <id>`, which takes effect within 60 s, including on streams (SR-04). Optionally add a Settings toggle "Require screen lock to open", using BiometricPrompt with `DEVICE_CREDENTIAL`, off by default. Do not add FLAG_SECURE globally. It is fine on the enrollment screen only, which shows the code. | android-app, service-api |
| SR-28 | Low | Error responses and authorization | — | Map every auth failure to `unauthenticated` or `session_expired` with no detail on whether a token exists. There are no admin or multi-device-management HTTP endpoints: admin is CLI-only on the server host. A device can only log itself out. Every `/v1/*` route except `/v1/auth/enroll` and `/v1/auth/refresh` requires a valid access token. A test enumerates FastAPI routes and asserts this. | service-api |
| SR-29 | Info | Certificate pinning | Decision recorded: no pinning. See decision 2. | NSC: system CAs only, no user CAs in release, CT enabled. | android-app |
| SR-30 | Info | LLM / prompt injection | Decision recorded: no LLM. See decision 5. News text is inert data everywhere (DB, logs, UI). | Any future proposal to add an LLM requires a new security review. | lead |
| SR-31 | Info | Provider key storage | The contract's model (env / Docker secrets on the backend only) matches the requirement. | Load keys from `/run/secrets/*` or env vars, and keep the env file at mode 0600 outside the repo (`.env` is already gitignored). Ship a secret-free `deploy/config.example.env`. `/v1/status` reports `configured: true/false`, never key material or partial key. At startup, refuse to run if a key file is world-readable (warning at minimum). | service-api |
| SR-32 | Info | Numerical robustness | NaN or inf values in returns could crash the UI or show misleading values. | The analysis code treats non-finite inputs as `unavailable`. Pearson r is suppressed when variance is 0 (already in the contract). No security impact beyond integrity (A5). | market-analysis |

### Contract changes requested from the lead

1. §8: tokens are opaque and stored hashed (SR-02). Absolute session lifetime is 90 days (SR-03). Define the enrollment
   code and enrollment-string format and the attempt limits (SR-01, SR-23).
2. §8 `/v1/stream`: header-only auth, closed at token expiry or revocation, per-device concurrency limit,
   `Last-Event-ID` format (SR-04).
3. New §8.1 "Input limits and rate limits" table (SR-10).
4. §6: define the URL validation rule (SR-13) and the text-cleaning rule (SR-14), and state "the backend never fetches
   article URLs" (SR-12).
5. §11: replace "`allowBackup=false`, or backup rules" with "**both** `allowBackup=false` **and**
   `dataExtractionRules`/`fullBackupContent` excluding all domains for cloud backup and device transfer" (SR-09).
   Add: no `security-crypto`, no WebView, no LLM, no pinning, CT on.
6. New §12 "Server retention" (SR-17) and sign-out/delete semantics (SR-18).

### What Phase 2 will check

The fixes above, in code. Specifically:
- Phone: merged release manifest, NSC, backup rules, token store and key spec, Compose text and URL handling.
- Backend: route auth coverage, the egress hook, log redaction tests, input-limit tests, refresh race/reuse tests,
  stream revocation.
- Build: dependency verification files and scanner output, APK signature, secret scan of the repo and APK.

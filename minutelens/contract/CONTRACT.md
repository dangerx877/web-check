# MinuteLens shared contract (v1)

Owner: lead engineer. Agents read this; changes go through the lead. Everything here is normative.

## 1. Identity

- `instrument_id` = `"<MIC>:<SYMBOL>"`, e.g. `XNAS:AAPL`, `ARCX:SPY`, `XNYS:IBM`. The MIC is the ISO 10383
  primary listing venue. US only in v1, but never assume US in code: always carry `mic`, `country`, `currency`.
- Instrument: `{instrument_id, symbol, mic, exchange_name, country:"US", currency:"USD", asset_type:"stock"|"etf"|"unknown",
  name, sector?, industry?, aliases:[string], cik?, figi?, active:bool}`.

## 2. Time

- Wire format: RFC 3339 UTC with `Z`, keeping the source's precision (`2026-03-09T14:03:25Z`,
  `2026-03-09T14:03:25.123Z`).
- A timestamp from a source is an object `{utc, precision}` where precision is one of
  `millisecond|second|minute|day`. A date-only headline is `{utc:"2026-03-09T00:00:00Z", precision:"day"}`.
  It is **imprecise**: excluded from minute event windows and correlation, shown with "time unknown".
- Display: device local zone or exchange zone (`America/New_York`), always with the zone abbreviation.
- Bars are half-open intervals `[start, end)`, `end = start + 60 s`. A bar is labelled by `start`.
- **close_at(B)** for a minute boundary B means the close of the bar whose `end == B`.
  Example: "the 10:04 close" = close of bar [10:03, 10:04).

## 3. Sessions and calendar

- `session`: `pre` (04:00–09:30 ET), `regular` (09:30–16:00 ET, or early close), `post` (16:00–20:00 ET), `closed`.
- `GET /v1/calendar?from&to` returns every calendar day `{date, status:"open"|"holiday"|"early_close"|"weekend", regular_open_utc,
  regular_close_utc, pre_open_utc, post_close_utc}` from the exchange calendar, never derived by guessing.
- Halts: `halts:[{instrument_id, start, end?, reason}]` when the provider supplies them; otherwise "not reported".
  The v1 adapters do not report halts, so the phone shows "Halts: not reported by this feed".

## 4. Prices

Bar: `{instrument_id, start, end, open, high, low, close, volume, trade_count?, vwap?, session,
status:"final"|"partial"|"corrected", revision:int, source, feed}`.
- `partial` = the minute is still open. Never shown or used as final.
- `corrected` = a late correction replaced an earlier value. `revision` increases; the backend stores
  `max(stored + 1, incoming)` so revisions never go backwards across restarts.
- Missing minutes are **absent**, never filled. No forward-fill and no interpolation anywhere.
- Prices are split-adjusted only when `adjustment:"split"` is set on the response. The default is `raw`, and the response
  says which.

Quote: `{instrument_id, last_price, last_trade_at, prev_regular_close, change, change_pct, day_volume,
session, source, feed}`. `change` is computed against `prev_regular_close`.

## 5. Feed status / freshness (on every price and news response)

`feed = {provider, mode, as_of, received_at, delay_seconds, coverage_note, outage?}`
- `mode`: `realtime` | `delayed` | `stale` | `closed` | `offline` | `demo`.
  - `stale`: no update for > 2 × the expected interval while the market is open.
  - `offline`: the phone cannot reach the backend. This is set on the phone, never by the server.
  - `demo`: bundled sample data, only in the phone's Demo mode. The backend never returns demo data.
- `coverage_note`: e.g. "IEX venue only (~2–3 % of US volume)", "consolidated (SIP), 15-min delayed".
- `outage`: `{since, message, provider}`. Outages are reported, never hidden by substituting other data.

## 6. News

Story: `{story_id, cluster_id, headline, summary?, publisher, provider, url (https only), published_at:{utc,precision},
first_received_at, updated_at:[utc], kind, time_basis:"published"|"observed"|"scheduled", links:[Link], syndicated:[{publisher, provider, url, published_at}],
relevance:0..1}`
- `time_basis`: `observed` = the time a crawler first saw it (GDELT), not the publisher's time. `scheduled` = a
  planned release time (economic calendars). The phone labels both.
- `first_received_at` = when **our backend** first saw it (UTC, ms). This is not the publisher's time.
- `kind`: `company_announcement|filing|earnings|economic_release|world_event|general`.
- Link: `{instrument_id, match:"direct"|"context"|"ambiguous", reason, confidence:0..1}`.
  - `reason` is human readable, e.g. "ticker $AAPL in provider symbols", "CIK 0000320193 filer", "name 'Apple' in headline".
  - `ambiguous`: e.g. a ticker that is also a common word ("ALL", "IT"), or a name shared by companies.
- Clustering: copies of one story across publishers share `cluster_id`. The earliest copy is primary, and every copy keeps
  its own link.
- Text is untrusted. The backend strips HTML to plain text and limits length (headline 500, summary 4 000 chars).
  The phone renders plain text only.

Coverage: `GET /v1/coverage?from&to&provider?` → `[{provider, kind:"news"|"prices", from, to,
status:"covered"|"partial"|"outage"|"not_covered", gaps:[{start,end,reason}]}]`. A minute is "confirmed covered"
only if every enabled news provider was polling or streaming successfully during it.

## 7. Errors

`{"error":{"code","message","retryable":bool,"provider"?,"retry_after_s"?}}`. Codes: `unauthenticated`,
`session_expired`, `forbidden`, `not_found`, `invalid_input`, `rate_limited`, `provider_unavailable`,
`provider_not_configured`, `internal`.

## 8. Endpoints (backend `/v1`, HTTPS, `Authorization: Bearer <access>`)

| Method | Path | Notes |
|---|---|---|
| POST | /v1/auth/enroll | `{enrollment_code, device_name}` → tokens. The code is one-time and expires in 10 min. It is created by the server admin CLI. |
| POST | /v1/auth/refresh | `{refresh_token}` → new tokens. Refresh tokens rotate; reuse revokes the whole device. |
| POST | /v1/auth/logout | Revokes this device's session. |
| GET | /v1/status | Providers: configured/healthy, mode, as_of, quota left. |
| GET | /v1/instruments/search?q=&limit= | Ticker, name, industry, alias. |
| GET | /v1/quotes?ids= | ≤ 50 ids. |
| GET | /v1/bars?id=&from=&to=&sessions=regular,pre,post&adjustment=raw | ≤ 5 trading days of 1-min bars per call. |
| GET | /v1/calendar?from=&to= | |
| GET | /v1/news/search?q=&ids=&kinds=&sources=&from=&to=&min_relevance=&limit=&cursor= | |
| GET | /v1/news/{story_id} | Includes the cluster. |
| GET | /v1/coverage?from=&to= | |
| GET | /v1/stream?ids= | SSE events: `quote`, `bar` (final/corrected), `news`, `status`, with `Last-Event-ID` resume. After a reconnect the phone backfills missed bars through /v1/bars. |

Token response: `{access_token, access_expires_at, refresh_token, refresh_expires_at, device_id}`.
Access tokens live 15 min, refresh tokens 30 days (sliding), and both can be revoked from the admin CLI.

## 9. Event window (one story) — implemented in `analysis/`, used by the app

Inputs: final bars of one instrument, event time `t` (publication or first receipt; the user picks), and optionally the
benchmark bars (`ARCX:SPY`).
- `floor(t)`/`ceil(t)` are minute boundaries. If `t` is exactly on a boundary, there is **no mixed candle** and `B = t`.
- A minute-precision time T means "somewhere in [T, T+1m)". That minute is the mixed candle and B = T+1m, flagged
  imprecise_within_minute.
- A date-only `published_at` suppresses only the publication view. The receipt view still works, because
  first_received_at is our own millisecond timestamp.
- A window's session is the session of its baseline bar. A story at exactly 09:30:00 or 16:00:00 gives crosses_session
  windows, whose return is shown separately.
- Missing bars inside a window do not change the status. They are counted as `gap_inside` and shown.
- Mixed candle = bar [floor(t), ceil(t)). Its return = `100 × (close_at(ceil t) / close_at(floor t) − 1)` and it is
  labelled `mixed`. It is never part of the full windows.
- Baseline `B = ceil(t)`, and `base = close_at(B)`.
- For k ∈ {1, 5, 15, 30, 60}: `R_k = 100 × (close_at(B + k min) / base − 1)`. Statuses:
  - `ok`
  - `pending`: B + k is in the future or that bar is still partial.
  - `unavailable`: a needed bar is missing.
  - `crosses_session`: the window leaves the session of B. An overnight comparison is reported separately.
- Pre-trend: the 30 bars before floor(t), as a table.
- Minute table: one row per minute from −30 to +60, with close, % vs base and volume. Missing minutes are shown as gaps.
- Benchmark: the same B and k, giving `R_k(bench)` and `excess = R_k − R_k(bench)`.
- **Acceptance example** (contract/fixtures/acceptance_example.json): published 10:03:25 ET, received 10:05:10 ET.
  Closes at the boundaries 10:03 = 100, 10:04 = 102, 10:05 = 103.02.
  - Publication view: the mixed candle 10:03–10:04 is +2 %, and R_1 = +1 %.
  - Receipt view: the mixed candle is 10:05–10:06, B = 10:06, base = the 10:06 close.
  - Live news count: the story is counted in minute [10:05, 10:06) and in no earlier minute.

## 10. Correlation (many stories)

- For a symbol and date range, take each minute m = [s, s+60) in the regular session.
  - `n_m` = the number of unique `cluster_id`s with relevance ≥ threshold whose `first_received_at` ∈ m.
  - The pair value is `r_m(h) = 100 × (close_at(s+60+h) / close_at(s+60) − 1)` for h ∈ {1, 5, 15}.
- A pair is valid only if all of these hold:
  - every needed bar exists and is final;
  - there is no session crossing;
  - the minute is confirmed covered (needed for zero-news minutes; news minutes need it too).
- Pearson r is computed separately per h. It is suppressed with a reason when there are fewer than 30 valid pairs, fewer
  than 5 news-bearing minutes, or either series is constant.
- The view shows N, news-bearing minutes, coverage %, h, and a limitations note: overlapping windows mean
  autocorrelated samples, so this is not a significance test and not causal. The app gives no buy or sell language anywhere.

## 11. Security baseline

- Provider keys live only on the backend (env or Docker secrets). They are never in the APK, the repo, logs or backups.
- The phone stores its tokens encrypted with an Android Keystore AES-256-GCM key. It sets `allowBackup=false`
  **and** has `dataExtractionRules` plus `fullBackupContent` that exclude everything (Android 12+ device transfer).
- There is no shared password. Devices enrol with one-time codes.
- The backend only makes outbound requests to an allow-list of provider hosts, over HTTPS with verification on.

## 12. Security amendments (from docs/security-review.md, Phase 1) — normative

- **Tokens (SR-02):**
  - Access and refresh tokens are opaque 256-bit random values (base64url), not JWTs. The server stores SHA-256 hashes only.
  - Revocation and logout take effect on the next request. Sessions have an absolute cap of 90 days.
- **Enrollment codes (SR-01):**
  - At least 100 bits of entropy (20 Crockford-base32 characters, shown in groups). Stored hashed and consumed atomically.
  - Unknown, used and expired codes all return the same `unauthenticated` error.
  - Attempts are limited to 5/min per IP and 30/hour globally. The CLI prints the code to the terminal only and never logs it.
- **Refresh (SR-03):**
  - Rotation is atomic. Presenting the immediately-previous refresh token within 30 s returns the same new pair (race grace).
  - Any older reuse revokes the device. The phone serialises refreshes behind one mutex.
- **Stream (SR-04):**
  - Bearer header only; never a token in the URL.
  - The server closes the stream at access expiry (the phone reconnects after refresh) and within 60 s of revocation.
  - At most 2 concurrent streams per device. `Last-Event-ID` must be a decimal of at most 20 digits.
- **Limits (SR-10):**

| Input | Limit |
|---|---|
| ids | `^[A-Z]{4}:[A-Z0-9.\-]{1,12}$`, at most 50 per request |
| q | at most 200 chars, NFC, no control characters |
| limit | 1–200 (news), 1–50 (search) |
| cursor | opaque and HMAC-signed by the server |
| from/to | RFC 3339; bars span at most 5 trading days per call; news at most 31 days per call; correlation range at most 90 days |
| device_name | at most 64 printable chars |
| body | at most 16 KiB |

  Rate limits are per device: 120 requests/min and a provider-call budget per day (configurable, default 5 000), which
  returns `rate_limited`.
- **URLs (SR-12, SR-13):**
  - The backend never fetches, resolves or previews article URLs.
  - A URL is valid only if it is `https`, has no userinfo, does not use an IP-literal host, uses port 443 or the default, and
    is at most 2 048 chars. Invalid URLs are dropped.
  - The phone shows the host in its punycode form and opens links only on tap through `ACTION_VIEW`. There is no WebView.
- **Text (SR-14):**
  - HTML is stripped with a real parser and entities decoded.
  - Control, zero-width and bidi-override characters are removed, and the text is NFC-normalised.
  - The phone renders with plain `Text(String)`, with no autolink.
- **Egress (SR-06, SR-16):**
  - Adapters use only the shared client the core passes in. It allows https on port 443 to the declared hosts only, with
    redirects off and timeouts on.
  - Response bodies are capped (default 10 MiB after decompression). Invalid records are dropped and counted, never repaired.
- **Logging (SR-07):** the `httpx` and `httpcore` loggers are at WARNING. A redaction filter covers tokens, keys and
  query values, the access log omits query strings, and logs are kept for at most 14 days.
- **Privacy (SR-17, SR-18):**
  - The server sees the symbols and queries the phone requests. Retention is published in `docs/privacy.md` and shown in
    the app's "What the server keeps" screen.
  - Sign-out revokes the server session (best effort), then always deletes the tokens and the Keystore key.
  - "Delete all data" also deletes the watchlist, caches and settings. The admin CLI can `purge` server data and
    `revoke --all`.

## 13. Clarifications adopted from service-api (v1) — normative

1. **Response wrappers:** `{quotes, feed}`, `{bars, feed, adjustment, recorded_since?}`, `{stories, next_cursor, feeds, coverage}`,
   `{story, cluster}`, `{coverage}`, `{days}`.
2. **Optional filters:** `/v1/news/search` takes `time_basis=published|received`; `/v1/coverage` takes `kind`.
3. **Dropped links:** `Story.url` may be `null` when the link failed validation. The story is kept and the link dropped.
4. **Outage field:** `feed.outage` is always present, and `null` when there is no outage.
5. **SSE `status` events:** carry `{provider, mode, as_of, outage}`. Before the server closes a stream it sends
   `{closing: "access_expired"|"revoked"|"shutdown"|"too_many_streams"}`.
6. **Quota errors:** an upstream provider quota exhaustion is a 503 `provider_unavailable` with `retry_after_s`. 429
   `rate_limited` is only for our own limits.
7. **Status codes:** logout returns 204; an oversized body returns 413 with `invalid_input`.
8. **Websocket hook:** a price adapter takes `connect=` (an async websocket connect callable) from the core, so
   websocket egress goes through the core's allow-list.
9. **Device label:** the stored device label is the admin's `--name`. The phone's `device_name` is validated but not
   stored.

## 14. Recorded bars (prices built by our backend from real trades)

When the price provider offers no 1-minute history (Finnhub free), the backend records real trades from the
provider's trade stream for watched instruments and builds [start, end) bars itself.
- A minute with no trades has **no bar**. Nothing is filled.
- The bar currently forming is `partial` until its end has passed plus a 2 s grace.
- `/v1/bars` serves these bars with `recorded_since` (the start of continuous recording for that id). Recording gaps
  (backend down, stream dropped) appear in `/v1/coverage` with `kind:"prices"` and are never bridged.
- `feed.coverage_note` names the source, e.g. "Finnhub trade stream (US), bars built by your MinuteLens server since …".

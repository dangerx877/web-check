# MinuteLens shared contract (v1)

Owner: lead engineer. Agents read this; changes go through the lead. Everything here is normative.

## 1. Identity

- `instrument_id` = `"<MIC>:<SYMBOL>"`, e.g. `XNAS:AAPL`, `ARCX:SPY`, `XNYS:IBM`. The MIC is the ISO 10383
  primary listing venue. US only in v1, but never assume US in code: always carry `mic`, `country`, `currency`.
- Instrument: `{instrument_id, symbol, mic, exchange_name, country:"US", currency:"USD", asset_type:"stock"|"etf",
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
- `GET /v1/calendar?from&to` returns days `{date, status:"open"|"holiday"|"early_close", regular_open_utc,
  regular_close_utc, pre_open_utc, post_close_utc}` from the exchange calendar, never derived by guessing.
- Halts: `halts:[{instrument_id, start, end?, reason}]` when the provider supplies them; otherwise "not reported".

## 4. Prices

Bar: `{instrument_id, start, end, open, high, low, close, volume, trade_count?, vwap?, session,
status:"final"|"partial"|"corrected", revision:int, source, feed}`.
- `partial` = the minute is still open. Never shown or used as final.
- `corrected` = a late correction replaced an earlier value. `revision` increases.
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
first_received_at, updated_at:[utc], kind, links:[Link], syndicated:[{publisher, provider, url, published_at}],
relevance:0..1}`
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
- The phone stores its tokens encrypted with an Android Keystore AES-GCM key. `allowBackup=false`, or backup rules
  exclude all data.
- There is no shared password. Devices enrol with one-time codes.
- The backend only makes outbound requests to an allow-list of provider hosts, over HTTPS with verification on.

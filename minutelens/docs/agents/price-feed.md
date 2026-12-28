# price-feed agent report

Date: 2026-12-28 (UTC). Scope: `backend/minutelens_api/providers/prices/**`, `backend/minutelens_api/calendar.py`,
`backend/tests/prices/**`, `docs/providers-prices.md` and this file. I did not commit anything. I did not edit
`providers/base.py`, the contract, or any service-api file.

## What I implemented

### `minutelens_api/calendar.py`

Wraps the `exchange_calendars` XNYS calendar, which covers holidays and early closes. DST is handled through
`zoneinfo` (America/New_York).

- **`CalendarDay`** carries `{date, status: open|holiday|early_close|weekend, regular_open_utc, regular_close_utc,
  pre_open_utc, post_close_utc}`. `to_dict()` returns the contract §3 wire shape. Weekends and holidays have null
  times.
- **`calendar_days(from, to)`** returns **every calendar day**; Saturdays and Sundays have status `weekend`. It raises `ValueError` for an inverted range or one longer than
  400 days, and `CalendarRangeError` (a `ValueError`) outside the calendar's span. The core already calls this for
  `/v1/calendar`.
- **Sessions:**
  - pre: 04:00 ET → open
  - regular: open → close (13:00 ET on early-close days)
  - post: close → 20:00 ET, or close + 4 h (17:00 ET) on early-close days
  - closed: everything else
- **Helpers:**
  - `trading_day(date)` and `session_at(t)`; a bar is classified by its start.
  - `is_regular_open(t)` and `session_date(t)`.
  - `latest_trading_date(t)` and `previous_trading_date(d)`, used to choose the previous regular close.

### `providers/prices/common.py`

- **Identity:** the instrument-id regex follows contract §12 (`^[A-Z]{4}:[A-Z0-9.\-]{1,12}$`). Also a MIC name table.
- **Time parsing:** RFC 3339 up to nanoseconds. Extra digits are truncated, never rounded across a minute. Also
  epoch ms and epoch ns.
- **`make_bar`:** builds `[start, start+60s)` UTC bars and rejects a start that is not on a minute boundary. A bar
  whose end is after now is **always `partial`**.
- **Strict validation (SR-16):** finite prices > 0, low ≤ open/close ≤ high, integer volume ≥ 0, timestamps that
  parse. Strings and bools are not coerced. Invalid records are **dropped and counted** in `adapter.invalid.counts`
  and logged as counts only. Nothing is repaired. Each adapter exposes **`last_dropped`**, the number dropped
  during the most recent REST call or since the current stream connection; it is reset at the start of each. It
  includes asset-list records dropped while refreshing the cached list in that call. Cumulative counts by kind are in
  `adapter.invalid.counts`.
- **`RevisionTracker`:** gives a corrected bar `revision` = previous + 1.
- **`MinuteAggregator`:** builds a partial bar for the in-progress minute from streamed trades.
- **`feed_mode()` and `FreshnessMonitor`:**
  - `closed` outside all sessions.
  - `stale` in the regular session when nothing newer than 2 × 60 s has arrived. The delay of a delayed feed is
    allowed for.
  - Otherwise the base mode (`realtime` or `delayed`).
- **HTTP error mapping (contract §7):**

  | Provider response | ProviderError |
  |---|---|
  | 429 | `rate_limited`, with `retry_after_s` from `Retry-After` or Alpaca's `X-RateLimit-Reset` |
  | 401 | `provider_not_configured` |
  | 403 | `forbidden` (plan does not allow it) |
  | 404 | `not_found` |
  | 400 / 422 | `invalid_input` |
  | 5xx, timeout, transport error, malformed JSON | `provider_unavailable`, retryable |

- **`get_json()` egress guard (SR-06/SR-11):** it refuses non-https URLs, any host not in the adapter's `hosts`, and
  any URL that carries a query string, so all parameters must go through `params=`.
- **Redaction helpers (SR-07):** `redact_headers` and `redact_url`. Adapters never log headers or URLs that contain
  keys.

### `providers/prices/alpaca.py` — primary

`AlpacaPriceProvider`, name `alpaca`.

- **Environment variables:**
  - `ALPACA_API_KEY_ID` and `ALPACA_API_SECRET_KEY`.
  - `ALPACA_DATA_FEED`: `iex` (default, free), `sip` (paid) or `delayed_sip` (free, 15-min delayed, REST only).
  - `ALPACA_TRADING_HOST`: `paper-api.alpaca.markets` (default) or `api.alpaca.markets`. Used only for the read-only
    asset list.
- **`hosts`:** `data.alpaca.markets`, `stream.data.alpaca.markets`, and the trading host.
- **`configured()`** is False when either key is missing. Every call then raises `provider_not_configured` before
  any HTTP request.
- **Search:** reads `/v2/assets?status=active&asset_class=us_equity` and caches it for 24 h.
  - Exchanges map to MICs as NASDAQ→XNAS, NYSE→XNYS, ARCA/NYSEARCA→ARCX, BATS→BATS, AMEX→XASE.
  - OTC, crypto and index assets are excluded, as is TXSE (no confirmed MIC).
  - Ranking: exact ticker, then ticker prefix, then name word, then name substring.
  - **`asset_type` is `"unknown"`** for every Alpaca instrument, because Alpaca's asset list has no ETF/stock flag.
    `etf_guess(instrument)` returns a separate reason string, e.g. "name contains 'ETF' (guess; provider has no ETF
    flag)", or None. It never sets `asset_type`.
- **Identity check:** quotes, bars and stream (when given a client) check that the requested MIC is the asset's
  primary listing. `XNYS:AAPL` is `not_found`.
- **Quotes:** `/v2/stocks/snapshots`.
  - `last_price` and `last_trade_at` come from `latestTrade`.
  - `prev_regular_close` comes from whichever of `dailyBar` or `prevDailyBar` falls on the trading day before the
    current one, matched by date through the calendar. This is correct in pre-market, when `dailyBar` is still
    yesterday's bar. A value that does not match is `None`, never guessed.
  - `day_volume` is reported only when a bar for today exists.
- **Bars:** `/v2/stocks/bars`.
  - Request: `timeframe=1Min`, `limit=10000`, `sort=asc`, `feed`, `adjustment=raw|split`. The adjustment is carried in
    `source`, e.g. `alpaca:iex:raw`.
  - Pagination follows `next_page_token`, capped at 60 pages. Ranges are limited to 31 days; the core already
    enforces 5 trading days.
  - Missing minutes stay missing. Duplicate minutes are de-duplicated. Each bar's session comes from the calendar.
- **Stream:** `wss://stream.data.alpaca.markets/v2/{iex|sip}`, using auth then subscribe to `trades`, `bars` and
  `updatedBars`.
  - A trade becomes a `Quote`. It also updates the in-progress `partial` bar, emitted at most once per second per
    symbol.
  - `b` becomes a `final` bar. `u` (updatedBars) becomes `corrected` with `revision+1`.
  - Websocket error codes are mapped: 402 → `provider_not_configured`, 405 and 409 → `forbidden`, 406 and others →
    `provider_unavailable`. Auth and plan errors are not retried.
  - Reconnects use exponential backoff. If given the core's client, it seeds previous closes and, after a reconnect,
    **backfills missed final bars through REST**.
- **Delayed SIP:** there is no delayed-SIP websocket, so `stream()` raises `provider_unavailable` and the core polls.

### `providers/prices/massive.py` — alternate (Massive, formerly Polygon.io)

`MassivePriceProvider`, name `massive`.

- **Environment variables:** `MASSIVE_API_KEY`; `MASSIVE_FEED=delayed` (default) or `realtime`.
- **`hosts`:** `api.massive.com` plus `delayed.massive.com` or `socket.massive.com`.
- **Key handling:** the key is sent as `Authorization: Bearer`, **never as an `apiKey` query parameter**, so the core
  has nothing to redact from URLs.
- **Search:** `/v3/reference/tickers`, with the search text passed as an encoded param.
  - `primary_exchange` is already a MIC.
  - Types map as CS/ADRC→stock and ETF→etf; other types are skipped.
  - CIK and FIGI are carried through.
- **Identity check:** bars check the MIC through `?ticker=`.
- **Quotes:** `/v2/snapshot/locale/us/markets/stocks/tickers`. The last trade uses an ns timestamp; the previous
  close comes from `prevDay.c`.
- **Bars:** `/v2/aggs/ticker/{T}/range/1/minute/{start_ms}/{end_ms-1}`.
  - `T` has already passed the strict regex and is also URL-encoded.
  - `adjusted=true` is used only for `split`.
  - Pagination: `next_url` is accepted only when it is https on `api.massive.com` with the same ticker's
    minute-aggregate path. It is then turned back into a path plus params, with any `apiKey` dropped. Anything else
    is refused.
- **Stream:** auth, then subscribe to `AM.<sym>,T.<sym>`.
  - AM becomes a `final` bar. AM records whose `e − s ≠ 60 s` are dropped.
  - A repeated AM for the same minute becomes `corrected` with `revision+1`. Massive documents no correction channel;
    this is defensive handling.
  - T becomes a `Quote`.
  - Reconnect and optional backfill work as for Alpaca.

### `providers/prices/__init__.py`

`build_price_providers(env)` returns `[Alpaca, Massive]`. A bad setting disables only that adapter and is logged
without values. It never constructs an HTTP client.

## Security findings addressed (contract §12)

- **SR-06:** adapters use only the `httpx.AsyncClient` passed in. `stream(ids, client=None)` takes the core's client
  as an optional keyword argument and never creates one. A test monkeypatches `httpx.AsyncClient` to fail during a
  streamed reconnect plus backfill, and during registry construction. Every outbound host is in `hosts`, and
  `get_json` refuses undeclared hosts.
  - The websocket hosts (`stream.data.alpaca.markets`, `socket.massive.com` / `delayed.massive.com`) are declared in
    `hosts`. They are connected with the `websockets` library, because httpx cannot open a websocket. Those
    connections therefore do not pass through the core's egress-limited client (see proposals).
- **SR-11:** all user input goes through `params=`. `get_json` rejects URLs with a query string. The only value in a
  path is Massive's ticker, after the strict regex plus `quote(safe="")`. Tests check that hostile `q` text arrives
  as one encoded param.
- **SR-16:** validation is strict, invalid records are dropped and counted, and tests cover high<low, negative,
  string, NaN/inf, bool, bad time, off-minute start, negative or fractional volume, and a bad AM span.
- **SR-07:** no keys in code, fixtures, logs or `repr`. Tests check `caplog`, error text and `repr` for the fake key
  values. Neither adapter needs a key in a query string. The only keys used in tests are obvious fakes, such as
  `test-secret-not-real-0000`.

## Commands run and results

```
cd backend && python3.13 -m venv .venv && .venv/bin/pip install -q httpx pytest pytest-asyncio respx exchange_calendars websockets
  -> exchange_calendars 4.13.4, httpx 0.29.0, pandas 3.1.2, pytest 9.2.0, pytest-asyncio 1.5.0, respx 0.23.1, websockets 17.4

.venv/bin/python -m pytest tests/prices -v
  -> 64 passed in 0.79s   (25 alpaca, 7 calendar, 22 common, 10 massive; full list below)
.venv/bin/python -m pytest tests -q        # whole backend, including the other agents' tests
  -> 164 passed in 1.25s

# after the lead's decisions (weekend status, asset_type "unknown", last_dropped):
.venv/bin/python -m pytest tests/prices -q
  -> first run: 2 failed, 62 passed. My new last_dropped assertions forgot the malformed asset record dropped
     in the same call; the expectations were corrected (7 and 2), with no code change.
  -> 64 passed in 0.74s
.venv/bin/python -m pytest tests -q
  -> 165 passed in 1.26s
```

The test names cover each required case:

- pagination (Alpaca `next_page_token`, Massive `next_url`)
- DST days 2026-03-08 and 2026-11-01, with the shifted Monday sessions
- holidays: Thanksgiving, observed July 3, Christmas
- early close on 2026-11-27 (regular until 18:00Z, post until 22:00Z)
- missing minutes stay missing
- partial in-progress minute
- late corrections (`updatedBars` revisions 1 and 2; a repeated Massive AM)
- 429 → `rate_limited` with `retry_after_s` 7 (from `Retry-After`) and 30 (from `X-RateLimit-Reset`)
- 5xx → `provider_unavailable`, retryable
- missing credentials, with no HTTP request made
- stale after more than 2 × 60 s in the regular session (REST feed and stream monitor)
- unknown ticker, wrong MIC, malformed ids
- reconnect plus REST backfill
- invalid records dropped

Research: I ran web searches on 2026-12-28. **Direct fetches of every provider site were blocked by the sandbox
proxy (403)**, so `docs/providers-prices.md` cites the official URLs as quoted in search results, and marks
third-party-only figures as unverified. Fixture shapes follow the documented field names. All values are synthetic;
see `tests/prices/fixtures/README.md`.

No live provider call was made. There are no credentials, and I signed up for nothing. **Live behaviour is therefore
unverified.**

## Proposed changes

To `base.py` / the contract (lead decides):

Lead decisions already applied (2026-12-28): `stream(ids, client=None)` is in the protocol; `asset_type` may be
`"unknown"` (Alpaca now uses it); `calendar_days()` returns every day, with weekends as `weekend`; adapters expose
`last_dropped`.

Still open:

1. **The core's `ingest.py` still calls `p.stream(ids)` without a client.** Passing `client=self.client` enables
   MIC verification, previous-close seeding and in-adapter backfill. The core's own backfill works either way.
2. Add a `status` item type to `stream()` (connected / disconnected / stale), or let the core poll
   `adapter.freshness.mode(now)` and `adapter.freshness.connected`, which both adapters expose.
3. Revisions are per adapter process. After a backend restart, a correction for a minute already stored with
   revision ≥ 1 would arrive as revision 1 again. The core should store `max(stored + 1, incoming)`.
4. SR-06 and websockets: the core's egress allow-list cannot cover `websockets` connections. Enforce the same hosts
   at the network layer (container firewall / proxy). Each adapter only ever connects to its fixed declared host.

## Open issues

- **Dependencies:** `exchange_calendars` (which pulls in pandas) and `websockets` are **not in `backend/pyproject.toml`**,
  which service-api owns. Please add `exchange_calendars>=4.13` and `websockets>=14`, and `respx>=0.22` to `test`.
  Without `exchange_calendars`, `minutelens_api.calendar` fails to import. The core then falls back to its weekday
  09:30–16:00 approximation for staleness and returns `provider_not_configured` on `/v1/calendar`.
- **Previous close is not the official close:**
  - On the IEX feed, `prev_regular_close` is IEX's own daily-bar close, not the official consolidated or auction
    close.
  - Massive's `prevDay.c` has no date. I take it as the previous trading day, as the snapshot docs describe.
- **Unverified figures:** pricing and limits for Alpaca ($99, 200/min), Massive tiers, Tiingo and Twelve Data could
  not be confirmed on the live official pages because fetches were blocked. Re-check them before paying.
- **Delayed-feed staleness:** `stale` for delayed feeds is judged from data time minus 900 s. With Massive delayed,
  that relies on the provider actually delivering at a 15-minute lag.
- **Fractional volume:** Massive bars with fractional volume would be dropped as invalid, because `Bar.volume` is an
  int. I have not seen this in US stock minute aggregates, but if it occurs it shows up in `invalid.counts["bar"]`.
- **Halts:** halts are not implemented. Alpaca offers `statuses` (trading status) on the stream, which could feed
  contract §3 `halts` later. Until then, report "not reported".
- **Not tested:** the stream's 1 s partial-bar throttle is only lightly exercised. Live websocket behaviour is
  untested against real servers.

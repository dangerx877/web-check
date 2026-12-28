# service-api agent report

Scope: `backend/**` except `providers/base.py`, `providers/prices/**`, `providers/news/**`, `matching.py`,
`clustering.py`, `calendar.py` and the feed agents' tests. Also `deploy/**`, `docs/privacy.md` and this file.
Nothing was committed.

## What I built

Package `backend/minutelens_api/`:

| Module | Purpose |
|---|---|
| `app.py` | FastAPI app with every contract §8 endpoint, the §7 error envelope, security headers, body cap, TrustedHost, access log without query strings, and SSE |
| `auth.py` | Enrollment codes, opaque tokens, rotation with reuse detection and 30 s grace, 90-day cap, revocation |
| `admin.py` | CLI: `enroll`, `codes revoke`, `list`, `revoke <id>` / `--all`, `purge` [`--device` / `--all-caches`], `wipe --all` |
| `core.py` | Provider access (budget, retries, circuit breaker, health), conversion to contract JSON, per-endpoint TTL caches |
| `ingest.py` | Backend monitoring loop: news polling, price stream, fallback polling, backfill, instrument seeding, purge job |
| `store.py` | Stories (stamping, matching, clustering, search, HMAC-signed cursors, per-minute counts), coverage intervals, bar/quote cache |
| `db.py` | SQLite (WAL, `secure_delete`, file mode 0600) schema; parameterized SQL; retention purge |
| `egress.py` | The single shared `httpx.AsyncClient` with an allow-list transport and response cap; websocket allow-list guard |
| `registry.py` | Discovers adapters through `build_price_providers(env)` / `build_providers(env)`, with fallbacks; one instance each; refuses demo/fake providers |
| `feeds.py` | Contract §5 feed objects (stale rule) and provider health / outage tracking |
| `events.py` | SSE event bus with a count- and time-bounded replay buffer and decimal event ids |
| `ratelimit.py`, `resilience.py`, `cache.py` | Token buckets, per-device daily provider budget, retry/backoff, circuit breaker, TTL cache |
| `secretstore.py`, `logsafe.py`, `config.py` | Secrets from `/run/secrets` or env, redacting log filter, `MINUTELENS_*` settings |
| `models.py`, `validation.py`, `errors.py`, `timeutil.py` | Pydantic wire models with contract field names, input limits, error envelope, RFC 3339 helpers |

Also:

- `backend/pyproject.toml`: minimum pins.
- `backend/requirements.lock`: generated with `pip-compile --generate-hashes`.
- `deploy/`: `Dockerfile`, `docker-compose.yml`, `Caddyfile`, `.env.example` (variable names only), `README.md`
  (startup, teardown, backup, deletion, Tailscale-first) and `.gitignore`.
- `docs/privacy.md`.

## Endpoints (all under `/v1`; every route except enroll and refresh requires `Authorization: Bearer`)

| Endpoint | Response |
|---|---|
| `POST /auth/enroll` `{enrollment_code, device_name}` | Token response (§8) |
| `POST /auth/refresh` `{refresh_token}` | Token response |
| `POST /auth/logout` | 204 |
| `GET /status` | `{server_time, providers:[{name, kind, configured, healthy, primary, mode, as_of, quota_left, circuit, searchable, search_mode, last_dropped, stream_connected, last_update, coverage_note, outage}], egress_blocked, retention_days, device_id, provider_budget}` |
| `GET /instruments/search?q&limit` | `{instruments:[Instrument], provider}` |
| `GET /quotes?ids` | `{quotes:[Quote (each with feed)], feed}` |
| `GET /bars?id&from&to&sessions&adjustment` | `{instrument_id, adjustment, sessions, bars:[Bar (with feed)], feed}` |
| `GET /calendar?from&to` | `{days:[…], calendar:"XNYS"}` |
| `GET /news/search?q&ids&kinds&sources&from&to&min_relevance&limit&cursor[&time_basis]` | `{stories:[Story], next_cursor, feeds:[Feed per news provider], coverage:[Coverage]}` |
| `GET /news/{story_id}` | `{story, cluster:[other copies]}` |
| `GET /coverage?from&to[&provider][&kind]` | `{coverage:[{provider, kind, from, to, status, gaps}]}` |
| `GET /stream?ids` | SSE (described below) |

Bars are `≤ 5 trading days` by the exchange calendar, with a hard ceiling of 9 calendar days. Partial bars are
passed through labelled `partial` and never cached. Gaps are never filled.

`GET /healthz` returns `ok` to loopback clients only and 404 to everyone else.

`/docs`, `/redoc` and `/openapi.json` are off. There is no CORS.

**SSE** (`/v1/stream`):

- The connection opens with `retry: 5000` and a `status` event `{connected, resumed, resync, server_time, access_expires_at}`.
- Event types are `quote`, `bar` (final or corrected only), `news` (routed to streams whose ids are linked) and
  `status` (provider health changes, `{closing: reason}`).
- A heartbeat comment `: hb` is sent every 15 s.
- Event ids are decimals. They start at `boot_ms × 1000`, so they rise across restarts.
- `Last-Event-ID` resumes from a 2 000-event / 10-minute buffer. If the id is older than the buffer, `resync: true`
  tells the phone to backfill through `/v1/bars`.
- The server closes the stream:
  - at access-token expiry;
  - within one heartbeat (≤ 15 s) of revocation;
  - for a slow consumer;
  - after `MINUTELENS_SSE_MAX_SECONDS` (default 1 h).
- At most 2 streams per device.

## Security behaviour (contract §11/§12, security review)

| Finding | What I did |
|---|---|
| SR-01 | Codes are 100 bits: 20 Crockford-base32 characters as `XXXXX-XXXXX-XXXXX-XXXXX`, case-insensitive, `ML1-` prefix accepted, I/L/O mapped. Stored as SHA-256. Consumed with an atomic `UPDATE … WHERE used IS NULL AND revoked IS NULL AND expires > now` that must change exactly one row. Unknown, used and expired codes return the same 401. Attempts are limited to 5/min per IP and 30/h globally, and lockouts are logged as `security_event=enroll_lockout`. At most 3 outstanding codes. `codes revoke`. The CLI prints an enrollment string with the URL (SR-23) and never logs it. |
| SR-02 | Tokens are `mla_`/`mlr_` + `token_urlsafe(32)`, stored as SHA-256 only. Each request looks the hash up, so revocation and logout apply on the next request. Sessions have a 90-day cap from enrollment; access and refresh expiry are clamped to it. |
| SR-03 | Rotation is atomic. Presenting the immediately-previous refresh token within 30 s returns the identical new pair (held in process memory). Any other reuse revokes the device and logs `security_event=refresh_reuse`. |
| SR-04 | Header-only auth; a token in the query is rejected with 400. Close at expiry, re-check revocation every heartbeat, ≤ 2 streams, `Last-Event-ID` must be `^[0-9]{1,20}$`. |
| SR-05 | `python -m minutelens_api` binds `127.0.0.1` and refuses public binds unless inside the container (where only `127.0.0.1:8000` is published) or explicitly overridden. Docs off, no CORS, `TrustedHostMiddleware`. The container runs as non-root uid 10001 with a read-only root FS, `cap_drop: ALL`, `no-new-privileges`, and data on a 0700 volume. Deployment is Tailscale-first, with Caddy as the fallback. |
| SR-06 / SR-16 | One shared client is passed to every adapter call. The transport rejects anything that is not `https`, not port 443/default, has userinfo, or is not one of the union of enabled adapters' `hosts`. It is applied on every hop. A 3xx response raises `EgressBlocked`, which surfaces as `provider_unavailable`. gzip/deflate are decoded by a bounded decompressor and other encodings are refused, so the 10 MiB cap applies **after** decompression. TLS verification is on (TLS ≥ 1.2). Timeouts are connect 5 s and read 15 s. `trust_env=False`, so proxy environment variables cannot bypass the allow-list; `MINUTELENS_EGRESS_PROXY` is explicit. Blocks are counted in `/v1/status.egress_blocked`. Websockets: each adapter's `_connect` is wrapped so only `wss://<declared host>:443` opens. A test checks that no adapter builds its own client or uses `requests`, `urllib.request` or `aiohttp`. |
| SR-07 | `httpx`/`httpcore` loggers are at WARNING. The redaction filter covers Authorization, API-key headers, secret-named query and body parameters, our token and code formats, and every registered secret value (all values from `/run/secrets` and secret-named env vars), including tracebacks. Requests are attributed by `device_id`. A test runs the real Alpaca adapter with the dummy key `TESTSECRET123` through the shared client and asserts the key never reaches the captured logs. |
| SR-10 | The §12 limits table is enforced; violations return `invalid_input`. Rate limits: 120 requests/min per device, a per-IP bucket, refresh ≤ 10/h per IP, and a daily provider-call budget per device (default 5 000), all returning `rate_limited` with `Retry-After`. Cache hits do not consume budget. Auth bodies reject unknown fields. Body ≤ 16 KiB, otherwise 413 `invalid_input`. |
| SR-13 / SR-14 | Every stored or emitted URL goes through `providers.news.validate_url`. An invalid URL makes `url: null`: the link is dropped and the story kept. Text goes through news-feed's `clean_headline` / `clean_summary`. The backend never fetches article URLs. |
| SR-17 / SR-18 | `docs/privacy.md` covers retention. The access log has no query strings. Container logs use the `local` driver with 5 × 10 MB rotation. CLI `purge`, `purge --device`, `purge --all-caches` and `revoke --all`. |
| SR-20 | `requirements.lock` has hashes, and the Dockerfile installs with `--require-hashes`. Base images are pinned by digest (python:3.13-slim-bookworm `sha256:e7eb63…`, caddy:2-alpine `sha256:003a97…`, looked up 2026-12-28). `pip-audit` reports no known vulnerabilities. |
| SR-24 | The CLI escapes non-printables, and device names must be printable. |
| SR-25 | No FTS. Search uses parameterized `LIKE` with escaped `%` and `_`. |
| SR-28 | Auth failures are generic. A test enumerates all routes and asserts 401 `unauthenticated` without a token and `session_expired` with an expired one. |
| SR-31 | Keys come only from `/run/secrets` or env, and a world-readable secret file logs a warning. `/v1/status` shows only `configured`. |

## Data trust

- **No sample data on failure.**
  - A failed provider returns 503 `provider_unavailable`, or `provider_not_configured`, with `provider` set.
  - Quotes alone fall back to the **last real stored quote**, with its true `last_trade_at`, `feed.mode = "stale"` and
    `feed.outage` set.
  - The registry refuses anything named demo, fake, sample or mock.
- **Stale:**
  - On every feed: no update for more than 2 × the expected interval (adapter `expected_interval_s`, default 60 s,
    shifted by `delay_seconds`) while the regular session is open according to the exchange calendar.
  - `/v1/status` also shows the price adapter's own `freshness.mode()`.
  - News feeds use the poll interval at any hour.
- **`first_received_at`:**
  - Stamped once, at the moment a provider response containing the story arrives. Later sightings only merge
    `updated_at`.
  - `clustering.decide()` treats an "update" (same provider and canonical URL) as a revision of the stored story.
  - Searches never return stories whose `first_received_at` is later than now.
  - `time_basis=received` filters by receipt time.
  - `StoryStore.count_received_by_minute` gives the §10 `n_m`.
  - The §9 acceptance example is tested: a story received at 10:05:10 is counted only in [10:05, 10:06).
- **Coverage:**
  - Successive successful polls no more than `2 × interval + 10 s` apart extend one "covered" interval.
  - Failures open or extend an "outage" interval with the reason.
  - `/v1/coverage` reports the complement as gaps, with reason: provider message, "no successful poll for N s",
    "not monitored", "provider not configured" or "in the future".
  - Status is one of covered, partial, outage or not_covered.
- **Bars:** the cache stores final and corrected bars only. A changed value for a stored bar becomes `corrected` with
  `revision = max(stored + 1, incoming)`, so revisions never go backwards.

## How adapters are wired

- `Registry.load(provider_env())`:
  - `provider_env()` is `os.environ` plus every `/run/secrets/<name>` file as `<NAME>`, so the adapters' own
    `env.get("ALPACA_API_KEY_ID")` reads work with Docker secrets.
  - It calls `providers.prices.build_price_providers(env)` and `providers.news.build_providers(env)` once.
  - Order and enablement are set by `MINUTELENS_PRICE_PROVIDERS` / `MINUTELENS_NEWS_PROVIDERS`.
- The primary price provider is the first `configured()` one, and prices never switch provider automatically.
  Instrument search falls through to the next configured provider.
- News:
  - Background polling: every configured provider, `fetch(shared_client, q=None, symbols=<watched tickers>, …)`, one
    attempt per poll.
  - On demand from `/v1/news/search`: providers with `search_mode` "keyword" when `q` is given, or "keyword" /
    "symbol" for ids only. Results are cached for 60 s.
  - New stories then go through `matching.match(raw, instruments)` and `clustering.decide(draft, recent 72 h)`.
- Prices:
  - **Finnhub is primary.** The registry puts `finnhub*` first unless `MINUTELENS_PRICE_PROVIDERS` is set. Its key
    comes from `FINNHUB_API_KEY` or `/run/secrets/finnhub_api_key`. Alpaca and Massive are built only when their
    keys are present.
  - The core calls `stream(ids, client=shared_client)` and hands the adapter the core's websocket connect
    (§13.8).
    - It is passed as `connect=` when `stream()` accepts it. Otherwise it is set as the adapter's documented
      `_connect` hook, which is what Finnhub's constructor `connect=` stores and its docstring says the core
      replaces.
    - The adapter's own connector is never used.
  - If the stream fails, the core polls quotes every `MINUTELENS_QUOTE_POLL_S`. For adapters with history, it also
    backfills bars from the last stored bar (≤ 6 h, ≤ 10 ids per poll) and always after a reconnect.

## Recorded bars (contract §14, Finnhub free)

- **Storage:** for an adapter with `history == "recorded"`:
  - streamed final and corrected bars are stored in `bar_cache` (`revision = max(stored + 1, incoming)`);
  - the forming `partial` bar is kept in memory only;
  - `/v1/bars` is served from the store, plus the current partial, with `recorded_since` and a `coverage_note` from
    the adapter's `coverage_note_since()`;
  - `bars()` is never called, and backfill is skipped: a gap stays a gap;
  - `adjustment=split` returns `invalid_input`.
- **Recording coverage:**
  - A heartbeat (every `recording_heartbeat_s`, 10 s) writes `kind:"prices"` coverage provider-level and **per
    instrument** (`coverage.instrument_id`) while the stream task runs and the adapter's `freshness.connected` is
    true.
  - These count as a drop: `connected == false`, a reconnect (a second call of the core's connect hook in the same
    stream session), or a stream exception. A drop records an outage immediately, so a gap is never bridged.
  - Consecutive heartbeats more than `2 × 10 + 10 s` apart start a new interval. Backend downtime therefore shows
    as a gap ("not monitored").
  - An id removed from the stream has its interval closed.
  - Quote polling never counts as recording.
  - The API is `/v1/coverage?kind=prices&id=XNAS:AAPL` (new optional `id`). `recorded_since` is the start of the
    still-open covered interval for that id, or `null`.
- **Watchlist:**
  - The ids the phone sends on `/v1/stream` connect replace that device's rows in the new `watched_ids` table.
  - The streamed set is `MINUTELENS_WATCH_IDS` ∪ the union over non-revoked devices (rows newer than
    `MINUTELENS_RETENTION_WATCH_DAYS`, default 30) ∪ open streams.
  - It is capped at `MINUTELENS_MAX_WATCH_IDS` (50), with configured ids first and then the most recently sent.
    The capped count appears in `/v1/status.watched_ids_dropped`.
  - It is persisted, so recording resumes at boot.
  - Rows are purged by retention, on revoke (excluded at once, deleted at the next purge) and by
    `admin purge --device`.
  - `docs/privacy.md` states this.
- **Websocket token:** Finnhub's websocket takes the key as `?token=`.
  - The core's connect hook checks wss, port 443 and the allow-list before connecting, logs only the host, and
    disables env proxies (`proxy=None`).
  - It wraps the connection so any connect error is re-raised as `ConnectionError` carrying the host and the
    redacted text, `from None` (no chained exception holding the URL).
  - The log filter redacts `token=` values and the registered key.
- **SSE (§13.5):**
  - `status` events carry `{provider, mode, as_of, outage}`, plus `healthy` and `at`.
  - `closing` is `access_expired`, `revoked`, `shutdown` (max duration or slow consumer, with `reason`) or
    `too_many_streams`. The third concurrent stream now gets a 200 SSE response containing only
    `{closing: "too_many_streams"}`.

## Commands run and actual results (2026-12-28, Python 3.13.18, in `backend/`)

| Command | Result |
|---|---|
| `.venv/bin/python -m pytest tests/core -q` (after the §14 work) | **112 passed** in 9.90 s |
| `.venv/bin/python -m pytest -q` (whole backend, including price-feed and news-feed tests, after §14) | **298 passed** in 10.94 s (an earlier run the same minute showed 3 warnings from the prices tests while price-feed was editing them; the rerun had none) |
| Earlier, before §14 | 104 core / 276 total passed |
| `pip-compile --generate-hashes … -o requirements.lock pyproject.toml` | 27 pinned packages with hashes |
| `pip-audit -r requirements.lock --require-hashes --disable-pip` | "No known vulnerabilities found" |
| `docker compose config -q` and `docker compose --profile caddy config -q`, on a scratch copy with `.env` and empty secret files | OK, rerun after the Finnhub secrets change |

Smoke run: `python -m minutelens_api` on 127.0.0.1:8765, no keys, then `admin enroll`, then
`POST /v1/auth/enroll`. Results:

- `/v1/status` returned 200 with every adapter `configured: false`.
- `/v1/quotes` returned 503 `provider_not_configured`.
- `/healthz` returned `ok`.
- `/docs` returned 404.
- `admin list` showed the device.

Live egress check through the shared allow-listed client (the sandbox's proxy via `MINUTELENS_EGRESS_PROXY`):

| Adapter | Result |
|---|---|
| `sec_edgar` (symbols AAPL, MSFT; 30 days) | 1 story ("MICROSOFT CORP files Form 8-K …") |
| `bls_calendar` | 13 |
| `fed_press` | 2 ("Federal Reserve issues FOMC statement") |
| `gdelt` | HTTP 429 rate limit, surfaced as `provider_unavailable` / outage |

The monitor's poll with empty symbols and a 15-minute window got 0 new stories from SEC, BLS and the Fed. That is
an empty window, not an error.

Test coverage by area, all in `tests/core/`:

| Area | Tests |
|---|---|
| Auth lifecycle | Enroll once; code reuse rejected; expiry; generic error; code format; hashes only; ≤ 3 codes; rotation; 30 s grace; reuse revokes; reuse after grace revokes; session_expired then refresh; 30-day sliding plus 90-day cap; logout; CLI enroll/list/revoke/revoke --all; enroll IP limit; unknown fields; device_name |
| Authz and validation | All routes; expired tokens; docs off; no CORS; headers; TrustedHost; healthz; token in query; ids and limits table; 5 trading days; body cap; Last-Event-ID |
| Rate limits | Device, IP, daily budget |
| Egress | Blocked hosts/scheme/port/userinfo/metadata IP; redirects; gzip bomb; env proxies ignored; ws guard; real adapter discovery; demo refused; adapter grep |
| Logging | Redaction patterns, tokens and codes, `TESTSECRET123` through a real adapter, exceptions |
| Data | Outage → 503 with no data; stale with last real quote; not configured; stale rule; closed market; retries and breaker; upstream 429 not retried; bars sessions, gaps, partial; revision monotonic; search; calendar (Thanksgiving holiday, early close); status |
| News and coverage | Stamping and update merge; acceptance counting; search, sanitization and clustering; cursor pagination and binding; news outage; coverage gaps; poll gap and future; retention purge; CLI purge/wipe |
| SSE and monitor | Resume after Last-Event-ID with filtering; resync; live events ordered; close at expiry; close on revoke; 2-stream cap; backfill after reconnect; stream failure → fallback poll plus backfill plus outage coverage |
| Recorded bars (`test_recorded.py`) | Served from the store with `recorded_since`; no-trade minute absent; corrected revision; partial; split rejected; provider `bars()` never called. Stream drop and reconnect recorded as gaps, never bridged, per id and provider-level; `recorded_since` restarts. Backend downtime is a gap; a removed id's interval is closed. Watchlist persisted, unioned across devices, capped, excluded on revoke, expired by retention and purged. The price loop uses the core's connect hook and records bars and coverage. The ws hook enforces the allow-list, and `?token=TESTSECRET123` never appears in exceptions, causes or captured logs. Real registry puts Finnhub first. |

## Open issues and not verified

- **Docker image not built.** The Docker CLI is present but has no daemon in this sandbox, so `docker build` and the
  container healthcheck are **unverified**. The Caddyfile has not been validated by Caddy.
- The 30 s refresh grace pair is held in process memory. Run a **single** uvicorn worker, which is the default.
  After a restart inside the grace window, the previous token gets a plain 401 instead of the pair. The device is
  not revoked.
- Finnhub's adapter takes the hook through its constructor `connect=` / `_connect`, not through `stream()`, and the
  factory builds it without one. The core therefore sets `_connect` to its own hook before each stream session.
  This works, but `stream(…, connect=)` or the factory taking `connect=` would be cleaner (price-feed).
- **Live Finnhub not verified:** there is no Finnhub key in this sandbox, and the adapter notes that a proxy cannot
  add the websocket query token. Recording was tested only with a fake stream shaped like the adapter.
- Recorded history exists only while the server runs. Restarts and stream drops are gaps. Up to 50 instruments.
- Per-IP limits behind `tailscale serve` see a single IP (the Docker gateway); per-device limits still apply. Behind
  Caddy, `MINUTELENS_TRUSTED_PROXIES=172.28.0.10` makes the real client IP count.
- In price fallback polling, bars are backfilled for at most 10 watched ids per poll to stay within quotas. More ids
  get quotes only, and the phone backfills through `/v1/bars`.
- Background news polls send the tickers of watched ids only. With no watched ids, keyword and feed providers return
  their general feeds.
- Docker secrets files must be owned by uid 10001 with mode 0400; the README covers this.

## Proposed contract changes (for the lead)

All 9 below were adopted as §13. New since §14:

10. `/v1/coverage` takes an optional `id=<instrument_id>` for per-instrument price-recording coverage (implies
    `kind=prices`).
11. `/v1/status` gains `watched_ids` and `watched_ids_dropped` (the cap), and `providers[].history`.
12. The SSE `closing: "shutdown"` event carries an optional `reason` (`max_duration` or `slow_consumer`).

Original proposals (now §13):

1. **Response envelopes:** adopt the shapes in the endpoint table above, in §8. The contract defines the objects but
   not the wrappers.
2. `/v1/news/search` gets an optional `time_basis=published|received` filter. `/v1/coverage` gets an optional `kind`.
3. `Story.url` may be `null` when the provider URL fails SR-13 validation (link dropped, story kept). `syndicated[].url`
   likewise.
4. `feed.outage` is always present and `null` when there is no outage.
5. Define the SSE `status` payloads in §8:
   - `{connected, resumed, resync, server_time, access_expires_at}`;
   - `{closing: "access_expired"|"revoked"|"max_duration"|"slow_consumer"}`;
   - `{provider, healthy, outage, at}`.
6. Upstream provider quota exhaustion is returned as 503 `provider_unavailable` with `retry_after_s`. `rate_limited`
   (429) is reserved for our own per-device and per-IP limits and the daily budget.
7. `POST /v1/auth/logout` returns 204. An oversized body returns 413 with `invalid_input`.
8. Adapters should expose a public websocket hook (e.g. `connect_ws: Callable[[str], AsyncContextManager]` settable by
   the core) instead of the core wrapping `_connect`.
9. The stored device label is the name given to `admin enroll --name`. The phone's `device_name` is validated but not
   stored.

# news-feed agent report

Date: 2026-12-28. Scope: `backend/minutelens_api/providers/news/**`, `backend/minutelens_api/matching.py`,
`backend/minutelens_api/clustering.py`, `backend/tests/news/**`, `docs/providers-news.md`, and this file. No other files
were edited. Nothing was committed. No accounts were created, no real credentials were used, and no secrets are stored
anywhere.

## Implemented

**Adapters** live in `providers/news/`. Each implements the `NewsProvider` protocol. `build_providers(env)` returns all of
them and `outbound_hosts()` returns their egress hosts.

| Adapter | Source | Key/env | Hosts |
|---|---|---|---|
| `SecEdgarNews` | EDGAR submissions JSON (symbol → CIK via `company_tickers.json`). With no symbols, the latest-filings Atom feed. | `MINUTELENS_SEC_USER_AGENT` ("app contact@email"; required) | data.sec.gov, www.sec.gov |
| `AlpacaNews` | Alpaca `/v1beta1/news` (Benzinga), paginated, `include_content=false` | `ALPACA_API_KEY_ID`, `ALPACA_API_SECRET_KEY` | data.alpaca.markets |
| `FinnhubNews` | `/company-news` per symbol. With no symbols, `/news?category=general`. | `FINNHUB_API_KEY` (header) | finnhub.io |
| `GdeltNews` | DOC 2.0 `artlist` JSON, keyword-searchable | none (`MINUTELENS_GDELT_ENABLED`) | api.gdeltproject.org |
| `BlsReleaseCalendar` | BLS `bls.ics`. An entry is emitted only after its scheduled time has passed. | `MINUTELENS_CONTACT_USER_AGENT` (falls back to the SEC UA) | www.bls.gov |
| `FedPressReleases` | Fed `press_monetary.xml` RSS (FOMC statements and minutes) | none | www.federalreserve.gov |

Behaviour common to all adapters:

- **Text** (`text.py`):
  - HTML is stripped with `html.parser`, and the contents of script, style and iframe elements are dropped.
  - Entities are decoded. Double-encoded tags are removed as defence in depth.
  - Cc, Cf (zero-width and bidi), private-use and unassigned characters are removed, and text is NFC-normalised.
  - Headlines are capped at 500 and summaries at 4,000.
- **URLs:** `validate_url()` is exported for the core (SR-13).
  - A URL must be https, with no userinfo, and must not use an IP-literal host. Numeric hosts such as `127.1` and
    `2130706433` count as IP literals.
  - localhost and `.local` hosts are rejected. The port must be 443 or the default, and the URL at most 2,048 chars.
  - IDN hosts are converted to punycode.
  - A record with an invalid URL is dropped.
- **HTTP** (`_http.py`):
  - Adapters use only the client passed in (SR-06).
  - A request is refused unless its host is in the adapter's `hosts`, over https.
  - Redirects are not followed. Parameters are always passed via `params=` (SR-11). Symbols are validated with
    `[A-Z0-9.\-]{1,12}` before use.
  - Bodies are capped at 10 MiB after decompression.
  - Status mapping: 429 → `rate_limited` (with `Retry-After`); 5xx, timeout, connection error, 3xx, non-JSON or
    oversize → `provider_unavailable`; 401/403 → `provider_not_configured`; 400/422 → `invalid_input`.
- **XML:** parsed with `defusedxml` with `forbid_dtd`, `forbid_entities` and `forbid_external` (SR-15).
- **Invalid records** are dropped and counted, never repaired (SR-16). Each adapter exposes `last_dropped` and
  `drop_reasons`.
- **Time** (`common.py`):
  - Precision is kept from the digits. Date-only values get `precision:"day"`.
  - Naive times are never guessed: an unknown iCalendar TZID, or an RSS date without a zone, is dropped.
  - EDGAR `acceptanceDateTime` is converted from America/New_York, ignoring its misleading trailing `Z`. EDGAR's constant
    `.000` is reported as second precision.
  - iCalendar `:00` seconds are reported as minute precision.
  - DST: the fall-back hour resolves to the first (EDT) occurrence.
- **Kind:** EDGAR → `filing`, or `earnings` for 8-K Item 2.02. BLS and Fed → `economic_release`. Others use keyword
  heuristics (`classify_kind`).
- `updated_at` is filled from Alpaca `updated_at` when it is later than `created_at`.

**`matching.match(raw, instruments) -> list[Link]`**

- **Direct** evidence:
  - provider-tagged ticker (0.95)
  - SEC CIK filer (0.99)
  - cashtag `$F` (0.85, or 0.8 for word-like tickers)
  - exchange-qualified "(NYSE: F)" (0.9)
  - bare uppercase ticker of 3+ characters with market context (0.7)
  - company name in the headline (0.85) or summary (0.55)
- **Common-word names** (Apple, Target, Delta…) need company-context words or the legal name, so "apple harvest" never
  links.
- **Ambiguous:**
  - common-word or acronym tickers in prose (IT, ON, ALL…)
  - bare tickers without a cashtag
  - names shared by companies with different CIKs. Share classes with the same CIK (GOOG/GOOGL) stay direct.
- **Never matched:** lower-case words, one-letter bare tickers, and bare tokens in ALL-CAPS headlines.
- **Context:**
  - economic releases link to broad ETFs (SPY, VOO, IVV, VTI, QQQ, DIA, IWM, RSP)
  - world events link to those ETFs only when the text is market-relevant
  - sector keywords link to sector ETFs and same-sector stocks
  - industry names
- Each instrument gets one link, chosen by the best evidence: direct > ambiguous > context. The reason strings are
  human-readable.

**`clustering.assign(story, recent) -> cluster_id`** (and `decide()` for the full decision, plus `primary_of()` and
`is_revision()`):

- Same provider and provider_story_id → `update`.
- Same canonical URL (tracking parameters, `www.`/`m.`, fragment and trailing slash removed): same provider → `update`,
  different provider → `duplicate`.
- Otherwise the normalised headline is compared. Publisher tails such as " - Reuters" and prefixes such as "UPDATE 1-"
  are removed first:
  - identical within 72 h → `syndicated`
  - similarity ≥ 0.85 within 48 h → `syndicated`
  - similarity ≥ 0.72 within 6 h → `syndicated`
- Guards, where clustering never happens:
  - the headlines carry different numbers
  - both stories are filings
  - same publisher, different item
  - headlines under 4 tokens that are not identical
- A date-only stamp spans its whole day.
- The primary is the copy with the earliest `first_received_at`.
- Works on dicts, dataclasses or `RawStory`.

## Commands and actual results

```
cd /home/user/web-check/minutelens/backend
python3 -m venv .venv                     # already existed when checked; reused
.venv/bin/pip install -q httpx pytest pytest-asyncio respx defusedxml
#  -> httpx 0.29.0, respx 0.23.1, pytest 9.2.0, pytest-asyncio 1.5.0, defusedxml 0.7.1
.venv/bin/python -m pytest tests/news -q
#  -> 101 passed in 0.58s   (after the base.py follow-up: time_basis / search_mode / last_dropped)
.venv/bin/python -m pytest tests/news -q -o asyncio_mode=strict
#  -> 101 passed
```

The tests make no network calls. Every HTTP call goes through respx's `respx_mock`, which fails on any unmocked
request.

| File | Tests | Covers |
|---|---|---|
| `test_text.py` | 38 | Valid and invalid URLs (http, javascript, data, userinfo, IPv4/IPv6/numeric hosts, ports, spaces, controls, bidi, length). HTML/script, double-encoded markup, controls, zero-width, bidi and NFC. Prompt injection is kept as inert text. Length caps. |
| `test_adapters.py` | 33 | Missing keys (not configured; raises with no network). Declared hosts and searchability. EDGAR Eastern time in winter, summer, spring-forward and fall-back. Submissions and Atom parsing, including path traversal in `primaryDocument`. The User-Agent header. 429 (Retry-After), 500, 503, 401, 403, an unfollowed redirect, non-JSON, timeout, connect error, oversize body, non-allow-listed host. Alpaca parsing, injection headlines, `updated_at`, encoded symbols. Finnhub uses the header token, not the query string. GDELT query sanitising, the plain-text throttle notice, `seendate`. BLS ICS: EST/EDT, date-only, folded lines, future entries excluded, unknown TZID dropped. Fed RSS: off-site link refused. XXE and billion-laughs XML refused. RSS dates without a zone rejected. |
| `test_matching.py` | 18 | Provider tag, CIK, name. "apple harvest". `$F` vs "F grade"/"100 F". "(NYSE: F)". IT/ON/ALL ambiguous. Lower-case and ALL-CAPS headlines. Shared name "Delta" ambiguous; GOOG/GOOGL direct. Wrong-ticker tag. Economic release → SPY context. World event relevance. Sector context. Injection text does not create direct links. Inactive instruments. |
| `test_clustering.py` | 12 | Syndicated copies across publishers, each keeping its own URL. Canonical-URL duplicates. A late duplicate joins, and the earliest-received copy is primary. Revisions are `update`. Different numbers. Distinct filings. Time window. Date-only. Short headlines. RawStory input. |

No live provider call was made: there are no credentials, and the official hosts are outside this sandbox's network
allow-list. **No feed has been verified live.**

## Contract / base.py changes: proposed and lead's decisions

1. **Accepted, implemented.** `RawStory.time_basis` is `"published" | "observed" | "scheduled"`, default
   `"published"`.
   - GDELT stories use `"observed"`: `seendate` is GDELT's crawl time, an upper bound on publication.
   - BLS calendar stories use `"scheduled"`: the release time comes from the official schedule.
   - EDGAR, Alpaca, Finnhub and Fed stories keep `"published"`.
   - `test_time_basis_per_source` covers all six adapters.
2. **Accepted, implemented.** `NewsProvider.last_dropped` exists on every adapter, through the `DropCounter` mixin. It
   is 0 before the first fetch and reset on each fetch. `drop_reasons` is kept as an extra.
3. **Accepted, implemented.** `NewsProvider.search_mode`:
   - `sec_edgar`: `symbol` (falls back to the latest-filings feed when no symbols are given)
   - `alpaca_news`: `symbol`
   - `finnhub_news`: `symbol`
   - `gdelt`: `keyword`
   - `bls_calendar`: `feed`
   - `fed_press`: `feed`

   `searchable` stays true exactly when `search_mode == "keyword"`; this is tested.
4. **Declined for v1.** A news `Feed` return from `fetch()`. The core derives news feed status from coverage.
5. **Routed to service-api.** Add `defusedxml>=0.7.1` to dependencies and `respx>=0.22` to test extras in
   `pyproject.toml`.
6. **Note.** Matching needs `Instrument.cik`, `sector` and `aliases` filled, especially brand aliases such as
   Google → Alphabet and Facebook → Meta.

The app should label times by `time_basis`:
- `observed`: "seen by GDELT at …"
- `scheduled`: "scheduled release …"

## Core integration notes

- Call `fetch()` with the shared egress-restricted client. Then call `matching.match(raw, instruments)` with the
  watchlist/search universe. Then call `clustering.decide(story, recent)`.
- If the relation is `update`, append to `updated_at` and do not store a new copy.
- If the relation is `duplicate` or `syndicated`, store the copy with the existing `cluster_id`. It goes into the
  `syndicated[]` list of the primary (`primary_of`).
- GDELT pacing (5 s) and Finnhub pacing (1 s) are enforced per adapter instance, so keep a single instance.
- The SEC ticker map is cached for 12 h in the instance.

## Open issues

- Official documentation pages could not be fetched (WebFetch blocked by the network allow-list). The research used
  search results quoting the official pages. Several quota and licence items are marked **verify** in
  `docs/providers-news.md`, notably Alpaca plan changes in late Nov 2026 and Finnhub/Benzinga commercial redistribution
  terms.
- The BLS `bls.ics` URL comes from an old BLS help page. The schedule page still offers a subscription link, but the
  exact URL should be verified on first live run. BLS may answer anonymous clients with 403, which maps to
  `provider_not_configured`.
- The EDGAR Eastern-time interpretation of `acceptanceDateTime` is a widely documented quirk. Verify it on the first live
  filing by comparing against the filing index page.
- BEA schedule (JSON/ICS), EDGAR full-text search, Marketaux, and press-wire RSS are not implemented. The reasons are in
  the providers doc.
- Kind classification and sector keywords are heuristic English regexes. Non-English GDELT items fall back to `general`,
  because the default query is English-only.
- Matching uses only the instruments passed in. A company outside the universe gets no link, not a wrong one.

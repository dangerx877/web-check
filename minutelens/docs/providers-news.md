# MinuteLens news sources

Owner: news-feed agent. Researched **2026-12-28**.

**How this was checked.** In this build environment the official documentation hosts (sec.gov, docs.alpaca.markets,
finnhub.io, and others) are outside the network allow-list, so the pages could not be fetched directly. The facts below
come from web-search results that quote those official pages on 2026-12-28, plus the providers' documented response
shapes. They are cited to the official URLs. Rows marked **verify** were not confirmed from an official page. The operator
should re-check the linked page before enabling a source, and before relying on any quota or licence statement.

**MinuteLens never promises every story.** It shows what the enabled, covered sources delivered during confirmed
coverage. Many stories are never carried by these sources: paywalled wires, most local news, and many non-English
outlets. When nothing matched in those sources, the app says "No matching news in covered sources", not "no news".

## 1. Which sources are searchable (exact)

| Source | Search mode in MinuteLens | Adapter |
|---|---|---|
| GDELT DOC 2.0 | **Keyword-searchable.** Free-text query, sanitised to plain words, quoted phrases and `sourcelang:english`. User text never passes GDELT operators through. | `gdelt.py` (`searchable=True`) |
| SEC EDGAR | **Symbol/CIK only** (submissions API per company). With no symbols, **feed-only** (latest 8-K filings Atom feed). EDGAR has its own full-text search (efts), but MinuteLens does not implement it. | `sec_edgar.py` |
| Alpaca News (Benzinga) | **Symbol-only** plus a time range. No keyword parameter. | `alpaca_news.py` |
| Finnhub | **Symbol-only** (`company-news`). With no symbols, **feed-only** (`news?category=general`). | `finnhub_news.py` |
| BLS release calendar | **Feed-only** (whole calendar file). | `economic.py: BlsReleaseCalendar` |
| Federal Reserve press releases (monetary policy) | **Feed-only** (RSS). | `economic.py: FedPressReleases` |
| Marketaux, NewsAPI.org, Federal Register, GlobeNewswire, PR Newswire | **Not implemented** (see §3). | — |

Keyword search across *stored* stories (headline/summary text already ingested from any source) is a backend feature
(service-api). It only finds stories that the sources above delivered.

## 2. Comparison (dated 2026-12-28)

| Source | Coverage | Keyword search | Timestamp precision | Latency | History | Quota | Cost | Display / storage terms |
|---|---|---|---|---|---|---|---|---|
| **SEC EDGAR**: [Accessing EDGAR data](https://www.sec.gov/os/accessing-edgar-data), [EDGAR APIs](https://www.sec.gov/search-filings/edgar-application-programming-interfaces), [Developer resources](https://www.sec.gov/developer) | All EDGAR filers: 8-K (incl. Item 2.02 earnings), 10-Q, 10-K, S-1, 13D/G, proxy filings | No, in this adapter (EDGAR FTS exists) | Seconds. `acceptanceDateTime` is **true UTC** (`…Z`), verified live 2026-12-28 against the filing index page, which shows the same instant in Eastern. The Atom `<updated>` field has an explicit offset. | Near real time (minutes) | Submissions JSON holds the most recent ≥1 year / 1,000 filings. Archives go back to 1994+. | **≤10 requests/s per user**, and the User-Agent must name the app and give a contact e-mail. | Free | US government public data. Show the headline and link to sec.gov. |
| **Alpaca News API** (Benzinga): [Historical news](https://docs.alpaca.markets/docs/historical-news-data), [Real-time news stream](https://docs.alpaca.markets/docs/streaming-real-time-news), [Market data plans](https://docs.alpaca.markets/docs/about-market-data-api) | Benzinga US company news, about 130 articles/day on average per Alpaca | No (symbols + time range) | Seconds (`created_at`, `updated_at` RFC 3339 UTC) | Real time (REST and a WebSocket stream) | Since 2015 | Free "Basic" market-data tier: 200 historical calls/min (official docs, updated 2026-11-24). A third-party tracker reports plan changes in late Nov 2026: **verify**. | Free tier with an Alpaca account. Paid plan $99/mo per docs: **verify** | Benzinga content redistributed by Alpaca. MinuteLens stores headline, summary and link only (`include_content=false`). Commercial redistribution terms: **verify** with Alpaca. |
| **Finnhub**: [API docs](https://finnhub.io/docs/api), [Pricing](https://finnhub.io/pricing) | Company news (aggregated publishers), general market news | No (symbol or category) | Seconds (unix `datetime`) | Near real time | Free: 1 year of company news (third-party sources; **verify**) | Free: **60 calls/min**, plus a 30 calls/s cap | Free plan, **"Personal Use" licence** | The free licence is personal, non-commercial. Show the headline, summary and link to the publisher. |
| **GDELT DOC 2.0**: [DOC 2.0 API announcement](https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/), [About / terms](https://www.gdeltproject.org/about.html) | Worldwide online news in 65 languages. Strong on world events and general reporting. | **Yes** | Seconds, but `seendate` is **when GDELT saw the article** (crawl cycle about 15 min), not the publisher's time | 15–60 min | Rolling window, about 3 months by default (up to 1 year with explicit dates per GDELT blog) | About **1 request / 5 s**. Over that, it returns 429 or a plain-text notice. | Free, no key | "Unlimited and unrestricted use" with a **citation of the GDELT Project and a link**. Article text belongs to the publishers; MinuteLens keeps the title and link only. |
| **BLS release calendar**: [Schedule](https://www.bls.gov/schedule/), [iCalendar help](https://www.bls.gov/help/hlpical.htm) | Scheduled BLS releases (CPI, Employment Situation, PPI, JOLTS, ECI, …) | No | Minutes. "All times on calendar are Eastern Time". | Schedule known in advance. The story is emitted only after the scheduled time. | Calendar year(s) | Polite use. BLS refuses anonymous bots, so send a User-Agent with contact. | Free | US government public data |
| **Federal Reserve Board RSS**: [Feeds](https://www.federalreserve.gov/feeds/), [FOMC press releases](https://www.federalreserve.gov/newsevents/pressreleases.htm) | FOMC statements, minutes and other monetary-policy releases | No | Seconds (RFC 822 `pubDate` with a zone) | Minutes | Recent items in the feed | Polite use | Free | US government public data |
| **BEA release schedule**: [Schedule](https://www.bea.gov/news/schedule) | GDP, PCE, trade, … | No | Minutes (ET) | Scheduled | Year | — | Free | Public. The schedule page offers JSON and ICS. **Not implemented**: next candidate (same shape as BLS ICS). |
| **Marketaux**: [Docs](https://www.marketaux.com/documentation), [Pricing](https://marketaux.com/pricing) | Global financial news with entity/ticker tagging | **Yes** (`search`), plus `symbols`, `published_after` | Seconds | Near real time | Varies | Free: **100 requests/day, 3 articles per request** | Free; Pro tiers from about $199/mo for 50k/day per pricing page (**verify**) | API token in the query string (`api_token`). **Not implemented**: the free tier is too small, and query-string keys leak into logs. |
| **NewsAPI.org**: [Pricing](https://newsapi.org/pricing) | 150k+ general publishers | Yes | Seconds | Developer plan: **24-hour delay** | Developer: 1 month | Developer: about 100 requests/day | Free Developer plan; paid from about $449/mo (third-party; **verify**) | Developer plan "for development and testing in a development environment only… cannot be used in a staging or production environment (including internally)". **Not usable for MinuteLens without a paid plan.** Not implemented. |
| **Federal Register API**: [REST API](https://www.federalregister.gov/reader-aids/developer-resources/rest-api) | Rules, proposed rules, notices, presidential documents | Yes (`conditions[term]`) | Day (publication_date). Public-inspection items have times. | Daily | 1994+ | No key | Free | Public. Not implemented. It is low value for minute-level analysis, because publication dates are day precision. |
| **GlobeNewswire / PR Newswire RSS**: [GlobeNewswire media relations](https://www.globenewswire.com/home/about/media-relations), [PR Newswire terms](https://prnewswire.com/terms-of-use/) | Company press releases | No | Seconds | Minutes | Feed window only | — | Free feeds | Feed-specific reuse terms were **not found**. GlobeNewswire says RSS/ATOM are provided "via our specialized content providers". **Not implemented** until terms permit; ask the operator to obtain written permission. |

## 3. What is implemented

| Adapter | Key / env | Outbound hosts | Kinds |
|---|---|---|---|
| `SecEdgarNews` | `MINUTELENS_SEC_USER_AGENT` = `"<app> <contact e-mail>"` (required by SEC policy; not a secret) | `data.sec.gov`, `www.sec.gov` | filing, earnings (8-K Item 2.02) |
| `AlpacaNews` | `ALPACA_API_KEY_ID`, `ALPACA_API_SECRET_KEY` (secrets, backend only) | `data.alpaca.markets` | company_announcement, earnings, economic_release, general (keyword heuristics) |
| `FinnhubNews` | `FINNHUB_API_KEY` (secret; sent as the `X-Finnhub-Token` header, never in the URL) | `finnhub.io` | company_announcement, earnings, general, world_event |
| `GdeltNews` | none (`MINUTELENS_GDELT_ENABLED=false` disables it) | `api.gdeltproject.org` | world_event, general, … |
| `BlsReleaseCalendar` | `MINUTELENS_CONTACT_USER_AGENT` (falls back to the SEC one) | `www.bls.gov` | economic_release |
| `FedPressReleases` | none | `www.federalreserve.gov` | economic_release |

The full egress allow-list for news is `data.sec.gov, www.sec.gov, data.alpaca.markets, finnhub.io,
api.gdeltproject.org, www.bls.gov, www.federalreserve.gov` (`providers.news.outbound_hosts()`).

`search_mode` per adapter (the `NewsProvider` protocol): `sec_edgar=symbol` (falls back to a feed when no symbols
are given), `alpaca_news=symbol`, `finnhub_news=symbol`, `gdelt=keyword`, `bls_calendar=feed`, `fed_press=feed`.

`time_basis` on each story:
- `published`: the publisher's or provider's own timestamp. Used by EDGAR, Alpaca, Finnhub and the Fed.
- `observed`: GDELT `seendate`, the time GDELT's crawler saw the article.
- `scheduled`: the official BLS calendar time.

**EDGAR form filter (deliberate).** By default MinuteLens ingests only these forms: 8-K, 8-K/A, 10-Q, 10-Q/A, 10-K,
10-K/A, 6-K, 20-F, S-1, S-4, SC/SCHEDULE 13D/13G, SC TO-T, DEF 14A and 424B4.
- **Excluded:** insider and ownership forms 3, 4 and 5, and Form 144 (proposed insider sales). They are numerous and
  routine and would flood the news view.
- **Consequence:** a company whose only recent filings are Forms 4 and 144 shows no EDGAR items. AAPL over 45 days on
  2026-12-28 was such a case.
- **To change it:** pass `SecEdgarNews(env, forms=frozenset({...}))`.

**BLS calendar semantics.**
- `fetch()` returns only releases whose scheduled time has already passed. These are stories with
  `time_basis="scheduled"`.
- `BlsReleaseCalendar.upcoming(client, start, end)` returns future entries for a calendar view. They must not be
  ingested as news.
- The live file starts with VTIMEZONE blocks. The parser reads only VEVENT properties, and `TZID=US-Eastern` maps to
  America/New_York.

**GDELT behaviour.**
- 30 s connect and read timeouts. GDELT answers slowly, even when the answer is a 429.
- A 429 or the plain-text throttle notice becomes `rate_limited`, with `retry_after_s` defaulting to 5.
- The adapter retries once after waiting 5 s + 1 s, and never waits out a `Retry-After` over 30 s.
- Timeout messages name the phase that timed out (connect/TLS vs read).

Rules in every adapter:

- `configured()` is false without its key.
- A failure raises `ProviderError`. The codes are `rate_limited` (429), `provider_unavailable` (5xx, timeout, connection
  error, redirect, non-JSON, oversize), `provider_not_configured` (missing key, 401/403) and `invalid_input` (400/422).
  There is never sample data.
- Text is untrusted. HTML is stripped with a real parser, entities are decoded, and control, zero-width and bidi
  characters are removed. Text is NFC-normalised, headlines are capped at 500 and summaries at 4,000.
- URLs pass `validate_url` (https only, no userinfo, no IP-literal hosts, port 443, at most 2,048 characters), or the
  record is dropped.
- XML is parsed with `defusedxml`, and DTDs and entities are refused.
- Invalid records are dropped and counted (`last_dropped` and `drop_reasons` on each adapter).
- Times keep their true precision. Date-only values become `precision:"day"`.

## 4. Attribution in the app

- Show the publisher, the provider and the original link.
- For GDELT items, show "via GDELT Project" with a link to gdeltproject.org, as GDELT's terms require.
- For SEC items, the link goes to sec.gov.
- For BLS and Fed items, the link goes to the official release page.

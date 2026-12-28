# US stock and ETF price providers: comparison and recommendation

Owner: price-feed. Checked on **2026-12-28** (UTC).

## How this was checked, and its limits

The build sandbox's network policy **blocked direct fetches** of every provider site: docs.alpaca.markets,
alpaca.markets, massive.com, polygon.io, finnhub.io, tiingo.com, twelvedata.com and alphavantage.co all returned
proxy 403. The facts below come from web-search results that quote those official pages, and each claim links to
the official URL that was quoted.

- A claim that only a third-party site supported is marked **(3rd-party, unverified)**.
- Prices and limits change often. Before paying, open the linked official page and confirm them.
- Alpaca's own price cards were reportedly removed from its pricing page in late November 2026 (3rd-party tracker,
  unverified). Treat the **$99/month figure as possibly outdated**.

Nothing was signed up for, bought, or called with real credentials.

## Comparison table (as of 2026-12-28)

| Provider / tier | Real-time or delayed | Venue coverage | 1-min history | Streaming | Quota | Cost |
|---|---|---|---|---|---|---|
| **Alpaca Basic** | Real-time **IEX only**. SIP is historical only, ≥15 min old | IEX exchange only (one venue, a small share of US volume) | Yes. `/v2/stocks/bars`, `timeframe=1Min`, up to 10 000 points/page with `next_page_token`. Depth 2016+ **(3rd-party, unverified)** | WebSocket `wss://stream.data.alpaca.markets/v2/iex`. 1 connection. Symbol cap applies (verify) | 200 req/min **(3rd-party; Alpaca docs page not fetchable)** | Free with an Alpaca account (paper accounts included) |
| **Alpaca Algo Trader Plus** | Real-time SIP | Consolidated: all US exchanges + FINRA TRF | Same, `feed=sip` | `wss://…/v2/sip`, unlimited symbols (3rd-party) | 10 000 req/min for market data (Alpaca staff forum reply) | $99/mo per older pages. Pricing page changed Nov 2026 (3rd-party, unverified) |
| **Massive (ex-Polygon.io) Stocks Basic** | End-of-day / delayed | Consolidated | Minute aggregates, ~2 years (3rd-party) | **None** | 5 calls/min | Free |
| **Massive Starter** | 15-min delayed | Consolidated | Yes, `/v2/aggs/ticker/{T}/range/1/minute/{from}/{to}` with `next_url` | `wss://delayed.massive.com/stocks` (15-min delayed) | Unlimited calls (3rd-party) | ~$29/mo (3rd-party) |
| **Massive Developer** | 15-min delayed | Consolidated, adds trades | Longer history | Delayed WS | Unlimited (3rd-party) | ~$79/mo (3rd-party; some sources say $99) |
| **Massive Advanced** | **Real-time** | Consolidated | 20+ years (3rd-party) | `wss://socket.massive.com/stocks` | Unlimited (3rd-party) | ~$199/mo (3rd-party) |
| **Finnhub Free** | Real-time last trades | US. The WebSocket trade feed is described as IEX-sourced (3rd-party mirror of Finnhub docs) | Stock candles are **premium**. Free returns 403 (3rd-party) | `wss://ws.finnhub.io`, ~50 symbols (3rd-party) | 60 calls/min (official pricing page) | Free, personal / non-professional |
| **Tiingo Free / Power** | Real-time IEX (with a 15 ms IEX-mandated delay) | **IEX only** | IEX intraday REST | `wss://api.tiingo.com/iex` (top-of-book + last trade, "firehose") | Free 50 req/h, 1 000/day, 500 symbols/month (3rd-party). Power 5 000/h, 50 000/day (3rd-party) | Power ~$30/mo personal (3rd-party) |
| **Twelve Data Basic / Grow / Pro** | Basic is labelled "evaluation only" | US equities (venue mix not stated) | Yes | WebSocket only on Pro+. Basic/Grow get 8 trial WS credits | Basic 8 credits/min, 800/day. Grow 55/min. Pro 1 597/min | Free / $29 / $229 per month (official pricing page; one page also says "from $99") |
| **Alpha Vantage** | Free: historical only. Real-time or 15-min delayed needs a paid **entitlement** | Not stated. Exchange-regulated entitlement | `TIME_SERIES_INTRADAY`, `entitlement=realtime\|delayed` | None | Free 25 req/day (official) | Premium from $49.99/mo (delayed). Real-time reported from $99.99/mo (3rd-party) |

### Official URLs used (checked 2026-12-28)

- Alpaca:
  - plans and feeds: https://docs.alpaca.markets/docs/about-market-data-api
  - historical bars, with `limit` 1–10 000, `next_page_token`, `adjustment=raw|split|…` and `feed=sip|iex`: https://docs.alpaca.markets/reference/stockbars
  - WebSocket, with `v2/{feed}`, the `FAKEPACA` test stream, and error 409 "insufficient subscription": https://docs.alpaca.markets/docs/real-time-stock-pricing-data and https://docs.alpaca.markets/docs/streaming-market-data
  - assets, with exchange values AMEX, ARCA, BATS, NYSE, NASDAQ, NYSEARCA, OTC and newer values such as TXSE: https://docs.alpaca.markets/reference/get-v2-assets-1
  - `updatedBars`, which are emitted after the half-minute mark when a late trade arrives and keep the same bar timestamp: https://docs.alpaca.markets/docs/real-time-stock-pricing-data and https://forum.alpaca.markets/t/alpaca-market-data-update-bars/8947
  - market data FAQ: https://docs.alpaca.markets/docs/market-data-faq
- Massive:
  - pricing: https://massive.com/pricing
  - custom bars, including `next_url` with `cursor`: https://massive.com/docs/rest/stocks/aggregates/custom-bars
  - WebSocket quickstart, with real-time `socket.massive.com` vs delayed `delayed.massive.com`: https://massive.com/docs/websocket/quickstart
  - AM per-minute aggregates, which state Basic has no access, Starter/Developer get delayed and Advanced gets real-time: https://massive.com/docs/websocket/stocks/aggregates-per-minute
- Finnhub: https://finnhub.io/pricing
- Tiingo: https://api.tiingo.com/products/iex-api, https://api.tiingo.com/docs/iex/realtime and https://api.tiingo.com/documentation
- Twelve Data: https://twelvedata.com/pricing and https://twelvedata.com/pricing-business
- Alpha Vantage: https://www.alphavantage.co/premium, https://www.alphavantage.co/support/ and https://www.alphavantage.co/documentation/

### Display, storage and redistribution (one personal user)

MinuteLens is a private, single-user app. The backend caches bars for that one user's phone and publishes nothing.

- **Alpaca** and **Finnhub free**: the free plans are framed as personal / non-professional use. Showing the data to
  anyone else, or commercial use, needs a paid plan or exchange agreements. Alpaca broker-partner SIP redistribution
  requires a sales agreement.
- **Tiingo** plans are internal use only. Showing the data to people outside your organisation needs a separate
  redistribution licence (Tiingo IEX product page).
- **Twelve Data**: the free plan is not licensed for commercial use (pricing-business page).
- **Alpha Vantage**: real-time and 15-minute delayed US data are exchange-regulated and need an entitlement.

So: **keep the backend private to the one user, do not share screenshots of live data commercially, and do not expose
the backend to other people.** The user must read and accept each provider's terms when creating the account. This
agent cannot accept terms for them.

## Recommendation (updated 2026-12-28: the user chose Finnhub free)

The user does not want Alpaca and chose **Finnhub free** for prices. Finnhub is now the **primary** adapter
(`providers/prices/finnhub.py`). Alpaca and Massive stay in the code but are only built when their keys are set,
so their hosts are not on the egress allow-list (now `finnhub.io` and `ws.finnhub.io`).

### What is real-time on Finnhub free and what is not

| Need | Finnhub free | How MinuteLens handles it |
|---|---|---|
| Latest trade price | **Real-time trades over the websocket** `wss://ws.finnhub.io?token=…` ([docs](https://finnhub.io/docs/api/websocket-trades)) | Trades become live quotes (SSE `quote`) |
| Venue coverage | **Not confirmed from an official page.** A third-party copy of Finnhub's own API spec ([apis.io mirror](https://apis.io/asyncapis/finnhub/finnhub-asyncapi/)) describes the US trade stream as **IEX** | Treated as possibly single-venue. `coverage_note` says so |
| Quote snapshot | `/api/v1/quote` returns `c` (current), `pc` (previous close), `d`/`dp` (change), `h`/`l`/`o`, and `t` (unix s). **No volume** ([docs](https://finnhub.io/docs/api/quote)) | `last_price=c`, `prev_regular_close=pc`, `day_volume=null` |
| Previous regular close | Finnhub documents `pc` only as "previous close price". Whether it is the official regular-session (auction) close is **unverified**: live calls returned 401 before a key was saved | Passed through as `prev_regular_close` and flagged here |
| 1-minute history | **None on free.** `/stock/candle` is premium (3rd-party sources: free key → 403). The single live probe returned **401 "Invalid API key"** (no key saved yet), so the 403 itself is **not verified** | `bars()` makes no request. It raises `provider_not_configured` ("1-minute history not on Finnhub free; served from recorded bars") and sets `history = "recorded"`. The backend builds bars from the trade stream for watched symbols (contract §14) |
| Symbol / ETF search | `/api/v1/stock/symbol?exchange=US` lists every US symbol with `mic` and `type` ([docs](https://finnhub.io/docs/api/stock-symbols)) | Cached for 24 h. `type` "Common Stock" → stock, "ETP" → etf, anything else → unknown. OTC MICs are excluded |
| Quota | 60 calls/min ([pricing](https://finnhub.io/pricing)). Websocket symbol limit about 50 (3rd-party) | One `/quote` per symbol. The core caches quotes for 5 s. An upstream 429 becomes `provider_unavailable` with `retry_after_s` (contract §13.6) |
| Licence | Free key is for personal / non-professional use | Single private user only |

### Recorded bars (§14): how they are built

- Trades are grouped by their own millisecond timestamp into `[start, start+60 s)` UTC minutes.
- Each bar is built from those trades:
  - OHLC follows trade-timestamp order.
  - Volume is the sum of trade sizes, and `trade_count` is the number of trades.
  - The session comes from the NYSE calendar.
- A minute with no trades has **no bar**.
- The forming minute is `partial` until its end plus 2 s has passed. It then becomes `final`.
- A late trade for a finalized minute re-emits that bar as `corrected` with `revision + 1`. That includes a first
  trade arriving late for a minute that had no bar.
- Some minutes are **never finalized**, because their trades were not all seen:
  - the minute in which the connection started,
  - any minute that was still open when the stream dropped.

  These are counted in `incomplete`. They appear in `/v1/coverage` as recording gaps, which the core records.
- Trade conditions: no official Finnhub condition table was reachable, so **every trade is used by default**.
  `FINNHUB_EXCLUDED_CONDITIONS=12,…` lists condition codes whose trades must not update last price or OHLC. Such
  trades are counted in `excluded_trades`.
- Because the stream may be IEX-only, recorded volume can be a small fraction of consolidated volume. Prices are
  single-venue trades.

**Never claimed:** no tier covers every exchange or every story. If Finnhub's stream is IEX-only, MinuteLens shows
IEX trades only.

### Earlier recommendation (kept for reference)

Before the user's decision, the recommendation was:
- **Alpaca Basic (IEX, free)**, with Algo Trader Plus (SIP) as the paid full-coverage path.
- **Massive** as the alternate (Starter ~$29/mo delayed, Advanced ~$199/mo real-time).

These adapters still exist and are tested, but are disabled unless their keys are set.

## Exactly what each configuration shows in MinuteLens

| Setting | `feed.mode` | `delay_seconds` | `coverage_note` |
|---|---|---|---|
| **Finnhub free (primary)** | `realtime` while trades flow; `stale` / `closed` per §5 | 0 | Finnhub trade stream (US); venue coverage not confirmed by Finnhub docs (third-party copies say IEX only), so volume may be a fraction of the consolidated tape[; bars built by your MinuteLens server since …] |
| Alpaca `iex` (free) | `realtime` (or `stale` / `closed`) | 0 | IEX venue only (~2–3 % of US volume); not consolidated, so prices and volume can differ from the consolidated tape |
| Alpaca `sip` (paid) | `realtime` | 0 | consolidated (SIP): all US exchanges plus FINRA TRF off-exchange prints |
| Alpaca `delayed_sip` (free, REST) | `delayed` | 900 | consolidated (SIP), 15-min delayed |
| Massive `delayed` (Starter/Developer) | `delayed` | 900 | consolidated (SIP), 15-min delayed (Massive Starter/Developer) |
| Massive `realtime` (Advanced) | `realtime` | 0 | consolidated (SIP) real-time, all US exchanges plus FINRA TRF (Massive Advanced) |

How the mode is set:

- `stale` is reported during the **regular session** when nothing newer than 2 × 60 s has arrived. For delayed feeds,
  the 900 s delay is allowed for.
- Extended sessions are not judged stale, because a minute with no trades is normal there, especially on IEX.
- `closed` is reported outside every session (weekends, holidays, 20:00–04:00 ET).

## Activation (shortest secure path, Finnhub)

1. The user creates a free Finnhub account and copies the API key. The user does this; this agent signed up for
   nothing.
2. On the backend host only, set `FINNHUB_API_KEY` as an environment variable or Docker secret. It is needed for
   both:
   - REST, where it is sent only as the `X-Finnhub-Token` header;
   - the websocket. Finnhub only accepts the key as a URL query `token`. The adapter never logs that URL, and
     connection errors are re-raised without the library's message.
3. Egress allow-list: `finnhub.io` and `ws.finnhub.io`.
4. Proxy-injection setups (a network secret for `finnhub.io` in header `X-Finnhub-Token`): set
   `FINNHUB_KEY_VIA_PROXY=1` instead of a key.
   - REST then sends a dummy header value, which the proxy replaces.
   - **The websocket cannot work this way**, because a proxy cannot add a query token. Live trades and recorded bars
     still need `FINNHUB_API_KEY` in the backend.
5. Verify the first live result:
   - `GET /v1/quotes?ids=XNAS:AAPL` should show `feed.provider=finnhub`.
   - Then add AAPL to the watch list. During market hours, SSE `quote` events should arrive within seconds, and
     `bar` events within about a minute after recording starts.

### Live checks made from the sandbox (2026-12-28)

All requests sent a dummy `X-Finnhub-Token`, so that the network proxy could inject the user's saved key:

| Request | Result |
|---|---|
| `GET /api/v1/quote?symbol=AAPL`, first attempt | **HTTP 401** `{"error":"Invalid API key"}` |
| `GET /api/v1/quote?symbol=AAPL`, retried at 01:00:14Z | **HTTP 401** `{"error":"Invalid API key"}` |
| `GET /api/v1/stock/symbol?exchange=US` | **HTTP 401**, 27 bytes, no list |
| `GET /api/v1/stock/candle?symbol=AAPL&resolution=1&…` | **HTTP 401** `{"error":"Invalid API key"}` |

The key had not been injected yet. Live checks stopped there, as instructed. The 403-on-free behaviour for candles,
the symbol count, and the meaning of `pc` are therefore **unverified**. The websocket cannot be verified from here
with header injection.

## Activation (previous adapters: Alpaca / Massive, disabled unless keys are set)


1. Create a free Alpaca account and generate **paper** API keys. The user does this; no funding is needed for
   market data.
2. On the backend host only, set the environment variables (or Docker secrets):
   - `ALPACA_API_KEY_ID`
   - `ALPACA_API_SECRET_KEY`
   - optionally `ALPACA_DATA_FEED=iex|sip|delayed_sip`
   - optionally `ALPACA_TRADING_HOST=paper-api.alpaca.markets`, the default, used only for the read-only asset list.
3. Allow egress to `data.alpaca.markets`, `stream.data.alpaca.markets` and `paper-api.alpaca.markets`.
4. Verify the first live result with `GET /v1/quotes?ids=XNAS:AAPL`. The response should show `feed.provider=alpaca`
   and `coverage_note` "IEX venue only…", with `last_trade_at` within the last minute during market hours.
   Outside hours, `mode` is `closed`.

For Massive, set `MASSIVE_API_KEY` and `MASSIVE_FEED=delayed|realtime`, and allow `api.massive.com` plus
`delayed.massive.com` or `socket.massive.com`.

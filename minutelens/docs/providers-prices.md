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

## Recommendation

1. **Primary: Alpaca, free Basic plan, `ALPACA_DATA_FEED=iex`.** This is the cheapest honest path to *live* data:
   free, real-time, WebSocket trades and minute bars, late-bar corrections (`updatedBars`), and paginated 1-minute
   history.
   - **What you get:** prices and volume from the **IEX exchange only**. That is not the whole market: IEX carries
     roughly 2–3 % of US consolidated volume. This figure is a commonly cited estimate that could not be verified from
     an official page this session.
   - IEX volume is far below consolidated volume. Prices are IEX trades and can differ slightly from the consolidated
     last sale. Illiquid symbols can have minutes with no IEX trade; those minutes stay missing.
   - The previous close comes from Alpaca's IEX daily bar. It is the last IEX regular-hours trade, not the official
     closing auction price.
   - Every response says this in `coverage_note`.
2. **Upgrade path for full coverage: Alpaca Algo Trader Plus, `ALPACA_DATA_FEED=sip`.** Real-time consolidated SIP
   across all US exchanges plus off-exchange (FINRA TRF) prints. The cost was $99/mo per older pages; confirm the
   current price on alpaca.markets.
   - Free alternative for consolidated data: `ALPACA_DATA_FEED=delayed_sip` gives consolidated data **15 minutes
     delayed**, over REST only. Alpaca has no delayed SIP WebSocket. The core must poll at most once a minute, and
     the feed is labelled `delayed`, `delay_seconds=900`.
3. **Alternate: Massive Starter (~$29/mo, 15-min delayed, consolidated) or Advanced (~$199/mo, real-time).**
   - Implemented as a second adapter in case Alpaca is unavailable or the user prefers consolidated delayed data.
   - Massive Basic (free) has 5 calls/min and no WebSocket, so it is not useful for live monitoring. The adapter
     surfaces Basic's 403 errors as `forbidden`.
4. **Not recommended as primary:**
   - Finnhub free: no 1-minute candles on free.
   - Tiingo: IEX only, like Alpaca free, but hourly limits are tight on the free plan.
   - Twelve Data: free is for evaluation only, and WebSocket needs Pro.
   - Alpha Vantage: 25 requests/day free, and real-time needs a paid entitlement.

**Never claimed:** no tier listed here covers every story or every exchange. Even SIP covers US-listed instruments
on US venues only. OTC symbols are excluded from search in v1.

## Exactly what each configuration shows in MinuteLens

| Setting | `feed.mode` | `delay_seconds` | `coverage_note` |
|---|---|---|---|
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

## Activation (shortest secure path)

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

# What the MinuteLens server keeps

This covers the private backend you run yourself; the app shows the same text under Settings → "What the server
keeps". Only you, the server operator, can read this data. Nobody else operates the server.

## Stored on the server

| Data | Why | Retention (default, configurable) |
|---|---|---|
| Device record: id, the name you gave at enrollment, enrollment time, last refresh time, revocation time and reason | Sessions and revocation | While the device is enrolled. A revoked device's record, token hashes and watched ids are deleted automatically 90 days after revocation, or at once with `admin purge --device <id>` |
| SHA-256 hashes of access tokens, refresh tokens and enrollment codes. Plaintext tokens are never stored. | Authentication | 1 day after expiry. Sessions end at most 90 days after enrollment. |
| News stories from the configured sources: headline, summary, publisher, link, times, matched instruments | News views and correlation | 90 days after first receipt |
| Coverage records: when each provider was polled successfully or was down | "Confirmed coverage" and outage display | 90 days |
| **Watched instrument ids per device**: the watchlist ids the app sends when it opens the live stream (e.g. `XNAS:AAPL`), with the time last sent | The server streams prices for the union of all enrolled devices' watchlists and, with `MINUTELENS_PRICE_PROVIDER=finnhub` (no minute history), records 1-minute bars from it | Replaced each time the device connects. Deleted 30 days after it was last sent, when the device is revoked, or by `admin purge --device` |
| One-minute bars: fetched from Alpaca (the default price source) or an optional alternate provider, or built by the server from the Finnhub real-time trade stream when Finnhub is chosen for prices | Charts, event windows and correlation | 30 days |
| Price-recording coverage: when the trade stream was up or down, per provider and per watched instrument | Showing recording gaps instead of hiding them | 90 days |
| Last quotes | Showing the last real price, marked stale, during an outage | 7 days |
| Instrument reference data: symbol, MIC, name and SEC CIK for every instrument id the server has seen (watchlists, `MINUTELENS_WATCH_IDS`, and ids asked for in quotes, bars and news requests), plus SEC's public ticker list (cached daily). **Not linked to a device.** | Company matching for news links, without a price key | 90 days after last update |
| Server logs (`/data/logs`): method, path without query string, status, duration, device id, provider errors with secrets redacted. No client IP addresses and no request bodies. The Caddy fallback writes no access log. | Operations and security events | **At most 14 days**: rotated daily at UTC midnight; older files are deleted |

## Not stored

- Watchlist names, order or settings. The full watchlist stays on the phone. The server keeps only the instrument
  ids listed above (needed to monitor prices while the phone is closed). Other ids the phone asks for
  (`/v1/quotes?ids=…`, `/v1/bars`, news `ids=`) are added to the shared instrument reference data, with no record of
  which device asked or when.
- Search queries and per-device symbol history. The only per-device counters are the in-memory rate-limit and
  daily provider-budget counters. They are lost on restart and reset daily.
- Provider API keys. They are not in the database, logs or backups; they live in Docker secrets or environment
  variables.
- Analytics, crash reports, location or advertising identifiers.

## Who else sees what

Data providers see the symbols and search terms the backend forwards to them, plus the server's IP address. The price
provider (Alpaca by default, Finnhub if chosen) sees the watched symbols the server subscribes to on its stream. SEC
sees the server download its public ticker files once a day (no symbols are sent). Each
provider's own privacy terms apply; they are listed in `docs/providers-prices.md` and `docs/providers-news.md`. The
backend never opens article links. Your phone opens them only when you tap "Open original".

## Deleting data

- **Phone:** Settings → Sign out revokes the server session, then deletes the tokens and the Keystore key. Delete
  all data also clears the watchlist, caches and settings.
- **Server**, as operator: these commands are in `deploy/README.md` §8.

| Command | Effect |
|---|---|
| `admin revoke <id>` | Revokes one device |
| `admin revoke --all` | Revokes every device |
| `admin purge` | Applies retention now |
| `admin purge --device <id>` | Deletes one device record and its token hashes |
| `admin purge --all-caches` | Deletes all cached news and prices |
| `docker compose down -v` | Deletes everything |

Backups you make of the database contain the data above, including token hashes but no keys. Store them encrypted,
or delete them.

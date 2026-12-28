# What the MinuteLens server keeps

This covers the private backend you run yourself; the app shows the same text under Settings → "What the server
keeps". Only you, the server operator, can read this data. Nobody else operates the server.

## Stored on the server

| Data | Why | Retention (default, configurable) |
|---|---|---|
| Device record: id, the name you gave at enrollment, enrollment time, last refresh time, revocation time and reason | Sessions and revocation | Until you delete it (`admin purge --device <id>`) |
| SHA-256 hashes of access tokens, refresh tokens and enrollment codes. Plaintext tokens are never stored. | Authentication | 1 day after expiry. Sessions end at most 90 days after enrollment. |
| News stories from the configured sources: headline, summary, publisher, link, times, matched instruments | News views and correlation | 90 days after first receipt |
| Coverage records: when each provider was polled successfully or was down | "Confirmed coverage" and outage display | 90 days |
| **Watched instrument ids per device**: the watchlist ids the app sends when it opens the live stream (e.g. `XNAS:AAPL`), with the time last sent | The server records the trade stream for the union of all enrolled devices' watchlists (Finnhub free has no minute history) | Replaced each time the device connects. Deleted 30 days after it was last sent, when the device is revoked, or by `admin purge --device` |
| One-minute bars: built by the server from the Finnhub real-time trade stream, or fetched from an optional alternate provider | Charts, event windows and correlation | 30 days |
| Price-recording coverage: when the trade stream was up or down, per provider and per watched instrument | Showing recording gaps instead of hiding them | 90 days |
| Last quotes | Showing the last real price, marked stale, during an outage | 7 days |
| Instrument reference data (symbol, name, exchange) | Search and company matching | 90 days after last use |
| Container logs: method, path without query string, status, duration, device id, provider errors with secrets redacted | Operations and security events | Rotated, 5 × 10 MB, roughly 14 days or less |

## Not stored

- Watchlist names, order or settings. The full watchlist stays on the phone. The server keeps only the instrument
  ids listed above (needed to record prices while the phone is closed). It sees other symbols the phone asks for
  (`/v1/quotes?ids=…`) only while answering.
- Search queries and per-device symbol history. The only per-device counters are the in-memory rate-limit and
  daily provider-budget counters. They are lost on restart and reset daily.
- Provider API keys. They are not in the database, logs or backups; they live in Docker secrets or environment
  variables.
- Analytics, crash reports, location or advertising identifiers.

## Who else sees what

Data providers see the symbols and search terms the backend forwards to them, plus the server's IP address. Finnhub
sees the watched symbols that the server subscribes to on its trade stream. Each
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

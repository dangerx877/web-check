# MinuteLens backend: private deployment

The backend is a small FastAPI service. It holds the provider keys, monitors news continuously, caches prices and
news in SQLite, and serves the phone over authenticated HTTPS. **It does not need to be on the public internet.**

The recommended setup is a home server, NAS, or small VM on your **Tailscale** tailnet, with HTTPS from
`tailscale serve`. In that setup:

- the API listens only on `127.0.0.1:8000`;
- Tailscale terminates TLS with a publicly trusted certificate for `<machine>.<tailnet>.ts.net`;
- only devices on your tailnet can reach it.

A Caddy public-proxy profile is included as a fallback.

> Never expose the API port itself (plain HTTP) on a public interface. `python -m minutelens_api` refuses to bind a
> public address unless you override it explicitly.

## 1. Prerequisites

- Docker Engine 24+ with the Compose plugin.
- Option A (recommended): Tailscale on the server and on the phone, with HTTPS certificates enabled for the tailnet
  (admin console → DNS → HTTPS certificates). The machine name appears in public Certificate Transparency logs.
- Option B (fallback): a DNS name pointing at the server, with ports 80 and 443 open, for Caddy's ACME certificate.

## 2. Configure (no secrets in files that get committed)

```sh
cd minutelens/deploy
cp .env.example .env && chmod 600 .env          # fill in the non-secret settings
mkdir -p secrets && chmod 700 secrets
for f in alpaca_api_key_id alpaca_api_secret_key finnhub_api_key minutelens_cursor_key; do
  : > secrets/$f; chmod 400 secrets/$f            # an empty file means "provider not configured"
done
chmod 600 secrets/minutelens_cursor_key && openssl rand -base64 32 > secrets/minutelens_cursor_key \
  && chmod 400 secrets/minutelens_cursor_key
# Put each key in its own file with an editor (do not paste keys into shell history), e.g.:
#   chmod 600 secrets/alpaca_api_key_id && $EDITOR secrets/alpaca_api_key_id && chmod 400 secrets/alpaca_api_key_id
# Compose bind-mounts secret files with their host owner and mode; the container runs as uid 10001:
sudo chown 10001:10001 secrets/*        # keep mode 0400; do not make them world-readable
```

Minimum settings in `.env`:

- `MINUTELENS_PUBLIC_URL=https://<machine>.<tailnet>.ts.net`
- `MINUTELENS_ALLOWED_HOSTS=<machine>.<tailnet>.ts.net`
- `MINUTELENS_SEC_USER_AGENT="MinuteLens personal you@example.com"` (SEC EDGAR requires a contact)
- optionally `MINUTELENS_WATCH_IDS=XNAS:AAPL,ARCX:SPY` for 24/7 monitoring

**Company matching works without a price key.** The server downloads SEC's official
`company_tickers.json` and `company_tickers_exchange.json` once a day (through the same egress allow-list, with the
SEC User-Agent above) and adds a CIK and company name to every instrument id it sees: `MINUTELENS_WATCH_IDS`, the
phones' watchlists and the ids the app asks for in quotes, bars and news. Filings and provider-tagged stories then
link to those ids, and stored stories are re-matched when a new id appears. SEC's exchange field names an exchange
*group* ("NYSE" also covers NYSE Arca and NYSE American), so the server never derives a MIC from it except Nasdaq →
`XNAS`; when SEC does not confirm the MIC of a watchlist id, the link reason says "venue not confirmed".
`/v1/status.instrument_universe` shows the counts.

Keys are read only from `/run/secrets/*` (Docker secrets) or environment variables. They are never written to the
database, logs or API responses. `/v1/status` reports only `configured: true/false`. A world-readable secret file
logs a warning at startup.

**Prices come from Alpaca (the default).** Put your Alpaca market-data Key ID in `secrets/alpaca_api_key_id` and
the Secret Key in `secrets/alpaca_api_secret_key`. These are the free paper-trading account keys; no funding is
needed. `ALPACA_DATA_FEED=iex` (the default) is free real-time data from the **IEX exchange only**, a small share
of US volume, and the app labels it that way. `sip` is all US exchanges and needs a paid Alpaca plan. The same keys
also enable Alpaca (Benzinga) company news. Alpaca supplies 1-minute history, so charts work right away.

**Finnhub** (`secrets/finnhub_api_key`) adds Finnhub company news. Its prices are used only if you set
`MINUTELENS_PRICE_PROVIDER=finnhub`. Finnhub free has no 1-minute history, so in that mode the server builds
1-minute bars itself from Finnhub's real-time trade stream (contract §14):

- Recording covers the instruments on every enrolled phone's watchlist (sent when the app opens its live stream)
  plus `MINUTELENS_WATCH_IDS`, at most 50.
- History starts when recording starts (`recorded_since` in `/v1/bars`). A minute with no trades has no bar.
- Time when the server or the stream was down shows up as a gap in `/v1/coverage?kind=prices&id=…` and is never
  filled.
- Keep the server running during market hours if you want unbroken charts.

Alpaca and Massive remain optional alternates. To use them, uncomment their secrets in `docker-compose.yml`; they
are only built when their keys exist. Which keys enable what is covered in `docs/providers-prices.md` and
`docs/providers-news.md`. Without any key, SEC EDGAR, BLS, the Federal Reserve and GDELT news still work. Prices then
report `provider_not_configured`; they are never replaced with sample data.

## 3. Start

```sh
docker compose build
docker compose up -d
docker compose ps                       # api should become "healthy"
```

**Option A, Tailscale** (on the host, not in the container):

```sh
sudo tailscale serve --bg --https=443 http://127.0.0.1:8000
tailscale serve status
```

**Option B, Caddy public proxy:**

1. Set `MINUTELENS_DOMAIN` and `MINUTELENS_ALLOWED_HOSTS` (the same name) in `.env`.
2. Run `docker compose --profile caddy up -d`.

`docker-compose.yml` sets `MINUTELENS_TRUSTED_PROXIES` to Caddy's fixed address `172.28.0.10` by default, so the real
client IP (from Caddy's `X-Forwarded-For`) counts for the per-IP, enrollment and refresh limits (SR-40). Without it,
every Internet client would share Caddy's IP and one scanner could lock your phone out of refresh. Outside compose,
`python -m minutelens_api` refuses to start when `MINUTELENS_DOMAIN` is set and `MINUTELENS_TRUSTED_PROXIES` is
empty, and the API logs one `security_event=untrusted_proxy` warning if `X-Forwarded-For` arrives from an untrusted
peer.

Caddy proxies only `/v1/*` and caps request bodies at 16 KB. It writes no access log; the API logs each request
(method, path without query, status, duration, device id) itself. With a public endpoint, the enrollment attempt limits and code entropy are what stop
brute force, so keep codes short-lived and revoke unused ones.

## 4. Enroll the phone (one-time code; there is no shared password)

```sh
docker compose exec api python -m minutelens_api.admin enroll --name "Galaxy S24"
```

This prints an enrollment string, `https://<host>/#ML1-XXXXX-XXXXX-XXXXX-XXXXX`, which is valid for 10 minutes and
works once.

1. In the app, open Settings → Connect to server.
2. Paste the string and confirm the host shown.

The code appears only in your terminal. The server stores just its SHA-256.

Other admin commands:

```sh
docker compose exec api python -m minutelens_api.admin list                  # devices
docker compose exec api python -m minutelens_api.admin revoke <device_id>    # lost phone: effective on next request, streams ≤ 60 s
docker compose exec api python -m minutelens_api.admin revoke --all --yes
docker compose exec api python -m minutelens_api.admin codes revoke          # cancel unused enrollment codes
```

## 5. Verify the first live result

Access tokens exist only on the phone, so the simplest check is the app's "Server status" screen. You can also
check from the server:

- `docker compose exec api grep -E "provider .* failed|retention" /data/logs/minutelens.log` shows provider errors.
  Keys and tokens are redacted.

**Logs (SR-39).** The API writes `/data/logs/minutelens.log` (inside the data volume), rotated at UTC midnight.
At most 14 days of logs exist: the current file plus 13 dated files; older files are deleted at rotation, at
start-up and by the 6-hourly retention job (`MINUTELENS_LOG_RETENTION_DAYS`, at most 14). Docker's log drivers
rotate by size only, so the api container's stdout is not stored (`logging: driver: none`). To follow the log:
`docker compose exec api tail -f /data/logs/minutelens.log`. To debug a container that will not start, run it in the
foreground with `docker compose run --rm api`. If you prefer the host journal, set `driver: journald` for the api
service and `MaxRetentionSec=14day` in `/etc/systemd/journald.conf`.
- The app's status screen calls `/v1/status`. It lists every provider with `configured`, `healthy`, `mode`, `as_of`,
  `last_dropped` and any `outage`.

## 6. Stop, update, tear down

```sh
docker compose stop                     # stop (data kept)
docker compose pull && docker compose build --pull && docker compose up -d   # update
docker compose down                     # remove containers (data volume kept)
sudo tailscale serve reset              # if you used tailscale serve
```

## 7. Backup and restore

The only state is the SQLite database in the `minutelens_minutelens-data` volume. It holds:

- device records and token **hashes**;
- cached news and prices;
- coverage records.

It holds **no provider keys**. Keys live in `deploy/secrets/`; back them up separately or keep them in your password
manager, never next to the DB backup.

```sh
docker compose exec api python -c "import sqlite3; s=sqlite3.connect('/data/minutelens.db'); d=sqlite3.connect('/tmp/backup.db'); s.backup(d); d.close()"
docker compose cp api:/tmp/backup.db ./minutelens-backup-$(date +%F).db && chmod 600 ./minutelens-backup-*.db
```

To restore:

1. Run `docker compose stop api`.
2. Copy the file into the volume as `/data/minutelens.db`, for example with
   `docker run --rm -v minutelens_minutelens-data:/data -v $PWD:/b alpine cp /b/<file> /data/minutelens.db`.
3. Run `docker compose start api`.

Restored token hashes stay valid until they expire. Revoke devices if a backup may have leaked.

## 8. Data retention and deletion

What the server keeps, and for how long, is described in [`docs/privacy.md`](../docs/privacy.md). Defaults:

| Data | Default retention |
|---|---|
| Stories and coverage | 90 days |
| Bars (including bars recorded from the Finnhub trade stream) | 30 days |
| Watched instrument ids per device | 30 days after the device last sent its watchlist; removed on revoke/purge |
| Quotes | 7 days |
| Expired tokens and codes | 1 day after expiry |
| Revoked device records (name, times) | 90 days after revocation (`MINUTELENS_RETENTION_REVOKED_DEVICES_DAYS`) |
| Instrument reference data (ids, SEC CIK/name) | 90 days after last update |
| API logs (`/data/logs`) | 14 days, rotated daily |

The defaults can be changed with `MINUTELENS_RETENTION_*`. A purge job runs every 6 hours.

```sh
docker compose exec api python -m minutelens_api.admin purge                    # apply retention now
docker compose exec api python -m minutelens_api.admin purge --device <id>      # delete one device record + token hashes
docker compose exec api python -m minutelens_api.admin purge --all-caches --yes # delete all cached news/prices/coverage
docker compose down -v                                                          # delete EVERYTHING (DB volume, Caddy certs)
rm -rf secrets .env                                                             # delete keys and config
```

## 9. Running without Docker (development)

```sh
cd minutelens/backend
python3.13 -m venv .venv && .venv/bin/pip install --require-hashes --no-deps -r requirements.lock
.venv/bin/pip install pytest pytest-asyncio respx                # tests only
MINUTELENS_DB_PATH=./data/minutelens.db .venv/bin/python -m minutelens_api   # binds 127.0.0.1:8000
.venv/bin/python -m minutelens_api.admin enroll --name dev-phone
.venv/bin/python -m pytest -q
```

## Network egress

The backend makes outbound requests only to the hosts of *configured* adapters plus the keyless public sources (SEC,
BLS, Federal Reserve, GDELT unless `MINUTELENS_GDELT_ENABLED=false`) (SR-35): HTTPS on port 443, with
redirects off, certificate verification on and response bodies capped at 10 MiB. Websocket streams are opened by the core's own
connect hook (contract §13.8), only to `wss://` hosts on the same list (`ws.finnhub.io`), with env proxies ignored.

Finnhub's websocket requires the key in the URL query (`?token=`). The URL is never logged, connection errors are
re-raised without the URL, and the redaction filter removes `token=` values.

Every upstream call is charged to the requesting device's daily provider budget (`MINUTELENS_PROVIDER_DAILY_BUDGET`,
default 5 000): a 50-id quote request costs 1 call with Alpaca (multi-symbol snapshots) but 50 with Finnhub. A
process-wide per-host limiter (`MINUTELENS_HOST_RATE_LIMITS`, default `finnhub.io=50/60`) keeps all callers together
under Finnhub's free 60/min (SR-33).

The allowed host list is shown in `/v1/status`, through the providers, and in `docs/agents/service-api.md`. Proxy
environment variables are ignored. Set `MINUTELENS_EGRESS_PROXY` only if outbound traffic must go through a forward
proxy; the allow-list still applies. For defence in depth you can also restrict container egress to TCP 443 at the
host firewall.

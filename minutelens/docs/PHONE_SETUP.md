# MinuteLens on your Samsung Galaxy: setup

## 1. Install the app (debug build)

1. Copy `MinuteLens-1.0.0-debug.apk` to the phone (USB, Google Drive or email to yourself).
2. Open it from **My Files**. Android asks once to allow installs from that app (Settings → Apps → Special access →
   Install unknown apps → your file manager → Allow). Then tap **Install**.
3. Turn that permission back off afterwards if you like.

This is a **debug build** signed with the standard Android debug key. That is fine for your own phone. A release build
must be signed with **your own** key; see "Release build" in `README.md`. An update installs over the old version
only when both are signed with the same key.

The app works immediately in **Demo mode** (Settings → Demo mode). Everything there is synthetic, under a purple
"DEMO" banner.

## 2. Real data: run your MinuteLens server

Your provider keys never go into the app. They live on a small server you run on your PC or a cheap VPS.

1. Install Docker and Tailscale on that machine. Install Tailscale on the phone too and sign in to the same account.
2. Follow `deploy/README.md` §2–§3:
   - put the Alpaca Key ID and Secret Key in `deploy/secrets/alpaca_api_key_id` and `alpaca_api_secret_key`, and the
     Finnhub key (optional, for news) in `deploy/secrets/finnhub_api_key`;
   - set `MINUTELENS_SEC_USER_AGENT` in `.env` to "MinuteLens personal <your email>", because SEC requires a contact;
   - run `docker compose up -d --build`, then `tailscale serve --bg 8000`.
3. Make a one-time pairing code (valid 10 minutes):
   `docker compose exec api python -m minutelens_api.admin enroll --name "Galaxy"`

## 3. Pair the phone

In the app: **Settings → Server URL** `https://<machine>.<tailnet>.ts.net` → **Enroll** → type the code. Turn Demo
mode off. The watchlist badge then shows **Realtime (IEX)**, **Delayed**, **Stale**, **Closed** or **Offline**, never
demo data.

**First live check:** add AAPL in Search. The price, its time, and "Source alpaca (IEX) …" appear. Open News: SEC,
BLS and Federal Reserve items appear within a few minutes, and the last 3 days are back-filled.

## 4. Sign out and delete

- **Settings → Sign out** revokes the session on the server and deletes the tokens and their Keystore key.
- **Settings → Delete all data** also clears the watchlist, caches and settings.
- **Uninstalling** removes everything on the phone; backups are disabled.
- What the server keeps, and how to purge it, is shown in **Settings → What the server keeps** (also `docs/privacy.md`).

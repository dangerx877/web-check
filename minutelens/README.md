# MinuteLens

An Android app plus a small private server for one question: *what news came out around this price move, and had the
move already started when the story arrived?* It covers US-listed stocks and ETFs, minute by minute.

| Part | Path | Tech |
|---|---|---|
| Android app | `android/app` | Kotlin, Jetpack Compose, minSdk 29, targetSdk 36 |
| Analysis library (event windows, correlation) | `analysis` | pure Kotlin, independent Python reference in `analysis/reference` |
| Backend (auth, provider access, caching, monitoring) | `backend` | Python 3.13, FastAPI, SQLite |
| Deployment | `deploy` | Docker Compose, Tailscale-first |
| Shared API contract | `contract/CONTRACT.md` | normative |

Data:
- **Prices:** Alpaca (free plan: real-time, IEX venue only); Finnhub as an option. See `docs/providers-prices.md`.
- **News:** SEC EDGAR, BLS, Federal Reserve and GDELT, all keyless; plus Alpaca/Benzinga and Finnhub with keys. See
  `docs/providers-news.md`.

Phone setup is in `docs/PHONE_SETUP.md`; server start, stop, backup and deletion in `deploy/README.md`; privacy and
retention in `docs/privacy.md`. Test results are in `docs/qa-report.md`, security review in `docs/security-review.md`,
and what each agent did in `docs/agents/`.

## Build (reproducible)

Requires JDK 17+ (21 used), Android SDK platform `android-37.2` and build-tools 36.1.0, and Python 3.13.

```sh
cd minutelens
echo "sdk.dir=$ANDROID_HOME" > local.properties
./gradlew --no-daemon :analysis:test :android:app:testDebugUnitTest :android:app:assembleDebug
# If Maven Central rate-limits Robolectric downloads, add: -I android/app/tools/mirror.init.gradle
cd backend && python3.13 -m venv .venv && .venv/bin/pip install --require-hashes --no-deps -r requirements.lock
.venv/bin/pip install pytest pytest-asyncio respx && .venv/bin/python -m pytest -q
```

## Release build signed with your own key

The key stays with you; nothing in this repo or CI holds it.

```sh
keytool -genkeypair -v -keystore ~/minutelens-release.jks -alias minutelens -keyalg RSA -keysize 4096 -validity 10000
./gradlew :android:app:assembleRelease
$ANDROID_HOME/build-tools/36.1.0/zipalign -p 4 android/app/build/outputs/apk/release/app-release-unsigned.apk mlr.apk
$ANDROID_HOME/build-tools/36.1.0/apksigner sign --ks ~/minutelens-release.jks --out MinuteLens-release.apk mlr.apk
$ANDROID_HOME/build-tools/36.1.0/apksigner verify --print-certs MinuteLens-release.apk && sha256sum MinuteLens-release.apk
```

A release-signed app cannot update over the debug build (different key): uninstall the debug build first.

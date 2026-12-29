# release-qa — independent checks

Agent: release-qa. Edits are limited to `qa/**`, `docs/qa-report.md` and this file. No product code or build file
was edited, and nothing was committed. Full results, evidence and defects are in **`docs/qa-report.md`**.

## What I built

| Path | What it is | How to run |
|---|---|---|
| `qa/independent_math.py` | Contract §9–§10, written from CONTRACT.md only, stdlib | `python3 qa/independent_math.py` (`QA_DUMP=qa/build/python_actual.json` writes the full output) |
| `qa/fixtures/make_fixtures.py`, `qa/fixtures/*.json` | 14 hand-computed edge fixtures | `python3 qa/fixtures/make_fixtures.py` |
| `qa/kotlin-check/` | Standalone Gradle project that compiles `analysis/src/main` as sources and compares it with the fixtures and the Python output | `./gradlew --no-daemon -p qa/kotlin-check test` (run the Python with `QA_DUMP` first) |
| `qa/backend_flows.py` | HTTP driver for a running backend (`auth`, `data`, `limits`, `ratelimit`, `outage` phases) | `MINUTELENS_DB_PATH=… python3 qa/backend_flows.py http://127.0.0.1:8765 auth` |
| `qa/backend-results/` | Recorded outputs (tokens redacted) and server logs of 3 runs, plus the teardown transcript | |
| `qa/android-screenshots/` | Robolectric NATIVE screenshot test plus a touch-target probe, wired by an init script | `./gradlew --no-daemon -I android/app/tools/mirror.init.gradle -I qa/android-screenshots/qa-screenshots.init.gradle :android:app:testDebugUnitTest --tests 'qa.screens.*'` |
| `qa/screenshots/*.png`, `a11y-report.txt` | 25 screenshots and the probe output | |
| `qa/device-test-plan.md` | adb plan for the Samsung Galaxy (all steps NOT RUN) | |

## Outcome (2026-12-28)

- Math: the Kotlin library agrees with my independent implementation on the acceptance example and on 14 edge
  fixtures. One precedence disagreement (crossing vs unavailable) was adjudicated in Kotlin's favour.
- Tests: analysis 29/29, app 63/63 (11 Robolectric UI), backend 298/298, QA Kotlin check 2/2, QA screenshots 2/2.
- Defects: 2 High (QA-01 news search 500 on a slow provider; QA-02 demo prices leak into live mode), 1 Medium
  (QA-03 no instrument links without a price key), plus Low and cosmetic items. Owners and repros are in the report.
- Not run: anything that needs a device, a Finnhub key, GDELT or Docker.

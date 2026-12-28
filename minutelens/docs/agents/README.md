# Agent work areas

| Agent | Edits only |
|---|---|
| android-app | `android/app/**` |
| price-feed | `backend/minutelens_api/providers/prices/**`, `backend/minutelens_api/calendar.py`, `backend/tests/prices/**`, `docs/providers-prices.md` |
| news-feed | `backend/minutelens_api/providers/news/**`, `backend/minutelens_api/matching.py`, `backend/minutelens_api/clustering.py`, `backend/tests/news/**`, `docs/providers-news.md` |
| market-analysis | `analysis/**` |
| service-api | the rest of `backend/**` (except `providers/base.py`), `deploy/**` |
| security-review | read-only; writes only `docs/security-review.md` |
| release-qa | `qa/**`, `docs/qa-report.md`; reports defects to the owners |
| lead | `contract/**`, `providers/base.py`, root Gradle files, `README.md`, integration |

Each agent writes `docs/agents/<agent>.md`: what it did, the commands it ran and their real results, and what is open.

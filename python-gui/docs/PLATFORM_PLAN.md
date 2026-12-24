# WebCheck Pro 3 – Platform plan (binding for all agents)

Goal: expand WebCheck Pro (website OSINT + security scanner, PySide6 GUI, CLI) into a modular research,
website-analysis, defensive-security and information-management platform. **Preserve every existing
feature** (`core/`, `modules/`, `reports/`, `gui/`, `cli.py`, all 190 tests must stay green).

## Non-negotiables
1. **No fake functionality.** No placeholder buttons, simulated results, fabricated or hard-coded demo
   data. Every feature works against real sources or the user's own data. If a service needs a key or
   subscription, implement the integration and make it configurable + documented; when no key is set, the
   connector reports "not configured" (never invents results).
2. **Cross-platform: Windows, macOS, Linux.** Use `pathlib`, `platformdirs` (via `platform/paths.py`),
   no `fork`, no POSIX-only modules without a guard (`fcntl`, `pwd`, `signal.SIGHUP`, `os.getuid`...),
   no shell commands, multiprocessing must be spawn-safe (`if __name__ == "__main__"`), file permissions:
   `os.chmod` is best-effort (no-op semantics on Windows), text files opened with `encoding="utf-8"`,
   newline-agnostic parsing. SQLite is the default database (zero setup on Windows); PostgreSQL optional.
3. **Testability offline.** This sandbox blocks most internet hosts. Every external integration must
   have a pure parsing layer tested with recorded *real-format* fixtures (`tests/fixtures/<domain>/...`,
   kept small; derived from official schema docs/samples — mark them as fixtures in the test, never ship
   them as data the app displays). Network calls go through `platform/http.py` so tests can inject a
   transport (`httpx.MockTransport`).
4. **Security & privacy by design.** Treat all fetched content as hostile (reuse the scanner's hardening:
   scope guard, body caps, deadlines, ReDoS-safe regexes, HTML escaping). Secrets/API keys encrypted at
   rest. Every state-changing action audit-logged. Data collection only from **approved sources**.
5. **People data policy.** Organizations: full research. Individuals appear only in a published
   professional role (company officer/director from official registries, author of publications,
   GitHub profile) with source attribution. **Do not build**: name+location people search that merges a
   person across platforms into one profile; harvesting of individuals' contact details (emails/phones/
   addresses); LinkedIn/Facebook scraping. Residential addresses/personal phones are never stored.
6. **Python 3.10+**. Allowed deps (installed): PySide6 (incl. WebEngine/Charts), httpx, dnspython,
   cryptography, SQLAlchemy 2, psycopg[binary], fastapi, uvicorn, argon2-cffi, pyotp, PyJWT, rapidfuzz,
   platformdirs, openpyxl, reportlab, networkx, qrcode, pytest, pytest-benchmark. Ask (in your report)
   before adding anything else.
7. Agents never run git. Only touch the packages you own; report needed changes to others.

## Package layout & ownership
```
webcheck_pro/
  core/ modules/ reports/ cli.py        existing scanner (preserve; small compatible changes only)
  gui/                                   existing GUI -> extended in phase 3
  platform/        FOUNDATION  config, paths, db, migrations, search (FTS), jobs/workers/scheduler, cache,
                               crypto (encrypted fields + secret store), audit (hash chain), security
                               (users/roles/permissions/password/TOTP/API tokens), http (outbound client:
                               rate limit, retry, cache, scope guard), connectors (base + registry +
                               approved sources), privacy (retention, consent, removal/correction
                               requests, sensitive-data redaction), notifications (desktop/email/webhook),
                               backup/restore, services.py (`Platform` facade), cli subcommands hook
  crawler/         recursive authorised crawler, robots.txt, sitemaps, extraction, broken links,
                   duplicates (simhash), snapshots + change detection, indexing into FTS
  vulnintel/       NVD 2.0, CVE List V5, CWE, CVSS parsing, EPSS, CISA KEV, OSV/GHSA advisories, sync
                   jobs, software inventory + CPE/purl matching, SBOM (CycloneDX/SPDX), remediation,
                   history, notifications rules
  research/        organisation/business connectors (SEC EDGAR, GLEIF, Companies House, OpenCorporates,
                   Wikidata, GitHub, OpenAlex, ORCID, Crossref, NPPES NPI registry, company website via
                   crawler), records with source attribution + timestamps, relationship/ownership graph data
  analysis/        query language (boolean, phrases, fields, fuzzy~, geo filters), fuzzy/alt-spelling
                   matching, duplicate detection, entity resolution with human verification queue, source
                   reliability scoring, accuracy/confidence, conflict detection, change history
  ai/              LLM providers (local: Ollama / OpenAI-compatible local servers; optional cloud),
                   RAG over indexed documents with citations, summarisation, entity extraction,
                   fact-checking across sources, consolidation, anomaly detection, explainable confidence
  api/             FastAPI REST API (auth: password+TOTP MFA, JWT/API tokens, RBAC), OpenAPI, versioned /api/v1
  exports/         PDF (reportlab), CSV, JSON, Excel (openpyxl) for any tabular/report data
  viz/             HTML visualisations with vendored JS (no CDN at runtime): knowledge/relationship graph,
                   ownership tree, infrastructure topology, map, timeline, heatmap, dashboard charts;
                   Python builders `build_*_html(data) -> str`; shown in QWebEngineView, browser, reports
deploy/            Dockerfile, docker-compose (api + worker + scheduler + postgres), systemd units,
                   PyInstaller spec (Windows/macOS/Linux), Windows .bat/.ps1 helpers, GitHub Actions CI
                   matrix (windows/macos/ubuntu × py3.10/3.12)
```

## Phases
1. Foundation (`platform/`) ∥ Visualisation (`viz/`).
2. ∥ crawler, vulnintel, research, analysis, ai, api+exports, deploy/CI.
3. GUI integration (workspaces + panels for every subsystem), then QA (integration, performance,
   DB integrity, upgrade/installation tests), security & privacy audit, documentation.

Each phase-2 package exposes: `register(platform)` that registers its job handlers, connectors,
migrations and CLI subcommands; a service class used by GUI/API/CLI; tests in `tests/<package>/`.

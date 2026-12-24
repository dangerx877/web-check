# WebCheck Pro 3 – Desktop GUI (`webcheck_pro/gui/`)

`python -m webcheck_pro` (or `run_gui.py`) opens the platform (`Platform.open()`), signs the user in and shows
the shell. `--classic` opens only the stand-alone website scanner; if the platform cannot be opened the scanner
is shown after a detailed error dialog. Works on Windows, macOS and Linux (no POSIX-only calls; high-DPI
pass-through scaling; font fallback Inter → Segoe UI → SF Pro → Noto Sans → DejaVu Sans → Arial).

## Sign-in
* Accounts exist → login dialog (username, password, TOTP or recovery code; lockout / MFA reasons shown).
* No accounts, first run → offer to create an administrator, or continue in single-user local mode
  (`security.local_principal()`). The Principal is passed to every service call (RBAC); controls the user may
  not use are disabled with a tooltip naming the missing permission; sidebar pages without permission are
  disabled.

## Pages (sidebar, Alt+1…9)
| page | module | backed by |
|---|---|---|
| Dashboard | `pages/home.py` | `viz.build_dashboard_html` with vuln risk summary, jobs, crawls, research, ER queue; "Customise…" layout saved per user in `<config_dir>/gui_prefs.json` |
| Website Scan | `main_window.MainWindow` | the original scanner, embedded unchanged |
| Crawler | `pages/crawler.py` | `CrawlerService`: start (depth, pages, rate, scope, robots + owner override), live progress, report tables, crawl diff, page search |
| Vulnerabilities | `pages/vulns.py` | `VulnIntelService`: matches (filters, status workflow, remediation, priority explanation), search + detail (CVSS/EPSS/KEV/CWE/history/references), assets + components, SBOM import/export, sync status + "Sync now" (background jobs), trends heatmap/timeline/line |
| Research | `pages/research.py` | `platform.research`: organisation search with per-source chips (ok / not configured / not approved / error), save with provenance, facts grouped by field (source, reliability, verification, conflicts), relationships, graph / ownership tree / map / timeline, workspaces, saved searches, approved directories |
| Search & Analysis | `pages/analysis.py` | `AnalysisService`: query language (F1 help), confidence + explanation, review queue confirm/reject, conflicts pick/all-valid/dismiss |
| AI Assistant | `pages/ai.py` | `AIService`: streaming ask, clickable citations, confidence breakdown, summarise, fact-check, report (+export); "no model configured" banner with a link to Settings → ai |
| Jobs | `pages/jobs.py` | job queue list + `events_since` polling (QTimer), cancel / retry |
| Settings | `pages/settings_page.py` | every config section (typed editors, validation, `config.save()`), connector credentials (masked, write-only), approval with personal-data warning, enable/disable, test connection, other secrets |
| Admin | `pages/admin.py` | users / roles / MFA enrolment (QR painted from the `qrcode` matrix – no Pillow needed), API tokens, audit log + chain verification + export, backups create/verify/restore (confirmation), privacy requests, consent, retention purge |

Investigation workspaces from research are listed in the sidebar and open the Research page.

## Infrastructure
* `tasks.run_task` / `AppContext.run`: every blocking call runs in a `QThreadPool`; results return via signals
  on the UI thread; callbacks of deleted widgets are skipped.
* `errors.show_error`: logged, non-blocking dialog with message, expandable traceback and Copy button.
* `tables.DataTable`: `QAbstractTableModel` + filter proxy (quick filter, per-column filter row: `text`, `!text`,
  `=text`, `>n`, `<=n` …), sorting, column chooser, Ctrl+C, export of the current view via
  `webcheck_pro.exports` (CSV with BOM, Excel, PDF, JSON).
* All data is displayed as plain text or `html.escape`d HTML; links only for http(s) URLs.
* `platform.start_background()` on open, `stop_background()` on close; desktop notifications appear in the
  status bar. Missing subsystem packages show "module not installed" with the import error.

## Tests
`QT_QPA_PLATFORM=offscreen python -m pytest tests/gui tests/test_gui.py -q`.

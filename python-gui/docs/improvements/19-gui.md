# 19 – Desktop GUI: usability and accessibility review

Area: `webcheck_pro/gui/` (PySide6 6.12.1 / Qt 6.12), `tests/gui/`, `tests/test_gui.py`.

## Tools and references studied
- Burp Suite Community / Pro desktop: target, scope and task model, keyboard shortcuts, issue → request/response evidence
  navigation (https://portswigger.net/burp/documentation/desktop).
- OWASP ZAP desktop (https://www.zaproxy.org/docs/desktop/): mode selector (Safe / Protected / Standard / ATTACK)
  with an explanation, alerts tree → evidence, keyboard shortcuts dialog.
- Maltego and SpiderFoot UI (https://github.com/smicallef/spiderfoot, MIT): scan setup by use case
  (passive / footprint / investigate) with descriptions next to the choice, results filter/search.
- WCAG 2.2: 1.4.3 contrast minimum (4.5:1 text, 3:1 large text), 1.4.11 non-text contrast, 2.1.1 keyboard,
  2.4.7 focus visible, 4.1.2 name/role/value (https://www.w3.org/TR/WCAG22/).
- Qt docs: accessibility (QAccessible), shortcut contexts, high-DPI, QThread lifetime rules.

Method: ran the shell offscreen, grabbed every page in both themes with `QWidget.grab()`
(scratchpad `/tmp/claude-0/s/645521733498/scratchpad/19-gui/`), looked at them, measured contrast ratios,
audited accessible names with `QAccessible`, and drove a deliberately slow fake scan module.

## Findings
| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | High | Closing the window during a scan whose module ignores cancellation froze the UI for 5 s, then **aborted the process** (`QThread: Destroyed while thread is still running`, reproduced). | Fixed: scan runs in a daemon thread; close asks for confirmation (can be refused), waits ≤1.5 s while the UI stays responsive, then abandons the worker safely. |
| 2 | High | Contrast failures (WCAG AA): white text on Medium/High/Low/Passive pills (2.5–3.8:1), severity/state colours as table text in the light theme (2.3:1), dark primary button (3.75:1), dark danger text (4.1:1), `#8b949e` HTML text on white (3.3:1), `darkYellow` conflict marker. | Fixed: `theme.contrast_ratio / ensure_contrast / readable / pill_background`; all palette pairs and all pills/colours ≥4.5:1 (large numbers ≥3:1), tested. |
| 3 | High | No visible keyboard focus (`outline: 0`, no `:focus` styles on buttons, checkboxes, tabs, views, nav list). | Fixed: focus rings (≥3:1) for all of these. |
| 4 | Medium | Combo boxes had no drop-down arrow, spin boxes no up/down buttons, tool buttons unstyled (QSS dropped Fusion sub-controls). | Fixed: theme-coloured SVG chevrons, styled spin buttons and QToolButtons. |
| 5 | Medium | Many interactive widgets had no accessible name (search fields with only placeholder text, tables, detail views, spin boxes, progress bars). | Fixed: explicit names on key widgets + `a11y.ensure_names()` applied to every page; `a11y.missing_names()` audit test over all pages is empty. |
| 6 | Medium | Scan profiles explained only in tooltips; target errors only in a status-bar corner. | Fixed: inline profile description under the combo, inline target validation with the parser's reason. |
| 7 | Medium | No jump from a finding to its evidence (module data). | Fixed: Enter / double-click / context menu / "Show module result ›" → Results tab with that module; dashboard "Module status" rows activate too; "Copy finding". |
| 8 | Medium | Embedded scan page duplicated the product title and status bar, saved its geometry over the classic window's, and its theme toggle (Ctrl+T) desynchronised the shell. Shell window geometry and last page were not persisted. | Fixed: `MainWindow(embedded=True)`; separate `shell/*` keys; theme notifier keeps everything in sync. |
| 9 | Medium | Stop gave no feedback on what it waits for. | Fixed: "Stopping… waiting for N running module(s): …", updated live; phase shows running modules. |
| 10 | Medium | Fixed 10pt font ignored platform/user font size (tiny on macOS, ignores enlarged system fonts). | Fixed: base size = max(10, system UI font); all stylesheet sizes scale. |
| 11 | Medium | Error dialogs gave no remedy. | Fixed: `errors.suggest_fix()` (network, TLS, timeouts, HTTP 401/403/429/5xx, permission, missing file, disk full, DB locked, permission denied, AI/connector not configured) shown as "How to fix", included in Copy. |
| 12 | Low | Keyboard: no shortcut list, Admin page unreachable by Alt+N, dashboard top findings only by double-click. | Fixed: Help › Keyboard shortcuts / F1 (native key names), Alt+0, Ctrl+L, Ctrl+F, Ctrl+1–4, Ctrl+Shift+N, Ctrl+F in data tables, Ctrl+C in results tree. |
| 13 | Low | First-run admin creation hashed the password on the UI thread. | Fixed: runs via `run_task`. |
| 14 | Low | Tables: "1 rows", truncated narrow headers ("Pri▲"), empty tables gave no hint. | Fixed: pluralisation, header-based minimum width, empty-state / "no rows match" overlay (`DataTable.set_empty_text`). |
| 15 | Low | "Jobs" used a red stop/error icon; config labels were raw keys and the section list clipped "notifications"; no window icon / desktop file name. | Fixed. |
| 16 | Low | Crawler page had no way to allow private/intranet seeds (crawler agent's new `allow_private_seeds`). | Fixed: checkbox enabled only with "I own this site"; passed only when `CrawlConfig` has the field. |
| – | Info | Deprecation warnings under Qt 6.12 / PySide6 6.12.1 | None found (Python warnings and Qt message handler both clean). |

## Changes (files)
`theme.py` (contrast helpers, notifier, font scaling, QSS), `a11y.py` (new), `app.py`, `main_window.py`,
`shell.py`, `worker.py`, `settings.py`, `errors.py`, `login.py`, `tables.py`, `widgets/{common,dashboard,dialogs,
findings,log_view,module_tree,results}.py`, `pages/{ai,base,crawler,research,settings_page,vulns}.py`.

## Tests
New `tests/improve/test_gui_usability.py` (17 tests): palette and pill contrast, light-theme table colours,
font scaling, accessible-name audit of the scan window and all shell pages, keyboard shortcuts and
finding → evidence, profile/target hints, slow fake module (event loop gaps < 0.5 s, stop feedback),
close during a hung scan in a subprocess (no abort, < 3 s), refusing close, embedded page + persistence +
theme sync, screenshots, error fix hints, empty tables, crawler private-seed checkbox.
`tests/gui/test_gui3_auth_settings.py`: first-run test waits for the now-asynchronous admin creation.
Result: 46 passed (new + `tests/gui` + `tests/test_gui.py`); bandit clean; 1092 tests collect.

## Follow-ups (not done)
- Real screen-reader runs (NVDA, VoiceOver, Orca) – only the QAccessible tree was audited.
- Per-page empty-state texts (`set_empty_text`) on vulns/crawler/research tables.
- A user-selectable font scale / high-contrast theme in Settings.
- Live-region announcements of scan progress for screen readers.
- Persist splitter sizes and table column layouts per page.

## Issues outside my area
- `core/engine.py` `Scanner.run`: after `cancel()` the loop still waits for running non-cooperative modules
  until `module_timeout` (up to 1800 s); the GUI now copes, but CLI/API cancellation stays slow. Suggest
  returning promptly once cancelled and marking still-running modules as cancelled.
- `core/models.py` `Severity.color`: Medium/High/Low colours fail 4.5:1 with white text; consumers outside the
  GUI (HTML reports) may want `ensure_contrast`-adjusted variants.

## Suggested shared-doc updates
README / ARCHITECTURE: list the GUI keyboard shortcuts (F1), note that the scan worker is a daemon thread,
and `webcheck_pro.gui.a11y` for new pages. No new dependencies.

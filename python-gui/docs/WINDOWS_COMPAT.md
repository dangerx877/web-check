# Windows compatibility review (WebCheck Pro 3)

Scope: the whole `webcheck_pro/` tree plus the legacy `web_check_gui.py` / `osint_checks.py`, as of
2026-12-21 (phase-2 packages were still being written; re-run the checks below before release).

Searched for: `os.getuid/geteuid`, `pwd`, `grp`, `fcntl`, `termios`, `resource`, `curses`, `os.fork`,
`signal.SIGHUP/SIGKILL/SIGTERM` handling, hard-coded `/tmp` / `/etc` / `/proc` / `/dev/null`, `:` path
separators, `os.rename` over existing files, `shell=True`, `os.chmod/chown/umask`, `select` on
non-sockets, `NamedTemporaryFile(delete=True)` reopen, temp files deleted while open, `open()` /
`read_text()` / `write_text()` without `encoding=`, `subprocess(text=True)` without encoding,
multiprocessing without a main guard, asyncio loop policies, `time.tzset`, `zoneinfo` without `tzdata`,
non-cp1252 characters in console output, ANSI colours on the legacy console.

**Overall: the code base is in good shape.** No POSIX-only modules, no `fork`, no `shell=True`, no
`os.rename`-over-existing (atomic writes use `os.replace`), all text I/O passes `encoding="utf-8"`,
`os.chmod` is guarded (`platform/paths.py` skips it on `nt`), the worker handles `SIGBREAK`
(Ctrl+Break) as well as `SIGTERM`, the entry points are spawn-safe (`if __name__ == "__main__"`), temp
files are closed before they are unlinked, and the CLI output contains only cp1252-encodable characters.

## Findings

| # | Severity | File:line | Finding | Recommended fix | Owner | Status |
|---|---|---|---|---|---|---|
| W1 | medium | `webcheck_pro/cli.py:66` (`_use_color`) | ANSI colour codes are emitted whenever stdout is a TTY. The legacy Windows console (conhost on Windows 10, `cmd.exe` outside Windows Terminal) shows raw `\x1b[31m` sequences unless virtual-terminal processing is enabled. | On `os.name == "nt"`, enable VT mode once: `ctypes.windll.kernel32.SetConsoleMode(h, mode \| 0x0004)` on the stdout/stderr handles (`GetStdHandle(-11/-12)`, `GetConsoleMode`); return False if that fails. | core/CLI (coordinator) | routed |
| W2 | low | `webcheck_pro/platform/backup.py:407` and `:502-503` | `subprocess.run(..., text=True)` decodes `pg_dump`/`pg_restore` stderr with the ANSI code page; localised PostgreSQL messages (UTF-8) raise `UnicodeDecodeError` on Windows and mask the real error. | Add `encoding="utf-8", errors="replace"` to both calls. | platform | routed |
| W3 | low | `webcheck_pro/platform/scheduler.py:448` (`run_forever`) | Only `KeyboardInterrupt` stops the loop. On Windows Ctrl+Break (`SIGBREAK`) and on Linux `SIGTERM` (systemd/docker stop) kill the process without `release_leadership()` – another node waits for the lease to expire. | Install the same `SIGTERM`/`SIGBREAK` handler as `Worker.run_forever` (`worker.py:149`) that sets `self._stop`. | platform | routed (Docker uses `init: true`; systemd sends SIGTERM) |
| W4 | low | `webcheck_pro/vulnintel/archives.py:117-131` | If `zf.open(info)` raises before `open(fd, "wb")` takes ownership, the `mkstemp` descriptor stays open and `Path(tmp).unlink()` fails on Windows with `PermissionError` (file in use), hiding the original exception. | Wrap as `out = open(fd, "wb")` first (or `os.close(fd)` in the `except` before unlinking; use `unlink(missing_ok=True)` inside `contextlib.suppress(OSError)`). | vulnintel | routed |
| W5 | info | `webcheck_pro/platform/paths.py:38` (`restrict_permissions`) | On Windows `master.key`, `config.toml` and backups rely on the user-profile ACLs (`chmod` cannot express owner-only on NTFS). Acceptable for `%LOCALAPPDATA%`; weaker if `WCP_HOME` points to a shared folder. | Optional: when `WCP_HOME` is outside the profile, apply an owner-only DACL via `icacls "<path>" /inheritance:r /grant:r "%USERNAME%:F"` (subprocess, list argv) or `pywin32`; document `WCP_MASTER_PASSPHRASE`. Documented in `deploy/windows/README.md` and `docs/INSTALL.md`. | platform | documented |
| W6 | info | `webcheck_pro/gui/settings.py:27-34` | GUI history uses its own `WEBCHECK_PRO_HOME` / `~/.webcheck_pro` (pre-3.0 location), independent of `WCP_HOME` + platformdirs (`%LOCALAPPDATA%\WebCheckPro\webcheck-pro`). Works on Windows, but two data roots confuse backups/uninstall. | Phase 3: when `WCP_HOME` is set and `WEBCHECK_PRO_HOME` is not, use `AppPaths.default().data_dir / "history"`; migrate the old folder once. | gui | routed |
| W7 | info | `webcheck_pro/gui/theme.py:191`, `webcheck_pro/viz/qt.py:46` | Private temp dirs removed with `atexit` + `rmtree(ignore_errors=True)`. On Windows QtWebEngine may still hold the HTML file at exit, leaving `%TEMP%\wcviz-*`. Harmless (no secrets in them). | Optionally sweep stale `wcviz-*`/`wcp-icons-*` dirs older than a day at start-up. | gui / viz | routed (optional) |
| W8 | info | `osint_checks.py:113` (legacy tkinter tool) | `open("/etc/resolv.conf")` without `encoding`; on Windows the `OSError` path falls back to public resolvers, so it works. | Add `encoding="utf-8", errors="replace"`. | legacy | routed (cosmetic) |
| W9 | info | `webcheck_pro/__init__.py:1` | `__version__ = "2.0.0"` while the package metadata is 3.0.0 (`pyproject.toml`). Shown by `webcheck-pro version`, written into backup manifests. | Set `__version__ = "3.0.0"` (or read `importlib.metadata.version("webcheck-pro")` with a fallback). | core (coordinator) | routed |

Files owned by the deployment agent (`deploy/**`, `tests/deploy/**`, packaging) were written to these
rules from the start: `deploy/docker/entrypoint.py` and `healthcheck.py` read files with
`encoding="utf-8"`; `deploy/pyinstaller/build.py` passes `encoding="utf-8", errors="replace"` to
`subprocess.run`; the `.bat`/`.ps1` files are ASCII with CRLF line endings (enforced by
`deploy/windows/.gitattributes` and `tests/deploy/test_deploy_packaging.py`); `install.ps1` avoids the
Microsoft Store `python.exe` alias; tests use `pathlib`, `venv` `Scripts\` vs `bin/` and `.exe` suffixes.

## Platform notes verified

* **uvloop**: `uvicorn[standard]` declares `uvloop; sys_platform != 'win32' and …` – Windows installs
  use the default asyncio loop (tested by `test_uvicorn_standard_skips_uvloop_on_windows`).
* **tzdata**: required on Windows for `zoneinfo` (no system tz database) – added with a
  `sys_platform == "win32"` marker.
* **tomllib**: in the standard library since Python 3.11 (the minimum).
* **psycopg[binary]**, **argon2-cffi**, **cryptography**, **rapidfuzz**, **PySide6** ship Windows
  x64 wheels for Python 3.11–3.15 (no compiler needed).
* **SQLite** default database: WAL mode works on local NTFS; do not put `WCP_HOME` on a network share
  (SQLite locking over SMB is unreliable – use PostgreSQL for shared installs).
* **Signals**: Windows has no `SIGTERM` delivery from other processes; Ctrl+C / Ctrl+Break stop the
  worker. Run long-lived API/worker processes via Task Scheduler or use Docker/Linux for servers.

## Re-running the review

```bash
grep -rnE "os\.getuid|os\.geteuid|import (pwd|grp|fcntl|termios|resource|curses)|os\.fork|SIGHUP|SIGKILL|['\"]/tmp/|os\.rename\(|shell=True|time\.tzset|os\.chmod|NamedTemporaryFile|preexec_fn|add_signal_handler|text=True" --include=*.py webcheck_pro
bandit -r webcheck_pro -ll -ii -c pyproject.toml
```

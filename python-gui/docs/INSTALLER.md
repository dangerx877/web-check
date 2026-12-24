# WebCheck Pro Setup – graphical installer, repair and uninstaller

`setup_gui.py` installs WebCheck Pro for the **current user** (no administrator rights) on Windows, macOS
and Linux, repairs an installation and removes it again. It runs **before** the app exists, so it uses
only the Python standard library (tkinter/ttk, venv, subprocess, json, hashlib, zipfile, shutil). Every
step really runs; pip's output is streamed live into the window and into a log file.

Requirements: Python **3.11+** (64-bit). tkinter ships with the python.org installers for Windows and
macOS. Some Linux distributions package it separately – Setup prints the exact fix
(`sudo apt install python3-tk`, `sudo dnf install python3-tkinter`, `sudo pacman -S tk`, ...) and offers
the console mode instead.

## Running it

From the extracted package / checkout (the `python-gui` folder):

| OS | Install | Repair | Uninstall |
|---|---|---|---|
| Windows | `py -3.12 setup_gui.py` (or double-click `setup_gui.py`) | Start Menu › WebCheck Pro › *Repair WebCheck Pro*, or Settings › Apps › WebCheck Pro › **Modify** | Start Menu › *Uninstall WebCheck Pro*, or Settings › Apps › **Uninstall** |
| macOS | `python3 setup_gui.py` | `~/Applications/WebCheckPro/Repair WebCheck Pro.command` | `.../Uninstall WebCheck Pro.command` |
| Linux | `python3 setup_gui.py` | app menu › *WebCheck Pro Setup* › Repair (or right-click the WebCheck Pro entry) | same menu › Uninstall |

Everywhere: `python <location>/installer/setup_gui.py --repair` / `--uninstall` (Setup copies itself
into the install folder, so it keeps working after the downloaded zip is deleted). Starting Setup
while an installation exists offers **Modify** (change components / upgrade), **Repair** and
**Uninstall**.

### Console mode (scripts, CI, servers without a display – no tkinter needed)

```bash
python setup_gui.py --install --location DIR --components desktop,server --no-shortcuts --yes --quiet
python setup_gui.py --install --yes --admin-user admin --admin-password-env WCP_ADMIN_PASSWORD
python setup_gui.py --modify --components server,postgres --yes          # change components
python setup_gui.py --repair --yes [--check-only] [--restore-backup] --json
python setup_gui.py --uninstall --yes [--remove-data] [--backup-to DIR [--backup-passphrase-env VAR]] --json
```

Console mode is used when `--console`, `--yes`, `--quiet` or `--json` is given (or tkinter is missing).
`--json` prints the result as JSON on stdout (live log on stderr). Exit codes: 0 ok, 1 failed,
2 usage / refused, 3 cancelled (Ctrl+C stops the running pip safely). `--admin-password-stdin` reads
the admin password from standard input.

## Wizard

Welcome (version, MIT licence summary, responsible-use notice; must be accepted) → **Location**
(validated live: writable, free disk space, safety rules below) → **Components** → **Progress** (step
list with ✓/✗, progress bar, live log; *Cancel* terminates the running command and removes what this
run created) → **Finish** (launch the app, open the docs, full step summary).

| Component | What it installs |
|---|---|
| Desktop app | PySide6 (with QtWebEngine) + the GUI launcher |
| Server components | REST API / worker+scheduler launchers (their Python packages are part of the core) |
| PostgreSQL driver | `[postgres]` extra (psycopg 3 binary) |
| Developer tools | `[dev]` extra (pytest, pytest-benchmark, bandit) |

Options: desktop shortcut, Start Menu / application-menu entries, *initialise after install*
(`webcheck-pro init` + `migrate`: config, master key, database and the admin account). The admin
password is checked for strength (the app's policy: ≥ 12 characters, not common, not containing the
username, plus at least two character classes) and must be typed twice. It is handed to
`init --password-stdin` through **standard input** – never on a command line (visible to other users
in the process list) and never logged (log lines are additionally scrubbed).

## What an installation consists of

Default locations (per user):

| OS | Install folder | User data (never inside the install folder) |
|---|---|---|
| Windows | `%LOCALAPPDATA%\Programs\WebCheckPro` | `%LOCALAPPDATA%\WebCheckPro\webcheck-pro` |
| macOS | `~/Applications/WebCheckPro` | `~/Library/Application Support/webcheck-pro`, `~/Library/Caches/...`, `~/Library/Logs/...` |
| Linux | `~/.local/share/webcheck-pro-app` | `~/.local/share/webcheck-pro`, `~/.config/webcheck-pro`, `~/.cache/...`, `~/.local/state/...` |

On Linux the program is deliberately *not* put into `~/.local/share/webcheck-pro`: that is the app's own
data folder (database, backups), and keeping them apart means removing the program can never touch
user data by accident. `WCP_HOME` relocates the data as usual.

Install steps (each shown with its real output): check Python ≥ 3.11 and venv/ensurepip → prepare the
folder → `python -m venv <location>/venv` (the interpreter running Setup) → upgrade pip → build the
wheel from the source folder (a copy, so the checkout stays clean; kept in `installer/packages/` for
Repair) → `pip install --force-reinstall --no-deps <wheel>` → `pip install -r requirements-selected.txt`
(the wheel's own requirements for the selected components/extras) → verify (`import webcheck_pro`,
version, `pip check`) → copy Setup into `<location>/installer` → `init`/`migrate` → ask the installed
app for its data folders (`webcheck_pro.platform.paths`) → launchers → (Windows) Apps & features entry →
manifest.

Offline: put the wheels in a `wheels/` folder next to `setup_gui.py`
(`pip download -d wheels -r requirements.txt` plus `setuptools wheel`, or `pip wheel -w wheels .`);
Setup then uses `--no-index --find-links wheels` for every pip call.

`<location>/install.json` (written atomically: temp file + fsync + `os.replace`) records version,
components, options, Python, paths, launchers, registry key, the data folders and the **SHA-256 of
every installed `webcheck_pro` file** (taken from the wheel's `RECORD` in the venv's site-packages and
verified against it). Logs: `<location>/logs/install-*.log`, `<location>/repair-*.log`.

Launchers:
* **Windows** – Start Menu folder *WebCheck Pro*: WebCheck Pro, API server, worker, Repair, Uninstall
  (`.lnk` via `WScript.Shell`; PowerShell gets a fixed script with `-EncodedCommand`, the shortcut data
  as JSON in an environment variable – nothing user-controlled is ever parsed as code); optional
  Desktop shortcut. `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\WebCheckPro`
  (DisplayName, DisplayVersion, Publisher, InstallLocation, DisplayIcon, UninstallString =
  `"<venv>\Scripts\pythonw.exe" "<location>\installer\setup_gui.py" --uninstall`, ModifyPath = same with
  `--repair`, QuietUninstallString, EstimatedSize, NoRepair=0) so Settings › Apps shows Modify/Uninstall.
* **Linux** – `~/.local/share/applications/webcheck-pro*.desktop` (+ optional desktop file in
  `XDG_DESKTOP_DIR`), `Exec=` quoted per the Desktop Entry spec, Repair/Uninstall as desktop actions.
* **macOS** – `~/Applications/WebCheck Pro.app` (Contents/Info.plist + Contents/MacOS/launcher shell
  script), `Repair/Uninstall WebCheck Pro.command` in the install folder, optional Desktop alias.

## Repair

Checks (each with status, details and the fix it would apply):

| Check | Fix |
|---|---|
| venv interpreter runs | recreate the venv (+ reinstall) |
| `webcheck_pro` importable, version = manifest | reinstall |
| installed files match the manifest hashes (lists modified / missing) | `pip install --force-reinstall --no-deps <stored wheel>` + dependency install, re-hash |
| stored wheel available | (warning; the source folder is used if Setup runs from it) |
| `pip check` (system site-packages and the deliberately missing PySide6 of a headless install ignored) | dependency install |
| Setup copy present | copy it back |
| shortcuts / menu entries present | recreate |
| Apps & features entry (Windows) | rewrite |
| config file parses (`webcheck-pro doctor`) | missing → `init --no-admin`; broken → moved aside as `config.toml.broken-<time>`, defaults created |
| database reachable + SQLite `PRAGMA integrity_check` | corrupt → **asks** to restore the latest backup (`restore --yes`); the corrupt file is kept as `*.corrupt-<time>`; missing master key is never re-created silently |
| pending migrations | `webcheck-pro migrate` |
| audit hash chain | reported only (tampering is evidence, not something to "repair") |

The report shows *before → after* and is saved to `<location>/repair-<timestamp>.log`. User data is
never deleted. `webcheck-pro doctor [--json]` (new platform CLI command) is the read-only health check
Repair uses; it never creates a database or key and never migrates.

## Uninstall

Shows the plan first: launchers, registry key, the files Setup created in the install folder, and the
user-data folders (asked from the installed app; the manifest's copy if the venv is broken). Options:
**keep my data** (default), *remove everything*, *back up data first* (runs the app's
`backup create --dir <folder>`; with a passphrase the backup includes the master key – otherwise, when
data is removed, `config.toml` + `master.key` are copied next to the backup so it stays restorable). If the
backup fails nothing is removed. A confirmation dialog follows; the summary lists everything that could
not be removed.

Windows cannot delete a running program: when Setup runs from `<location>\installer` (Start Menu /
Settings) it copies itself to `%TEMP%` and relaunches from there with the base Python; anything still
in use is deleted by a detached PowerShell after Setup exits.

## Safety rules

* Never install into or delete: drive / file-system roots, the home folder (or a parent of it), system
  and program folders (`C:\Windows`, `Program Files`, `ProgramData`, `/usr`, `/etc`, `/System`, ...),
  well-known personal folders (Desktop, Documents, `%LOCALAPPDATA%` itself, `~/.local/share` ...), a
  non-empty folder without our manifest, a folder overlapping the app's data folders or the source folder.
* Uninstall deletes only paths recorded in the manifest **and** inside the install folder, plus recorded
  launchers (must be `.lnk`/`.desktop`/`.app`/`.command` files named WebCheck…) and exactly our registry
  key. Files you added to the install folder are kept (the folder then stays). Data folders are removed
  only on request and only if they are recognisably WebCheck Pro's (a custom `WCP_HOME` folder is listed
  for manual deletion). Symlinks are removed, never followed.
* `subprocess` with argument lists only – never `shell=True`; secrets only via stdin/environment.
* Manifest writes are atomic; a failed or cancelled fresh install is rolled back.

## Native Setup.exe (Inno Setup)

`deploy/windows/WebCheckPro.iss` packages the PyInstaller one-folder build (`python deploy/pyinstaller/build.py`)
into `dist\WebCheckPro-<version>-Setup.exe`: `iscc /DAppVersion=3.0.0 deploy\windows\WebCheckPro.iss`.
Per-user (`PrivilegesRequired=lowest`, `%LOCALAPPDATA%\Programs\WebCheckPro`), Start Menu entries,
optional desktop icon, `init` + `migrate` after copying. **Repair = run the same Setup.exe again**
(Inno re-copies every file into the existing folder; stale bundle files are removed first). The
uninstaller asks whether to delete the user data (default: keep; silent uninstall keeps it,
`unins000.exe /SILENT /PURGEDATA` deletes it). CI builds it on `windows-latest` (artifact
`WebCheckPro-Setup`).

## Tests

```bash
python -m pytest tests/installer -q          # logic (fake winreg, quoting, safety), doctor, e2e install (slow), GUI
xvfb-run -a python3 tests/installer/gui_driver.py screens --location /tmp/wcp --shots /tmp/shots   # screenshots
```
The end-to-end test installs for real into a temp folder with the hidden `--reuse-site-packages` option
(venv with `--system-site-packages`, intended for tests/offline labs, so PySide6 is not downloaded),
tampers with a file and deletes a menu entry, repairs, uninstalls keeping data, reinstalls and removes
everything. The GUI test drives the wizard under Xvfb with a tkinter-capable Python.

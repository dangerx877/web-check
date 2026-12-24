# WebCheck Pro on Windows

Tested on Windows 10 22H2 / Windows 11 (x64) with Python 3.11 – 3.15 from python.org. No administrator
rights are needed; everything is installed per user.

| File | Purpose |
|---|---|
| `../../setup_gui.py` | Graphical per-user installer with Repair / Uninstall and an Apps & features entry (`docs/INSTALLER.md`). |
| `WebCheckPro.iss` | Inno Setup script: packages the PyInstaller build into `dist\WebCheckPro-<version>-Setup.exe` (`iscc /DAppVersion=3.0.0 deploy\windows\WebCheckPro.iss`; per-user; Repair = run Setup again; uninstall asks before deleting data). Built in CI. |
| `install.ps1` | Per-user installer: venv in `%LOCALAPPDATA%\WebCheckPro\venv`, pip install, `init` + `migrate`, Start Menu / Desktop shortcuts. Re-run to upgrade. |
| `run_gui.bat` | Start the GUI (installer venv, or this checkout via the `py` launcher). |
| `run_cli.bat` | Platform CLI (`run_cli.bat --help`, `run_cli.bat scan example.com -p passive`). |
| `../pyinstaller/` | Frozen build (`WebCheckPro.exe` GUI + `webcheck-pro.exe` CLI) – no Python needed on the target PC. |

## Quick install

```powershell
# from the python-gui folder of the checkout / extracted zip
powershell -ExecutionPolicy Bypass -File deploy\windows\install.ps1
# options: -Minimal (no QtWebEngine, ~300 MB smaller) -NoDesktopShortcut -Dev -WithPostgres
```

The script finds Python through the `py` launcher (`py -3.15` … `py -3.11`), ignoring the Microsoft
Store `python.exe` alias. Install Python with `winget install Python.Python.3.12` if it is missing.

## Where things are

| What | Location |
|---|---|
| Application (venv) | `%LOCALAPPDATA%\WebCheckPro\venv` |
| Config, master key, data (SQLite DB, backups) | `%LOCALAPPDATA%\WebCheckPro\webcheck-pro\` (`webcheck-pro config path` prints all paths) |
| Cache, logs | `%LOCALAPPDATA%\WebCheckPro\webcheck-pro\Cache`, `...\Logs` |
| Relocate everything | set `WCP_HOME=D:\WebCheckPro` (user environment variable) |

`master.key` is protected by your Windows profile ACLs (NTFS permissions cannot be set through
`chmod`). For extra protection set a passphrase: `WCP_MASTER_PASSPHRASE` (then it must be set whenever
the app starts) – or keep the profile on a BitLocker-encrypted drive.

## Notes

* **Long paths:** paths stay well below 260 characters by default; if you relocate `WCP_HOME` into a
  deep folder, enable long paths (`HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled=1`).
* **Antivirus:** the scanner's sensitive-file probes (e.g. `/.env`, `/.git/config`) can trigger web
  protection in some AV products; allow-list `python.exe`/`WebCheckPro.exe` if scans are blocked.
* **Background worker / API as a service:** run `webcheck-pro worker` / `webcheck-pro api` in a
  console, or register them with Task Scheduler ("At log on", "Run whether user is logged on or not").
  Ctrl+C or Ctrl+Break stops a worker gracefully. For multi-user server use prefer Docker or Linux.
* **Uninstall:** delete `%LOCALAPPDATA%\WebCheckPro\venv` and the shortcuts (Start Menu folder
  "WebCheck Pro", Desktop). Your data remains until you delete `%LOCALAPPDATA%\WebCheckPro\webcheck-pro`.

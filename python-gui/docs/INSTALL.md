# WebCheck Pro 3 – Installation, upgrade and deployment

WebCheck Pro runs as a **desktop application** (PySide6 GUI + CLI, single user, SQLite – zero setup)
on Windows, macOS and Linux, or as a **server** (REST API + background workers + scheduler,
PostgreSQL recommended) under Docker or systemd.

| Use | Recommended | Section |
|---|---|---|
| Desktop, any OS, guided | `python setup_gui.py` – graphical installer with Repair / Uninstall (stdlib only) | `docs/INSTALLER.md` |
| Desktop, Windows | `deploy\windows\install.ps1`, the frozen `WebCheckPro.exe` build or its `Setup.exe` (Inno Setup) | [Windows](#windows) |
| Desktop, macOS / Linux | `pip install` into a venv | [macOS](#macos), [Linux desktop](#linux-desktop) |
| Server, any OS with Docker | `deploy/docker/docker-compose.yml` | [Docker](#docker-compose) |
| Server, Linux without Docker | `deploy/linux/install.sh` (systemd) | [Linux server](#linux-server-systemd) |

Requirements: **Python 3.11 – 3.15** (64-bit). About 600 MB disk for the full GUI (PySide6 with
QtWebEngine), ~150 MB for a headless server install.

### Requirement files

| File | Contents |
|---|---|
| `requirements.txt` | full desktop runtime = `PySide6` + `requirements-server.txt` (same as `pip install .`) |
| `requirements-server.txt` | headless: API, workers, scheduler, CLI (no Qt) |
| `requirements-minimal.txt` | `PySide6-Essentials` instead of full PySide6: smaller; visualisations open in the web browser instead of the embedded view |
| `requirements-dev.txt` | + pytest, pytest-benchmark, bandit, PyInstaller |
| `constraints.txt` | tested upper bounds (`pip install -r requirements.txt -c constraints.txt`) |

Optional extras: `pip install "webcheck-pro[postgres]"` (psycopg 3 binary driver – also a core
dependency for 2.x compatibility), `[dev]`, `[build]`.

Commands after installation:

| Command | Purpose |
|---|---|
| `webcheck-pro-gui` (or `python -m webcheck_pro`) | desktop GUI |
| `webcheck-pro <command>` | platform CLI: `init`, `migrate`, `api`, `worker`, `scheduler`, `user`, `token`, `backup`, `restore`, `audit`, `config`, `secrets`, `jobs`, `schedules`, `connectors`, `privacy`, `plugins`, `version`, plus commands added by the crawler/vulnintel/research/... packages (`webcheck-pro --help`) |
| `webcheck-pro scan <target>` / `webcheck-pro-scan <target>` | classic website scanner CLI (same options as `webcheck_cli.py`) |

---

## Windows

### A. Installer script (recommended)

```powershell
cd python-gui                               # the extracted zip / git checkout
powershell -ExecutionPolicy Bypass -File deploy\windows\install.ps1
```

The script finds Python 3.11+ through the `py` launcher (install Python from python.org with the
"py launcher" option, or `winget install Python.Python.3.12`), creates
`%LOCALAPPDATA%\WebCheckPro\venv`, installs the dependencies, runs `webcheck-pro init` and `migrate`,
and creates Start Menu and Desktop shortcuts. No administrator rights are needed.
Options: `-Minimal`, `-NoDesktopShortcut`, `-Dev`, `-WithPostgres` (prints PostgreSQL steps),
`-Source <folder|wheel>`, `-Python <python.exe>`. Re-run it to upgrade.

Without installing anything into the user profile, from a checkout: `deploy\windows\run_gui.bat`
and `deploy\windows\run_cli.bat` (they use the installer venv if present, else the `py` launcher).

### B. Manual venv

```powershell
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt            # or: pip install .
webcheck-pro init
webcheck-pro-gui
```

### C. Frozen build (no Python on the target PC)

```powershell
pip install -r requirements.txt pyinstaller
python deploy\pyinstaller\build.py         # -> dist\WebCheckPro\ and dist\WebCheckPro-3.0.0-windows-x86_64.zip
```

`dist\WebCheckPro\WebCheckPro.exe` is the windowed GUI, `webcheck-pro.exe` the console CLI. The folder
contains Qt incl. QtWebEngine (`QtWebEngineProcess.exe` + resources) and all data files; copy or zip
the whole folder. The build also works on macOS (adds `WebCheckPro.app`) and Linux. Code signing:
set `WCP_CODESIGN_IDENTITY` (macOS) or sign the `.exe` files with `signtool` afterwards. CI builds the
Windows and Linux bundles on every push (artifacts `WebCheckPro-Windows`, `WebCheckPro-Linux`).

Windows specifics (data locations, master-key protection, long paths, antivirus, running the worker
via Task Scheduler): see `deploy/windows/README.md` and `docs/WINDOWS_COMPAT.md`.

## macOS

```bash
brew install python@3.12                   # or python.org installer
python3.12 -m venv ~/.webcheck-pro-venv
source ~/.webcheck-pro-venv/bin/activate
pip install -r requirements.txt            # or: pip install .
webcheck-pro init
webcheck-pro-gui
```

Data: `~/Library/Application Support/webcheck-pro`, cache `~/Library/Caches/webcheck-pro`, logs
`~/Library/Logs/webcheck-pro`. A frozen `.app`: `python deploy/pyinstaller/build.py`.

## Linux desktop

```bash
sudo apt install python3-venv libegl1 libxkbcommon0 libgl1 libdbus-1-3 libfontconfig1 libnss3   # Debian/Ubuntu
python3 -m venv ~/.local/share/webcheck-pro-venv
. ~/.local/share/webcheck-pro-venv/bin/activate
pip install -r requirements.txt
webcheck-pro init && webcheck-pro-gui
```

Data: `~/.local/share/webcheck-pro`, config `~/.config/webcheck-pro`, cache `~/.cache/webcheck-pro`.
Headless machines: `QT_QPA_PLATFORM=offscreen` for tests; servers use the headless install below.

---

## Docker compose

Files: `deploy/docker/Dockerfile` (multi-stage, `python:3.14-slim`, non-root uid 10001, no Qt,
`HEALTHCHECK` on `/api/v1/health`, read-only root FS, state in the `/data` volume = `WCP_HOME`),
`deploy/docker/docker-compose.yml` (PostgreSQL 18 with healthcheck + named volume, one-shot
`bootstrap`, `api`, scalable `worker`, `scheduler`).

```bash
cd python-gui/deploy/docker
cp webcheck.env.example webcheck.env                  # non-secret settings
mkdir -p secrets && chmod 700 secrets
python3 -c "import secrets;print(secrets.token_urlsafe(32))" > secrets/db_password
python3 -c "import secrets;print(secrets.token_urlsafe(32))" > secrets/master_passphrase
printf '%s' 'choose-a-long-admin-password' > secrets/admin_password
# The app containers run as UID/GID 10001 and Docker mounts secret files with their HOST owner and mode,
# so give them to that user and keep them private (Linux):
sudo chown 10001:10001 secrets/* && sudo chmod 400 secrets/*
# Docker Desktop (Windows/macOS) maps file ownership differently; there use: chmod 644 secrets/*
docker compose up -d --build
docker compose ps                                     # api becomes "healthy"
curl http://127.0.0.1:8765/api/v1/health
docker compose up -d --scale worker=4                 # or WCP_WORKER_REPLICAS=4
docker compose run --rm api user list                 # any CLI command: docker compose run --rm api <cmd>
```

* Secrets never appear in the compose file: they are Docker secrets read through `*_FILE` variables
  by `deploy/docker/entrypoint.py`, which also assembles `WCP_DATABASE_URL` from `WCP_DB_*`
  (password URL-encoded). You can instead set `WCP_DATABASE_URL` directly (e.g. external PostgreSQL).
* The API is published on `127.0.0.1:8765` by default (`WCP_API_BIND`, `WCP_API_PUBLISH_PORT`). Put a
  TLS-terminating reverse proxy (nginx, Caddy, Traefik) in front for remote access.
* The image has no `pg_dump`, so `backup` uses the portable **logical** method (works across
  PostgreSQL versions and into SQLite). For native dumps use `docker compose exec db pg_dump ...`.
* Automatic backups: `WCP__BACKUPS__SCHEDULE=15 3 * * *` in `webcheck.env` (run by the scheduler into
  `/data/data/backups`). Back up the `wcp-data` volume too (it contains `config/master.key`).


### Upgrading PostgreSQL (major version)

New stacks use PostgreSQL 18. A volume created by an older stack (PostgreSQL 16, WebCheck Pro 3.0.0) keeps
working unchanged if you pin it in `deploy/docker/.env`. Compose reads that file for the variables used in
`docker-compose.yml` itself; `webcheck.env` only configures the app containers:

```bash
WCP_PG_IMAGE=postgres:16
WCP_PG_MOUNT=/var/lib/postgresql/data
```

To move it to 18 (PostgreSQL data files are not compatible between major versions), use the app's own
portable backup. Use `docker compose run`, not `exec`: `run` goes through the image's entrypoint, which
loads the secrets.

```bash
cd python-gui/deploy/docker
docker compose run --rm api backup --method logical --dir /data/upgrade create
#   -> prints "backup written: /data/upgrade/wcp-backup-<timestamp>.wcpbak": note the file name
docker compose down                                   # keeps the wcp-data volume with /data/upgrade
docker volume rm webcheck-pro_wcp-pgdata              # only the PostgreSQL volume
# remove WCP_PG_IMAGE / WCP_PG_MOUNT from .env, then:
docker compose up -d
docker compose run --rm api restore --yes /data/upgrade/wcp-backup-<timestamp>.wcpbak
docker compose run --rm api audit verify              # the audit hash chain must verify
```

This exact sequence was tested from PostgreSQL 16.16 to 18.7 (scans and audit log restored, chain intact).

## Linux server (systemd)

```bash
sudo apt install python3 python3-venv          # Debian/Ubuntu (RHEL: dnf install python3.12)
cd python-gui
sudo ./deploy/linux/install.sh --workers 2 \
     --database-url 'postgresql+psycopg://webcheck:PASSWORD@localhost:5432/webcheck' \
     --admin-user admin                         # password prompted (or WCP_ADMIN_PASSWORD env)
```

Layout: venv `/opt/webcheck-pro`, configuration + `master.key` + `webcheck-pro.env` in
`/etc/webcheck-pro`, data (`WCP_HOME`) in `/var/lib/webcheck-pro`, system user `webcheck-pro`.
Units: `webcheck-pro-api.service`, `webcheck-pro-worker@N.service` (templated; `--workers N`),
`webcheck-pro-scheduler.service`, `webcheck-pro-backup.timer` (daily 03:15, `backup create` +
`prune`), grouped by `webcheck-pro.target`. All units run with `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, an empty capability set, a
system-call filter and `ReadWritePaths=/var/lib/webcheck-pro /etc/webcheck-pro`. Logs go to journald
(`journalctl -u 'webcheck-pro*'`); no logrotate config is needed.

```bash
systemctl status 'webcheck-pro*'
sudo systemctl enable --now webcheck-pro-worker@3      # one more worker
sudo webcheck-pro-admin user list                       # CLI as the service user with its environment
sudo webcheck-pro-admin backup list
```

`install.sh` is idempotent (re-run to upgrade or to change `--workers`); `--with-gui` also installs
PySide6, `--no-backup-timer`, `--no-start`, `--source <dir|wheel>`, `--python <exe>`. The env file is
read literally (no quotes, no shell expansion) – edit `/etc/webcheck-pro/webcheck-pro.env`, then
`sudo systemctl restart webcheck-pro.target`.

## PostgreSQL setup

SQLite is the default and needs nothing. Use PostgreSQL 14+ (16 tested) for several workers or users:

```sql
CREATE ROLE webcheck LOGIN PASSWORD 'strong-password';
CREATE DATABASE webcheck OWNER webcheck ENCODING 'UTF8' TEMPLATE template0;
```

Then either `webcheck-pro init --set-database-url postgresql+psycopg://webcheck:PW@host:5432/webcheck`
(stored in `config.toml`) or set `WCP_DATABASE_URL` (env file / Docker). URL-encode special characters
in the password (`@` → `%40`). Optional `database.schema` sets a `search_path`. `pg_dump`/`pg_restore`
on `PATH` enable native backups (`backup create --method pg_dump`); the client must be the same or a
newer major version than the server. Tests against PostgreSQL: `WCP_TEST_PG_URL=postgresql+psycopg://wcp:wcp@127.0.0.1:5432/wcp_test pytest tests -k postgres`.

## Configuration

* `config.toml` in the config directory (`webcheck-pro config path` prints all locations);
  `webcheck-pro config show | get <key> | set <key> <value>`.
* Environment overrides (win over the file): `WCP__<SECTION>__<KEY>=value` (lists comma separated or
  JSON), and aliases `WCP_DATABASE_URL`, `WCP_LOG_LEVEL`, `WCP_API_HOST`, `WCP_API_PORT`,
  `WCP_HTTP_PROXY`, `WCP_HTTP_CONTACT`, `WCP_WORKER_CONCURRENCY`, `WCP_BACKUP_DIR`.
* `WCP_HOME=<dir>` puts config, data, cache and logs below one folder (portable installs, services).
* `WCP_MASTER_PASSPHRASE` protects `master.key` (encrypts stored API keys/secrets); it must then be
  available to every process (GUI, CLI, API, workers).
* API keys for external services (NVD, GitHub, Companies House, OpenCorporates, cloud LLMs, ...):
  `webcheck-pro secrets set <name>` (encrypted in the database) or `WCP_SECRET_<NAME>` env variables.
  Each connector reports "not configured" until its key is present – see `webcheck-pro connectors list`
  and the per-package docs for which services need registration or a subscription.
* Server mode: set `WCP__GENERAL__LOCAL_MODE=false` (done by Docker and `install.sh`) so every API
  request is authenticated.

## First run

1. `webcheck-pro init` – creates `config.toml`, the master key and the database schema. Interactive
   it asks for an admin user; non-interactive: `--admin-user admin --password-env VAR` (or
   `--password-stdin`, never a password on the command line), `--no-admin` to skip.
2. MFA: `webcheck-pro user mfa-enrol admin` shows a TOTP secret / `otpauth://` URI for an
   authenticator app, asks for the current code and prints one-time recovery codes. Enforce MFA for all
   users with `webcheck-pro config set security.mfa_required true`.
3. More users / API tokens: `webcheck-pro user add alice --role analyst`,
   `webcheck-pro token create alice --name ci --days 90`.
4. Approve data sources (privacy): `webcheck-pro connectors list` / `connectors approve <name>`.
5. Desktop users simply start the GUI (local single-user mode needs no login).

## Upgrades

1. **Back up**: `webcheck-pro backup create` (add `--passphrase-env VAR --include-key` to include the
   master key), and keep a copy of the config directory (`master.key`!).
2. **Install the new version**: Windows – re-run `install.ps1`; pip – `pip install --upgrade .`
   (or the new wheel); Linux server – `sudo ./deploy/linux/install.sh` from the new release;
   Docker – `docker compose build && docker compose run --rm bootstrap && docker compose up -d`.
3. **Migrate**: `webcheck-pro migrate` (the installers and `bootstrap` do this automatically;
   `migrate --status` shows applied/latest versions per domain and pending steps). Migrations are
   versioned per domain, idempotent and checksummed; existing data is preserved (covered by
   `tests/deploy/test_deploy_upgrade.py`). Restoring an older backup also upgrades it to the current
   schema.

## Uninstall

* Installed with `setup_gui.py`: Start Menu / app menu › *Uninstall WebCheck Pro*, Settings › Apps, or
  `python <location>/installer/setup_gui.py --uninstall [--remove-data]` (keeps your data by default;
  see `docs/INSTALLER.md`). `Setup.exe` (Inno Setup) installs: Settings › Apps › Uninstall.
* Windows (`install.ps1`): delete `%LOCALAPPDATA%\WebCheckPro\venv` and the "WebCheck Pro" shortcuts; your data stays in
  `%LOCALAPPDATA%\WebCheckPro\webcheck-pro` until you delete it. Frozen build: delete the folder.
* pip/venv: delete the venv; data in the platform directories listed above.
* Linux server: `sudo ./deploy/linux/uninstall.sh` (keeps `/etc/webcheck-pro` and
  `/var/lib/webcheck-pro`), `--purge` removes data, config and the system user as well.
* Docker: `docker compose down` (keeps volumes); `docker compose down -v` deletes the database and
  data volumes irreversibly.

## Verifying an installation

`webcheck-pro doctor` (`--json`) is a read-only health check of config, database (SQLite integrity),
migrations and the audit chain; `python setup_gui.py --repair` also verifies the installed files.

```bash
pip install -r requirements-dev.txt
QT_QPA_PLATFORM=offscreen python -m pytest tests -m "not live and not benchmark"
python -m pytest tests/deploy -q          # packaging, wheel install, init/migrate/scan, upgrade tests
```

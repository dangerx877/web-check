"""Container entrypoint for WebCheck Pro.

* ``<VAR>_FILE`` -> ``<VAR>``: secrets can come from Docker/Kubernetes secret files
  (e.g. ``WCP_MASTER_PASSPHRASE_FILE=/run/secrets/wcp_master_passphrase``).
* If ``WCP_DATABASE_URL`` is unset but ``WCP_DB_HOST`` is set, a PostgreSQL URL is assembled from
  ``WCP_DB_HOST``/``WCP_DB_PORT``/``WCP_DB_NAME``/``WCP_DB_USER`` and ``WCP_DB_PASSWORD`` (or ``_FILE``),
  URL-encoding the password.
* ``bootstrap`` = ``init`` (creates config, master key, schema, and the admin user when
  ``WCP_ADMIN_USER`` + ``WCP_ADMIN_PASSWORD`` are set) followed by ``migrate``. Idempotent.
* Anything else is passed to ``python -m webcheck_pro`` (api, worker, scheduler, migrate, user, ...).
"""

from __future__ import annotations

import os
import subprocess  # nosec B404 - runs our own CLI with a fixed argv
import sys
from urllib.parse import quote

SECRET_VARS = ("WCP_MASTER_PASSPHRASE", "WCP_DB_PASSWORD", "WCP_DATABASE_URL", "WCP_ADMIN_PASSWORD",
               "WCP_BACKUP_PASSPHRASE")


def _load_secret_files(env: dict[str, str]) -> None:
    for key in list(env):
        if not key.endswith("_FILE") or not key.startswith("WCP_"):
            continue
        target = key[:-5]
        if env.get(target):
            continue          # an explicit value wins
        path = env[key]
        try:
            with open(path, encoding="utf-8") as fh:
                env[target] = fh.read().rstrip("\r\n")
        except OSError as e:
            hint = ""
            if isinstance(e, PermissionError):
                hint = (f" -- the container runs as UID {os.getuid()}; on the host run "
                        "'sudo chown 10001:10001 secrets/* && sudo chmod 400 secrets/*' "
                        "(Docker Desktop: chmod 644 secrets/*)")
            sys.exit(f"entrypoint: cannot read {key}={path}: {e}{hint}")
        del env[key]


def _database_url(env: dict[str, str]) -> None:
    if env.get("WCP_DATABASE_URL") or not env.get("WCP_DB_HOST"):
        return
    user = quote(env.get("WCP_DB_USER", "webcheck"), safe="")
    pw = env.get("WCP_DB_PASSWORD", "")
    auth = f"{user}:{quote(pw, safe='')}" if pw else user
    host, port = env["WCP_DB_HOST"], env.get("WCP_DB_PORT", "5432")
    name = quote(env.get("WCP_DB_NAME", "webcheck"), safe="")
    env["WCP_DATABASE_URL"] = f"postgresql+psycopg://{auth}@{host}:{port}/{name}"


def _cli(args: list[str], env: dict[str, str]) -> int:
    return subprocess.call([sys.executable, "-m", "webcheck_pro", *args], env=env)  # nosec B603


def main(argv: list[str]) -> int:
    env = dict(os.environ)
    _load_secret_files(env)
    _database_url(env)
    env.pop("WCP_DB_PASSWORD", None)        # only the assembled URL is passed on
    args = argv or ["api"]
    if args[0] == "bootstrap":
        init = ["init"]
        if env.get("WCP_ADMIN_USER") and env.get("WCP_ADMIN_PASSWORD"):
            init += ["--admin-user", env["WCP_ADMIN_USER"], "--password-env", "WCP_ADMIN_PASSWORD"]
        else:
            init += ["--no-admin"]
        rc = _cli(init, env)
        if rc == 0:
            rc = _cli(["migrate"], env)
        if rc == 0:
            rc = _cli(["migrate", "--status"], env)
        return rc
    sys.stdout.flush()
    os.execvpe(sys.executable, [sys.executable, "-m", "webcheck_pro", *args], env)  # nosec B606
    return 0  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

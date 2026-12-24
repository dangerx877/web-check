"""``python -m webcheck_pro <command>`` – platform administration CLI.

Built-in commands: init, migrate, worker, scheduler, user, token, backup, restore, audit, config,
secrets, jobs, schedules, connectors, privacy, plugins, scan (= the classic scanner CLI), version, doctor.
Domain packages add commands through ``platform.cli.register_command`` (see :mod:`.cli_registry`).

Global options (before the command): ``--home DIR`` (like ``WCP_HOME``), ``--config FILE``,
``--database-url URL``, ``-v``. Passwords and secrets are never taken from the command line: use
``--password-env VAR`` / ``--password-stdin`` or the interactive prompt.
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import os
import sys
from typing import Any, Callable, Sequence

from .cli_registry import cli_actor

EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2
GLOBAL_OPTS = ("--home", "--config", "--database-url")


class CliError(Exception):
    pass


# ------------------------------------------------------------------ context --
class CliContext:
    def __init__(self, gopts: argparse.Namespace):
        self.gopts = gopts
        self._config = None
        self._platform = None
        self.out = sys.stdout
        self.err = sys.stderr

    def print(self, *a: Any) -> None:
        print(*a, file=self.out, flush=True)

    @property
    def config(self):
        if self._config is None:
            from .config import Config
            from .paths import AppPaths
            paths = AppPaths.default(self.gopts.home)
            self._config = Config.load(self.gopts.config, paths=paths)
            if self.gopts.database_url:
                self._config.database.url = self.gopts.database_url
        return self._config

    def platform(self, *, plugins: bool = True):
        if self._platform is None:
            from .services import Platform
            self._platform = Platform.open(self.config, load_plugins=plugins)
        return self._platform

    def close(self) -> None:
        if self._platform is not None:
            self._platform.close()
            self._platform = None


def read_secret(prompt: str, *, env: str | None = None, stdin: bool = False, confirm: bool = False) -> str:
    if env:
        val = os.environ.get(env)
        if not val:
            raise CliError(f"environment variable {env} is not set")
        return val
    if stdin:
        val = sys.stdin.readline().rstrip("\r\n")
        if not val:
            raise CliError("no value on standard input")
        return val
    if not sys.stdin or not sys.stdin.isatty():
        raise CliError("no terminal for a prompt; use --password-env/--value-env or --*-stdin")
    val = getpass.getpass(prompt)
    if confirm and getpass.getpass("Repeat: ") != val:
        raise CliError("values do not match")
    if not val:
        raise CliError("empty value")
    return val


def _table(ctx: CliContext, rows: list[Sequence[Any]], header: Sequence[str]) -> None:
    from ..cli import safe_text
    data = [[safe_text("" if v is None else v, 200) for v in r] for r in rows]
    widths = [max([len(h)] + [len(r[i]) for r in data]) for i, h in enumerate(header)]
    ctx.print("  ".join(h.upper().ljust(w) for h, w in zip(header, widths)))
    for r in data:
        ctx.print("  ".join(v.ljust(w) for v, w in zip(r, widths)))


def _ts(v: Any) -> str:
    return v.strftime("%Y-%m-%d %H:%M:%S") if v else ""


def _pw_args(p: argparse.ArgumentParser, what: str = "password") -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument(f"--{what}-env", metavar="VAR", help=f"read the {what} from this environment variable")
    g.add_argument(f"--{what}-stdin", action="store_true", help=f"read the {what} from standard input")


# ------------------------------------------------------------------- init --
def _cfg_init(p: argparse.ArgumentParser) -> None:
    p.add_argument("--admin-user", default=None, help="create this admin user (first run)")
    _pw_args(p)
    p.add_argument("--no-admin", action="store_true", help="do not create an admin user")
    p.add_argument("--set-database-url", metavar="URL", help="store this database URL in config.toml")


def _run_init(ctx: CliContext, a: argparse.Namespace) -> int:
    cfg = ctx.config
    cfg.paths.ensure()
    created = not cfg.path.is_file()
    if a.set_database_url:
        cfg.database.url = a.set_database_url
    if created or a.set_database_url:
        cfg.save()
    ctx.print(f"config:   {cfg.path}{' (created)' if created else ''}")
    ctx.print(f"key file: {cfg.paths.key_file}")
    p = ctx.platform(plugins=True)
    ctx.print(f"database: {p.db.dialect_name} ({'file ' + str(p.db.sqlite_path) if p.db.sqlite_path else 'server'})")
    ctx.print("schema:   " + ", ".join(f"{d}={v}" for d, v in p.migrations.current_versions(p.db.engine).items()))
    if not a.no_admin and not p.security.has_users():
        user = a.admin_user
        if not user:
            if sys.stdin and sys.stdin.isatty():
                user = input("Admin username [admin]: ").strip() or "admin"
            else:
                ctx.print("no users yet: run 'user add <name> --role admin' or init --admin-user")
                return EXIT_OK
        pw = read_secret(f"Password for {user}: ", env=a.password_env, stdin=a.password_stdin, confirm=True)
        p.security.bootstrap_admin(user, pw)
        ctx.print(f"admin user {user!r} created")
    return EXIT_OK


# --------------------------------------------------------- migrate / version --
def _cfg_migrate(p: argparse.ArgumentParser) -> None:
    p.add_argument("--status", action="store_true", help="show versions and pending migrations only")


def _run_migrate(ctx: CliContext, a: argparse.Namespace) -> int:
    from .migrations import GLOBAL_REGISTRY
    from .services import Platform
    p = ctx._platform = Platform.open(ctx.config, migrate=False)
    p.migrations.merge(GLOBAL_REGISTRY)
    if a.status:
        cur = p.migrations.current_versions(p.db.engine)
        latest = p.migrations.latest()
        _table(ctx, [(d, cur.get(d, 0), latest.get(d, 0)) for d in sorted(set(cur) | set(latest))],
               ["domain", "applied", "latest"])
        for m in p.migrations.pending(p.db.engine):
            ctx.print(f"pending: {m.domain}#{m.version} {m.description}")
        for prob in p.migrations.verify(p.db.engine):
            ctx.print(f"WARNING: {prob}")
        return EXIT_OK
    applied = p.migrate()
    p.ready()
    ctx.print("\n".join(f"applied {d}#{v}" for d, v in applied) or "schema is up to date")
    return EXIT_OK


def _run_version(ctx: CliContext, a: argparse.Namespace) -> int:
    from .. import __version__
    ctx.print(f"WebCheck Pro {__version__} (Python {sys.version.split()[0]}, {sys.platform})")
    return EXIT_OK


# ------------------------------------------------------- worker / scheduler --
def _cfg_worker(p: argparse.ArgumentParser) -> None:
    p.add_argument("--concurrency", type=int, help="parallel jobs (default: workers.concurrency)")
    p.add_argument("--kinds", help="comma-separated job kinds to process (default: all registered)")
    p.add_argument("--once", action="store_true", help="process runnable jobs, then exit")
    p.add_argument("--with-scheduler", action="store_true", help="also run the scheduler loop")


def _run_worker(ctx: CliContext, a: argparse.Namespace) -> int:
    from .worker import Worker
    p = ctx.platform()
    kinds = [k.strip() for k in a.kinds.split(",")] if a.kinds else None
    w = Worker(p, concurrency=a.concurrency, kinds=kinds)
    if a.once:
        n = w.run_until_idle(timeout=3600)
        ctx.print(f"processed {n} job(s)")
        return EXIT_OK
    if a.with_scheduler:
        p.scheduler.start()
    ctx.print(f"worker {w.worker_id}: concurrency {w.concurrency}, kinds: {', '.join(w.kinds) or '(none)'}")
    w.run_forever()
    return EXIT_OK


def _cfg_scheduler(p: argparse.ArgumentParser) -> None:
    p.add_argument("--once", action="store_true", help="run one tick (fire due schedules) and exit")


def _run_scheduler(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    if a.once:
        ids = p.scheduler.tick()
        ctx.print(f"leader: {p.scheduler.is_leader}; enqueued: {ids}")
        p.scheduler.release_leadership()
        return EXIT_OK
    ctx.print(f"scheduler {p.scheduler.node_id} running (tick {p.scheduler.tick_interval}s)")
    p.scheduler.run_forever()
    return EXIT_OK


# -------------------------------------------------------------------- user --
def _cfg_user(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    add = sp.add_parser("add", help="create a user")
    add.add_argument("username")
    add.add_argument("--role", action="append", default=None, help="role (repeatable; default viewer)")
    add.add_argument("--display-name", default="")
    add.add_argument("--email", default="")
    _pw_args(add)
    sp.add_parser("list", help="list users")
    pw = sp.add_parser("passwd", help="set a user's password")
    pw.add_argument("username")
    _pw_args(pw)
    en = sp.add_parser("mfa-enrol", help="enrol TOTP MFA for a user")
    en.add_argument("username")
    en.add_argument("--code", help="current 6-digit code (otherwise prompted)")
    dis = sp.add_parser("mfa-disable", help="disable MFA for a user")
    dis.add_argument("username")
    rl = sp.add_parser("role", help="set a user's roles")
    rl.add_argument("username")
    rl.add_argument("roles", nargs="+")
    for name in ("enable", "disable", "unlock", "delete"):
        x = sp.add_parser(name, help=f"{name} a user")
        x.add_argument("username")
    sp.add_parser("roles", help="list roles and permissions")


def _run_user(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    sec, actor = p.security, cli_actor()
    if a.sub == "add":
        pw = read_secret(f"Password for {a.username}: ", env=a.password_env, stdin=a.password_stdin, confirm=True)
        sec.create_user(a.username, pw, a.role or ["viewer"], display_name=a.display_name, email=a.email, actor=actor)
        ctx.print(f"user {a.username!r} created")
    elif a.sub == "list":
        _table(ctx, [(u.username, ",".join(r), "yes" if u.is_active else "no", "yes" if u.mfa_enabled else "no",
                      _ts(u.last_login_at), _ts(u.locked_until)) for u, r in sec.list_users()],
               ["user", "roles", "active", "mfa", "last login", "locked until"])
    elif a.sub == "passwd":
        pw = read_secret(f"New password for {a.username}: ", env=a.password_env, stdin=a.password_stdin, confirm=True)
        sec.set_password(a.username, pw, actor=actor)
        ctx.print("password updated")
    elif a.sub == "mfa-enrol":
        enr = sec.begin_mfa_enrolment(a.username, actor=actor)
        ctx.print(f"secret: {enr.secret}\nURI:    {enr.provisioning_uri}")
        code = a.code or input("Enter the current code from the authenticator app: ").strip()
        codes = sec.confirm_mfa(a.username, code, actor=actor)
        ctx.print("MFA enabled. Recovery codes (store safely, each works once):")
        for c in codes:
            ctx.print("  " + c)
    elif a.sub == "mfa-disable":
        sec.disable_mfa(a.username, actor=actor)
        ctx.print("MFA disabled")
    elif a.sub == "role":
        sec.set_roles(a.username, a.roles, actor=actor)
        ctx.print(f"roles of {a.username}: {', '.join(a.roles)}")
    elif a.sub in ("enable", "disable"):
        sec.set_active(a.username, a.sub == "enable", actor=actor)
        ctx.print(f"user {a.sub}d")
    elif a.sub == "unlock":
        sec.unlock(a.username, actor=actor)
        ctx.print("user unlocked")
    elif a.sub == "delete":
        sec.delete_user(a.username, actor=actor)
        ctx.print("user deleted")
    elif a.sub == "roles":
        _table(ctx, [(r.name, ", ".join(r.permissions), "yes" if r.builtin else "no") for r in sec.list_roles()],
               ["role", "permissions", "built-in"])
    return EXIT_OK


# ------------------------------------------------------------------- token --
def _cfg_token(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    c = sp.add_parser("create", help="create an API token (shown once)")
    c.add_argument("username")
    c.add_argument("--name", default="")
    c.add_argument("--scope", action="append", default=[], help="restrict to permission (repeatable)")
    c.add_argument("--days", type=float, default=None, help="expiry in days (0 = never)")
    ls = sp.add_parser("list", help="list tokens")
    ls.add_argument("username", nargs="?")
    r = sp.add_parser("revoke", help="revoke a token")
    r.add_argument("token_id", type=int)


def _run_token(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    if a.sub == "create":
        token, t = p.security.create_token(a.username, a.name, scopes=a.scope, expires_days=a.days, actor=cli_actor())
        ctx.print(f"token id {t.id} (expires {_ts(t.expires_at) or 'never'}):\n{token}")
    elif a.sub == "list":
        _table(ctx, [(t.id, t.user_id, t.name, ",".join(t.scopes or []) or "*", _ts(t.expires_at), _ts(t.last_used_at),
                      "revoked" if t.revoked_at else "active") for t in p.security.list_tokens(a.username)],
               ["id", "user id", "name", "scopes", "expires", "last used", "state"])
    elif a.sub == "revoke":
        ok = p.security.revoke_token(a.token_id, actor=cli_actor())
        ctx.print("revoked" if ok else "no such active token")
        return EXIT_OK if ok else EXIT_ERROR
    return EXIT_OK


# ----------------------------------------------------------- backup/restore --
def _cfg_backup(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub")
    c = sp.add_parser("create", help="create a backup (default)")
    for x in (p, c):
        x.add_argument("--dir", help="destination directory (default: backups.dir)")
        x.add_argument("--method", choices=["auto", "sqlite", "pg_dump", "logical"], default="auto")
        x.add_argument("--no-encrypt", action="store_true")
        x.add_argument("--passphrase-env", metavar="VAR", help="encrypt with a passphrase from this env var")
        x.add_argument("--include-key", action="store_true", help="include the master key (needs passphrase)")
        x.add_argument("--no-config", action="store_true")
        x.add_argument("--label", default="")
    sp.add_parser("list", help="list backups")
    v = sp.add_parser("verify", help="verify a backup archive")
    v.add_argument("path")
    v.add_argument("--passphrase-env", metavar="VAR")
    pr = sp.add_parser("prune", help="delete old backups beyond backups.keep")
    pr.add_argument("--keep", type=int)


def _run_backup(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    sub = a.sub or "create"
    if sub == "create":
        pp = os.environ.get(a.passphrase_env) if a.passphrase_env else None
        if a.passphrase_env and not pp:
            raise CliError(f"environment variable {a.passphrase_env} is not set")
        info = p.backup.create(a.dir, method=a.method, encrypt=False if a.no_encrypt else None, passphrase=pp,
                               include_config=False if a.no_config else None, include_key=a.include_key,
                               label=a.label, actor=cli_actor())
        ctx.print(f"backup written: {info.path} ({info.size} bytes, method {info.method}, "
                  f"{'encrypted' if info.encrypted else 'NOT encrypted'})")
    elif sub == "list":
        _table(ctx, [(f.name, f.stat().st_size) for f in p.backup.list()], ["file", "bytes"])
    elif sub == "verify":
        pp = os.environ.get(a.passphrase_env) if a.passphrase_env else None
        res = p.backup.verify(a.path, passphrase=pp)
        ctx.print("OK" if res.ok else "FAILED:\n  " + "\n  ".join(res.problems))
        if res.manifest:
            ctx.print(f"created {res.manifest.get('created_at')} · {res.manifest.get('dialect')} · "
                      f"{res.manifest.get('method')} · app {res.manifest.get('app_version')}")
        return EXIT_OK if res.ok else EXIT_ERROR
    elif sub == "prune":
        removed = p.backup.prune(a.keep)
        ctx.print(f"removed {len(removed)} old backup(s)")
    return EXIT_OK


def _cfg_restore(p: argparse.ArgumentParser) -> None:
    p.add_argument("path")
    p.add_argument("--passphrase-env", metavar="VAR")
    p.add_argument("--restore-config", action="store_true")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")


def _run_restore(ctx: CliContext, a: argparse.Namespace) -> int:
    if not a.yes:
        if not (sys.stdin and sys.stdin.isatty()):
            raise CliError("restore replaces all data; pass --yes to confirm")
        if input("This replaces ALL current data. Type 'restore' to continue: ").strip() != "restore":
            ctx.print("aborted")
            return EXIT_ERROR
    p = ctx.platform()
    pp = os.environ.get(a.passphrase_env) if a.passphrase_env else None
    res = p.backup.restore(a.path, passphrase=pp, restore_config=a.restore_config, actor=cli_actor())
    ctx.print(f"restored ({res['method']})")
    return EXIT_OK


# ------------------------------------------------------------------- audit --
def _cfg_audit(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    v = sp.add_parser("verify", help="verify the hash chain")
    v.add_argument("--head", help="expected head as ID:HASH (detects truncation)")
    e = sp.add_parser("export", help="export the audit log")
    e.add_argument("path")
    e.add_argument("--format", choices=["jsonl", "csv"], default="jsonl")
    ls = sp.add_parser("list", help="show recent entries")
    ls.add_argument("--limit", type=int, default=50)
    ls.add_argument("--actor")
    ls.add_argument("--action")


def _run_audit(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    if a.sub == "verify":
        head = None
        if a.head:
            hid, _, hh = a.head.partition(":")
            head = (int(hid), hh)
        r = p.audit.verify_chain(expected_head=head)
        ctx.print(f"{'OK' if r.ok else 'TAMPERING DETECTED'}: {r.checked} entries; head {r.head_id}:{r.head_hash}")
        for prob in r.problems[:50]:
            ctx.print("  " + prob)
        return EXIT_OK if r.ok else EXIT_ERROR
    if a.sub == "export":
        n = p.audit.export(a.path, a.format)
        ctx.print(f"exported {n} entries to {a.path}")
        return EXIT_OK
    rows = p.audit.query(actor=a.actor, action=a.action, limit=a.limit)
    _table(ctx, [(e.id, _ts(e.ts), e.actor, e.action, f"{e.target_type}:{e.target_id}", e.details_json[:80])
                 for e in rows], ["id", "time", "actor", "action", "target", "details"])
    return EXIT_OK


# ------------------------------------------------------------------ config --
def _cfg_config(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    s = sp.add_parser("show", help="print the effective configuration")
    s.add_argument("--json", action="store_true")
    g = sp.add_parser("get", help="print one setting")
    g.add_argument("key")
    st = sp.add_parser("set", help="change a setting in config.toml")
    st.add_argument("key")
    st.add_argument("value")
    sp.add_parser("path", help="print file and directory locations")


def _run_config(ctx: CliContext, a: argparse.Namespace) -> int:
    cfg = ctx.config
    if a.sub == "show":
        d = cfg.to_dict()
        if d["database"].get("url"):
            from sqlalchemy.engine import make_url
            d["database"]["url"] = make_url(d["database"]["url"]).render_as_string(hide_password=True)
        if a.json:
            ctx.print(json.dumps(d, indent=2, default=str))
        else:
            from .config import dumps_toml
            ctx.print(dumps_toml(d))
        for k, env in cfg.env_overrides.items():
            ctx.print(f"# {k} overridden by ${env}")
        for w in cfg.warnings:
            ctx.print(f"# warning: {w}")
    elif a.sub == "get":
        v = cfg.get(a.key)
        ctx.print(json.dumps(v) if not isinstance(v, str) else v)
    elif a.sub == "set":
        cfg.set(a.key, a.value)
        cfg.validate()
        cfg.save()
        ctx.print(f"{a.key} = {json.dumps(cfg.get(a.key))}")
        if a.key in cfg.env_overrides:
            ctx.print(f"note: currently overridden by ${cfg.env_overrides[a.key]}")
    elif a.sub == "path":
        ps = cfg.paths
        for k, v in (("config file", cfg.path), ("key file", ps.key_file), ("data", ps.data_dir),
                     ("cache", ps.cache_dir), ("logs", ps.log_dir), ("backups", cfg.backup_dir),
                     ("database", cfg.database_url.split("@")[-1])):
            ctx.print(f"{k:12} {v}")
    return EXIT_OK


# ----------------------------------------------------------------- secrets --
def _cfg_secrets(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    s = sp.add_parser("set", help="store a secret (value prompted / from env / stdin)")
    s.add_argument("name")
    s.add_argument("--description", default="")
    _pw_args(s, "value")
    sp.add_parser("list", help="list secret names (never values)")
    d = sp.add_parser("delete", help="delete a secret")
    d.add_argument("name")


def _run_secrets(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    if a.sub == "set":
        val = read_secret(f"Value for {a.name}: ", env=a.value_env, stdin=a.value_stdin)
        p.secrets.set(a.name, val, description=a.description, actor=cli_actor())
        ctx.print(f"secret {a.name!r} stored (encrypted)")
    elif a.sub == "list":
        _table(ctx, [(i.name, i.source, _ts(i.updated_at), i.updated_by, i.description) for i in p.secrets.list()],
               ["name", "source", "updated", "by", "description"])
    elif a.sub == "delete":
        ok = p.secrets.delete(a.name, actor=cli_actor())
        ctx.print("deleted" if ok else "no such secret")
        return EXIT_OK if ok else EXIT_ERROR
    return EXIT_OK


# -------------------------------------------------------- jobs / schedules --
def _cfg_jobs(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    ls = sp.add_parser("list", help="list jobs")
    ls.add_argument("--status")
    ls.add_argument("--kind")
    ls.add_argument("--limit", type=int, default=50)
    for name in ("cancel", "retry", "show"):
        x = sp.add_parser(name, help=f"{name} a job")
        x.add_argument("job_id", type=int)
    e = sp.add_parser("enqueue", help="queue a job")
    e.add_argument("kind")
    e.add_argument("--payload", default="{}", help="JSON payload")
    e.add_argument("--priority", type=int, default=0)
    sp.add_parser("kinds", help="list registered job kinds")


def _run_jobs(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    if a.sub == "list":
        _table(ctx, [(j.id, j.kind, j.status, f"{j.progress:.0%}", j.attempts, j.created_by, _ts(j.created_at),
                      (j.error or j.progress_message or "")[:60])
                     for j in p.jobs.list(status=a.status, kind=a.kind, limit=a.limit)],
               ["id", "kind", "status", "progress", "tries", "by", "created", "message"])
    elif a.sub == "cancel":
        ok = p.jobs.cancel(a.job_id, actor=cli_actor())
        ctx.print("cancelled / cancellation requested" if ok else "job is not queued or running")
        return EXIT_OK if ok else EXIT_ERROR
    elif a.sub == "retry":
        ok = p.jobs.retry(a.job_id, actor=cli_actor())
        ctx.print("re-queued" if ok else "only failed or cancelled jobs can be retried")
        return EXIT_OK if ok else EXIT_ERROR
    elif a.sub == "show":
        j = p.jobs.get(a.job_id)
        if j is None:
            raise CliError("no such job")
        ctx.print(f"job {j.id} {j.kind} {j.status} {j.progress:.0%} attempts {j.attempts}/{j.max_attempts}")
        if j.error:
            ctx.print(f"error: {j.error}")
        if j.result is not None:
            ctx.print("result: " + json.dumps(j.result, default=str)[:4000])
        for ev in p.jobs.events_since(j.id):
            ctx.print(f"  {_ts(ev.ts)} [{ev.kind}/{ev.level}] {ev.message}")
    elif a.sub == "enqueue":
        try:
            payload = json.loads(a.payload)
        except ValueError as e:
            raise CliError(f"invalid JSON payload: {e}") from None
        jid = p.jobs.enqueue(a.kind, payload, priority=a.priority, created_by=cli_actor())
        ctx.print(f"queued job {jid}")
    elif a.sub == "kinds":
        _table(ctx, [(k, p.jobs.registry.get(k).description) for k in p.jobs.registry.kinds()], ["kind", "description"])
    return EXIT_OK


def _cfg_schedules(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    sp.add_parser("list", help="list schedules")
    for name in ("enable", "disable", "run", "remove"):
        x = sp.add_parser(name, help=f"{name} a schedule")
        x.add_argument("name")
    ad = sp.add_parser("add", help="create or replace a schedule")
    ad.add_argument("name")
    ad.add_argument("kind")
    g = ad.add_mutually_exclusive_group(required=True)
    g.add_argument("--cron")
    g.add_argument("--interval", type=float, help="seconds")
    ad.add_argument("--payload", default="{}")
    ad.add_argument("--missed", choices=["skip", "run_once", "run_all"], default="run_once")
    ad.add_argument("--timezone")


def _run_schedules(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    sch, actor = p.scheduler, cli_actor()
    if a.sub == "list":
        _table(ctx, [(s.name, s.kind, s.cron or f"every {s.interval_seconds:g}s", "yes" if s.enabled else "no",
                      s.missed_policy, _ts(s.next_run_at), _ts(s.last_run_at)) for s in sch.list()],
               ["name", "kind", "when", "enabled", "missed", "next run (UTC)", "last run"])
    elif a.sub in ("enable", "disable"):
        if not sch.set_enabled(a.name, a.sub == "enable", actor=actor):
            raise CliError("no such schedule")
        ctx.print(f"schedule {a.sub}d")
    elif a.sub == "run":
        ctx.print(f"queued job {sch.run_now(a.name, actor=actor)}")
    elif a.sub == "remove":
        if not sch.remove(a.name, actor=actor):
            raise CliError("no such schedule")
        ctx.print("removed")
    elif a.sub == "add":
        s = sch.add(a.name, a.kind, json.loads(a.payload), cron=a.cron, interval=a.interval, missed=a.missed,
                    timezone=a.timezone, created_by=actor)
        ctx.print(f"schedule {s.name}: next run {_ts(s.next_run_at)} UTC")
    return EXIT_OK


# ---------------------------------------------------------------- connectors --
def _cfg_connectors(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    sp.add_parser("list", help="list connectors and their status")
    for name in ("approve", "revoke", "enable", "disable", "show", "test"):
        x = sp.add_parser(name, help=f"{name} a connector")
        x.add_argument("name")
    c = sp.add_parser("set-credential", help="store a connector credential")
    c.add_argument("name")
    c.add_argument("field")
    _pw_args(c, "value")


def _run_connectors(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    reg, actor = p.connectors, cli_actor()
    if a.sub == "list":
        _table(ctx, [(d["name"], d["category"], d["state"], "yes" if d["personal_data"] else "no", d["message"])
                     for d in (c.describe() for c in reg.all())], ["name", "category", "state", "personal", "note"])
    elif a.sub == "approve":
        reg.approve(a.name, actor=actor)
        ctx.print(f"{a.name} approved")
    elif a.sub == "revoke":
        reg.revoke(a.name, actor=actor)
        ctx.print(f"{a.name} approval revoked")
    elif a.sub in ("enable", "disable"):
        reg.set_enabled(a.name, a.sub == "enable", actor=actor)
        ctx.print(f"{a.name} {a.sub}d")
    elif a.sub == "show":
        ctx.print(json.dumps(reg.get(a.name).describe(), indent=2))
    elif a.sub == "test":
        ok, msg = reg.get(a.name).test_connection()
        ctx.print(("OK " if ok else "FAILED ") + msg)
        return EXIT_OK if ok else EXIT_ERROR
    elif a.sub == "set-credential":
        val = read_secret(f"{a.name}.{a.field}: ", env=a.value_env, stdin=a.value_stdin)
        reg.get(a.name).set_credential(a.field, val, actor=actor)
        ctx.print("credential stored (encrypted)")
    return EXIT_OK


# ------------------------------------------------------------------ privacy --
def _cfg_privacy(p: argparse.ArgumentParser) -> None:
    sp = p.add_subparsers(dest="sub", required=True)
    pu = sp.add_parser("purge", help="apply retention policies now")
    pu.add_argument("--type", action="append", dest="types")
    sp.add_parser("retention", help="show retention policies")
    rq = sp.add_parser("requests", help="list data-subject requests")
    rq.add_argument("--status")
    sb = sp.add_parser("request", help="submit a data-subject request")
    sb.add_argument("kind", choices=["erasure", "correction", "access"])
    sb.add_argument("subject")
    sb.add_argument("--identifier", action="append", default=[], metavar="KEY=VALUE")
    sb.add_argument("--details", default="")
    ex = sp.add_parser("execute", help="execute a data-subject request")
    ex.add_argument("request_id", type=int)
    rj = sp.add_parser("reject", help="reject a data-subject request")
    rj.add_argument("request_id", type=int)
    rj.add_argument("--reason", required=True)


def _run_privacy(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    pv, actor = p.privacy, cli_actor()
    if a.sub == "purge":
        res = pv.purge_expired(a.types, actor=actor)
        _table(ctx, sorted(res.items()), ["data type", "deleted"])
    elif a.sub == "retention":
        _table(ctx, [(k, v["days"] or "forever", v["description"]) for k, v in pv.retention_types().items()],
               ["data type", "days", "description"])
    elif a.sub == "requests":
        _table(ctx, [(r.id, r.kind, r.subject, r.status, _ts(r.created_at), r.requested_by)
                     for r in pv.list_requests(a.status)], ["id", "kind", "subject", "status", "created", "by"])
    elif a.sub == "request":
        ids = dict(i.split("=", 1) for i in a.identifier if "=" in i)
        rid = pv.submit_request(a.kind, a.subject, identifiers=ids, details=a.details, requested_by=actor)
        ctx.print(f"request {rid} submitted")
    elif a.sub == "execute":
        r = pv.execute_request(a.request_id, actor=actor)
        ctx.print(f"request {r.id}: {r.status}\n" + json.dumps(r.result, indent=2, default=str))
    elif a.sub == "reject":
        pv.reject_request(a.request_id, a.reason, actor=actor)
        ctx.print("rejected")
    return EXIT_OK


def _run_plugins(ctx: CliContext, a: argparse.Namespace) -> int:
    p = ctx.platform()
    for name in p.plugin_candidates():
        state = "loaded" if name in p.plugins else ("ERROR" if name in p.plugin_errors else "not installed")
        ctx.print(f"{name:32} {state}")
    for name, tb in p.plugin_errors.items():
        ctx.print(f"\n{name}:\n{tb}")
    return EXIT_OK


# ------------------------------------------------------------------ doctor --
def _cfg_doctor(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="machine-readable JSON report")


def doctor_report(home: str | None = None, config_file: str | None = None,
                  database_url: str | None = None) -> dict[str, Any]:
    """Read-only health report: config, paths, database (+ SQLite ``PRAGMA integrity_check``),
    migrations, audit chain and backups. Never creates a database or a master key and never migrates
    (used by the installer's Repair mode)."""
    import sqlite3
    from pathlib import Path
    from .config import Config, ConfigError
    from .paths import AppPaths
    paths = AppPaths.default(home)
    rep: dict[str, Any] = {"ok": False, "paths": {k: str(getattr(paths, k)) for k in
                                                   ("config_dir", "data_dir", "cache_dir", "log_dir", "key_file")}}
    cfg_path = Path(config_file) if config_file else paths.config_file
    c: dict[str, Any] = {"path": str(cfg_path), "exists": cfg_path.is_file(), "ok": False, "error": None, "warnings": []}
    rep["config"] = c
    try:
        cfg = Config.load(cfg_path, paths=paths)
        c["ok"], c["warnings"] = c["exists"], list(cfg.warnings)
        if not c["exists"]:
            c["error"] = "config file does not exist (run init)"
    except (ConfigError, ValueError) as e:
        c["error"] = str(e)
        cfg = Config.from_dict({}, paths=paths)
        cfg.path = cfg_path
    if database_url:
        cfg.database.url = database_url
    rep["paths"]["backup_dir"] = str(cfg.backup_dir)
    rep["paths"]["key_file_exists"] = paths.key_file.is_file()
    from sqlalchemy.engine import make_url
    d: dict[str, Any] = {"url": make_url(cfg.database_url).render_as_string(hide_password=True),
                         "dialect": make_url(cfg.database_url).get_backend_name(), "sqlite_path": None,
                         "exists": None, "reachable": False, "integrity": None, "error": None}
    rep["database"] = d
    rep["migrations"] = {"current": {}, "latest": {}, "pending": [], "problems": []}
    rep["audit"] = {"ok": None, "checked": 0, "problems": []}
    bdir = cfg.backup_dir
    backups = sorted([f for f in bdir.iterdir() if f.is_file() and f.name.startswith("wcp-backup-")
                      and f.suffix in (".zip", ".wcpbak")], key=lambda f: f.name, reverse=True) if bdir.is_dir() else []
    rep["backups"] = {"dir": str(bdir), "count": len(backups), "latest": str(backups[0]) if backups else None}
    can_open = True
    if d["dialect"] == "sqlite":
        from .db import _sqlite_path
        sp = _sqlite_path(cfg.database_url)
        d["sqlite_path"] = sp
        if sp:
            d["exists"] = Path(sp).is_file()
            if not d["exists"]:
                d["error"], can_open = "database file does not exist (run init)", False
            else:
                try:
                    con = sqlite3.connect(Path(sp).resolve().as_uri() + "?mode=ro", uri=True)
                    try:
                        rows = [r[0] for r in con.execute("PRAGMA integrity_check").fetchall()]
                    finally:
                        con.close()
                    d["integrity"] = "ok" if rows == ["ok"] else "; ".join(map(str, rows[:20]))
                except sqlite3.DatabaseError as e:
                    d["integrity"] = f"corrupt: {e}"
                if d["integrity"] != "ok":
                    d["error"], can_open = "SQLite integrity check failed", False
    if can_open and not paths.key_file.is_file():
        d["error"], can_open = "master key file is missing (opening would create a new key)", False
    if can_open:
        from .migrations import GLOBAL_REGISTRY
        from .services import Platform
        try:
            p = Platform.open(cfg, migrate=False)
        except Exception as e:  # noqa: BLE001 - reported, not raised
            d["error"] = f"{type(e).__name__}: {e}"
        else:
            try:
                from sqlalchemy import text
                with p.db.engine.connect() as conn:
                    conn.execute(text("SELECT 1"))
                d["reachable"] = True
                p.migrations.merge(GLOBAL_REGISTRY)
                m = rep["migrations"]
                m["current"] = p.migrations.current_versions(p.db.engine)
                m["latest"] = p.migrations.latest()
                m["pending"] = [f"{x.domain}#{x.version} {x.description}" for x in p.migrations.pending(p.db.engine)]
                m["problems"] = p.migrations.verify(p.db.engine)
                try:
                    r = p.audit.verify_chain()
                    rep["audit"] = {"ok": r.ok, "checked": r.checked, "problems": r.problems[:20]}
                except Exception as e:  # noqa: BLE001 - e.g. tables not created yet
                    rep["audit"] = {"ok": None, "checked": 0, "problems": [f"not checked: {type(e).__name__}: {e}"]}
            except Exception as e:  # noqa: BLE001
                d["error"] = f"{type(e).__name__}: {e}"
            finally:
                p.close()
    rep["ok"] = bool(c["ok"] and d["reachable"] and not rep["migrations"]["pending"]
                     and not rep["migrations"]["problems"] and rep["audit"]["ok"] is not False)
    return rep


def _run_doctor(ctx: CliContext, a: argparse.Namespace) -> int:
    g = ctx.gopts
    rep = doctor_report(g.home, g.config, g.database_url)
    if a.json:
        ctx.print(json.dumps(rep, indent=2, default=str))
    else:
        c, d, m, au = rep["config"], rep["database"], rep["migrations"], rep["audit"]
        ctx.print(f"config:     {'OK' if c['ok'] else 'PROBLEM'}  {c['path']}" + (f"  ({c['error']})" if c["error"] else ""))
        ctx.print(f"database:   {'OK' if d['reachable'] else 'PROBLEM'}  {d['url']}" + (f"  ({d['error']})" if d["error"] else ""))
        if d["integrity"] is not None:
            ctx.print(f"integrity:  {d['integrity']}")
        ctx.print(f"migrations: {len(m['pending'])} pending" + "".join(f"\n  pending: {x}" for x in m["pending"])
                  + "".join(f"\n  WARNING: {x}" for x in m["problems"]))
        ctx.print(f"audit:      {'not checked' if au['ok'] is None else 'OK' if au['ok'] else 'TAMPERING DETECTED'}"
                  f" ({au['checked']} entries)")
        ctx.print(f"backups:    {rep['backups']['count']} in {rep['backups']['dir']}")
        ctx.print("overall:    " + ("OK" if rep["ok"] else "PROBLEMS FOUND"))
    return EXIT_OK if rep["ok"] else EXIT_ERROR


def _noargs(p: argparse.ArgumentParser) -> None:
    pass


BUILTINS: dict[str, tuple[Callable, Callable, str]] = {
    "init": (_cfg_init, _run_init, "create config, key, database and the first admin user"),
    "migrate": (_cfg_migrate, _run_migrate, "apply database migrations"),
    "worker": (_cfg_worker, _run_worker, "run a background job worker"),
    "scheduler": (_cfg_scheduler, _run_scheduler, "run the job scheduler"),
    "user": (_cfg_user, _run_user, "manage users, roles and MFA"),
    "token": (_cfg_token, _run_token, "manage API tokens"),
    "backup": (_cfg_backup, _run_backup, "create, list, verify and prune backups"),
    "restore": (_cfg_restore, _run_restore, "restore a backup"),
    "audit": (_cfg_audit, _run_audit, "verify, export and list the audit log"),
    "config": (_cfg_config, _run_config, "show or change settings"),
    "secrets": (_cfg_secrets, _run_secrets, "manage encrypted secrets / API keys"),
    "jobs": (_cfg_jobs, _run_jobs, "list, inspect, cancel and retry background jobs"),
    "schedules": (_cfg_schedules, _run_schedules, "manage scheduled jobs"),
    "connectors": (_cfg_connectors, _run_connectors, "list, approve and configure data connectors"),
    "privacy": (_cfg_privacy, _run_privacy, "retention purge and data-subject requests"),
    "plugins": (_noargs, _run_plugins, "show plugin status"),
    "version": (_noargs, _run_version, "show version information"),
    "doctor": (_cfg_doctor, _run_doctor, "read-only health check: config, database, migrations, audit chain"),
}
PASSTHROUGH = {"scan": "run the website scanner CLI (same options as webcheck_cli.py)"}


def is_platform_command(argv: Sequence[str]) -> bool:
    """True if ``argv`` should go to this CLI rather than the GUI (used by ``__main__``)."""
    if not argv:
        return False
    first = argv[0]
    if first in GLOBAL_OPTS or first in BUILTINS or first in PASSTHROUGH or first in ("help", "-h", "--help"):
        return True
    import re
    return bool(re.fullmatch(r"[a-z][a-z0-9-]{1,40}", first))


def build_parser(domain_commands: list[Any] | None = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m webcheck_pro",
                                description="WebCheck Pro platform CLI. Run without arguments to open the GUI.")
    p.add_argument("--home", help="data root (like WCP_HOME)")
    p.add_argument("--config", help="config.toml path")
    p.add_argument("--database-url", help="override database.url")
    p.add_argument("-v", "--verbose", action="count", default=0)
    sp = p.add_subparsers(dest="command", metavar="<command>")
    for name, (conf, _h, hlp) in BUILTINS.items():
        conf(sp.add_parser(name, help=hlp, description=hlp))
    for name, hlp in PASSTHROUGH.items():
        sp.add_parser(name, help=hlp, add_help=False)
    for cmd in domain_commands or []:
        cmd.configure(sp.add_parser(cmd.name, help=cmd.help, description=cmd.help))
    return p


def _first_command(argv: list[str]) -> tuple[int, str | None]:
    i = 0
    while i < len(argv):
        t = argv[i]
        if t in GLOBAL_OPTS:
            i += 2
            continue
        if any(t.startswith(o + "=") for o in GLOBAL_OPTS) or t in ("-v", "--verbose", "-vv"):
            i += 1
            continue
        if t.startswith("-"):
            return i, None
        return i, t
    return i, None


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    idx, cmd = _first_command(argv)
    if cmd in PASSTHROUGH:
        from ..cli import main as scan_main
        return int(scan_main(argv[idx + 1:]) or 0)
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--home")
    pre.add_argument("--config")
    pre.add_argument("--database-url")
    pre.add_argument("-v", "--verbose", action="count", default=0)
    gopts, _ = pre.parse_known_args(argv[:idx])
    logging.basicConfig(level=logging.DEBUG if gopts.verbose > 1 else logging.INFO if gopts.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ctx = CliContext(gopts)
    try:
        domain: list[Any] = []
        if cmd is not None and cmd not in BUILTINS and cmd != "help":
            try:
                plat = ctx.platform()
            except Exception as e:  # noqa: BLE001
                print(f"error: cannot open platform to look up command {cmd!r}: {e}", file=sys.stderr)
                return EXIT_ERROR
            if plat.cli.get(cmd) is None:
                print(f"error: unknown command {cmd!r}. Run 'python -m webcheck_pro --help'. "
                      f"To scan a target use: python -m webcheck_pro scan {cmd}", file=sys.stderr)
                return EXIT_USAGE
            domain = plat.cli.commands()
        elif cmd in (None, "help"):
            try:   # include domain commands in help once the installation is initialised
                if ctx.config.path is not None and ctx.config.path.is_file():
                    domain = ctx.platform().cli.commands()
            except Exception:  # noqa: BLE001
                domain = []
        parser = build_parser(domain)
        if cmd == "help":
            argv = argv[:idx] + ["--help"]
        args = parser.parse_args(argv)
        if not args.command:
            parser.print_help()
            return EXIT_USAGE
        if args.command in BUILTINS:
            return int(BUILTINS[args.command][1](ctx, args) or 0)
        handler = ctx.platform().cli.get(args.command).handler
        return int(handler(ctx.platform(), args) or 0)
    except CliError as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        return 130
    except (ValueError, KeyError, PermissionError) as e:
        from .config import ConfigError
        msg = str(e) if not isinstance(e, KeyError) else str(e.args[0] if e.args else e)
        print(f"error: {msg}" if not isinstance(e, ConfigError) else str(e), file=sys.stderr)
        return EXIT_ERROR
    except Exception as e:  # noqa: BLE001 - last resort, keep tracebacks out of normal output
        logging.getLogger(__name__).debug("command failed", exc_info=True)
        print(f"error: {type(e).__name__}: {e}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        ctx.close()

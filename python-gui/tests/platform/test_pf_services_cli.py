import io
import sys

import pytest

from webcheck_pro.platform.config import Config
from webcheck_pro.platform.paths import AppPaths
from webcheck_pro.platform.services import Platform

PW = "Correct-Horse-42"

PLUGIN = '''
from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column
from webcheck_pro.platform.connectors import Connector
from webcheck_pro.platform.db import Base, IdMixin, TimestampMixin
from webcheck_pro.platform.migrations import create_tables

class DemoItem(IdMixin, TimestampMixin, Base):
    __tablename__ = "demo_items"
    name: Mapped[str] = mapped_column(String(100))

class DemoConnector(Connector):
    name = "demo_source"
    label = "Demo source"

def register(platform):
    platform.migrations.register("demo", 1, [create_tables(DemoItem)], "demo items")
    platform.security.register_permission("demo:use", "Use demo", roles=["analyst"])
    platform.connectors.register(DemoConnector)

    @platform.jobs.handler("demo.count")
    def count(ctx, payload):
        with platform.db.session_scope() as s:
            s.add(DemoItem(name=payload.get("name", "x")))
        return {"ok": True}

    def configure(parser):
        parser.add_argument("name")

    def run(p, args):
        jid = p.jobs.enqueue("demo.count", {"name": args.name})
        print(f"demo queued {jid}")
        return 0
    platform.cli.register_command("demo-add", configure, run, help="add a demo item")
    platform.on_ready(lambda p: p.scheduler.ensure("demo.nightly", "demo.count", cron="0 4 * * *"))
'''


@pytest.fixture
def plugin_dir(tmp_path, monkeypatch):
    d = tmp_path / "plugins"
    d.mkdir()
    (d / "wcp_demo_plugin.py").write_text(PLUGIN, encoding="utf-8")
    (d / "wcp_broken_plugin.py").write_text("def register(platform):\n    raise RuntimeError('boom')\n",
                                            encoding="utf-8")
    monkeypatch.syspath_prepend(str(d))
    yield d     # modules stay imported (like real plugins: one import per process, models defined once)


def test_open_with_plugins(tmp_path, plugin_dir, backend):
    url, schema = backend
    paths = AppPaths.from_home(tmp_path / "h")
    cfg = Config.load(paths=paths, env={})
    cfg.general.plugins_extra = ["wcp_demo_plugin", "wcp_broken_plugin", "wcp_not_installed_plugin"]
    if url:
        cfg.database.url, cfg.database.schema = url, schema
    p = Platform.open(cfg)
    try:
        assert "wcp_demo_plugin" in p.plugins and "wcp_broken_plugin" in p.plugin_errors
        assert "wcp_not_installed_plugin" not in p.plugin_errors
        assert p.migrations.current_versions(p.db.engine)["demo"] == 1
        assert p.scheduler.get("demo.nightly") is not None and p.scheduler.get("platform.retention") is not None
        assert p.connectors.get("demo_source").status().ready
        assert "demo.count" in p.jobs.registry
        p.security.create_user("ann", PW, ["analyst"])
        assert p.security.authenticate("ann", PW).has("demo:use")
        seen = []
        p.on_ready(lambda plat: seen.append(1))          # already ready -> runs immediately
        assert seen == [1]
    finally:
        p.close()
    p.close()     # idempotent


def test_for_testing_isolated(tmp_path):
    with Platform.for_testing(tmp_path, http__per_host_rate=3) as p:
        assert p.config.http.per_host_rate == 3
        assert str(p.paths.data_dir).startswith(str(tmp_path.resolve()))
        assert p.db.sqlite_path and p.db.sqlite_path.endswith("webcheck.db")


# ------------------------------------------------------------------------ CLI --
def run_cli(capsys, home, *args, stdin=None, monkeypatch=None):
    from webcheck_pro.platform.cli import main
    if stdin is not None:
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    code = main(["--home", str(home), *args])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_end_to_end(tmp_path, capsys, monkeypatch):
    home = tmp_path / "cli"
    monkeypatch.setenv("ADMIN_PW", PW)
    monkeypatch.delenv("WCP_MASTER_PASSPHRASE", raising=False)
    # fast hashing for the test via env overrides
    monkeypatch.setenv("WCP__SECURITY__ARGON2_TIME_COST", "1")
    monkeypatch.setenv("WCP__SECURITY__ARGON2_MEMORY_KIB", "1024")
    monkeypatch.setenv("WCP__SECURITY__ARGON2_PARALLELISM", "1")
    code, out, err = run_cli(capsys, home, "init", "--admin-user", "root", "--password-env", "ADMIN_PW")
    assert code == 0, err
    assert "admin user 'root' created" in out and (home / "config" / "config.toml").is_file()
    code, out, _ = run_cli(capsys, home, "init", "--password-env", "ADMIN_PW")
    assert code == 0 and "created" not in out.split("admin")[-1]
    code, out, _ = run_cli(capsys, home, "user", "add", "ann", "--role", "analyst", "--password-stdin",
                           stdin=PW + "\n", monkeypatch=monkeypatch)
    assert code == 0, out
    code, out, _ = run_cli(capsys, home, "user", "list")
    assert "ann" in out and "analyst" in out and "root" in out
    code, out, _ = run_cli(capsys, home, "user", "role", "root", "viewer")
    assert code == 1                                         # last admin protection
    code, out, _ = run_cli(capsys, home, "token", "create", "ann", "--name", "ci", "--scope", "scan:run")
    assert code == 0 and "wcp_" in out
    code, out, _ = run_cli(capsys, home, "token", "list")
    assert "ci" in out and "scan:run" in out
    code, out, _ = run_cli(capsys, home, "config", "set", "workers.concurrency", "7")
    assert code == 0
    code, out, _ = run_cli(capsys, home, "config", "get", "workers.concurrency")
    assert out.strip() == "7"
    code, out, err = run_cli(capsys, home, "config", "set", "workers.nope", "7")
    assert code == 1 and "unknown setting" in err
    code, out, _ = run_cli(capsys, home, "secrets", "set", "connector.x.api_key", "--value-stdin",
                           stdin="TOPSECRET\n", monkeypatch=monkeypatch)
    assert code == 0 and "TOPSECRET" not in out
    code, out, _ = run_cli(capsys, home, "secrets", "list")
    assert "connector.x.api_key" in out and "TOPSECRET" not in out
    code, out, _ = run_cli(capsys, home, "jobs", "enqueue", "privacy.retention_purge")
    jid = out.split()[-1]
    code, out, _ = run_cli(capsys, home, "worker", "--once")
    assert code == 0 and "processed 1" in out
    code, out, _ = run_cli(capsys, home, "jobs", "show", jid)
    assert "succeeded" in out
    code, out, _ = run_cli(capsys, home, "jobs", "list", "--status", "succeeded")
    assert "privacy.retention_purge" in out
    code, out, _ = run_cli(capsys, home, "schedules", "list")
    assert "platform.retention" in out
    code, out, _ = run_cli(capsys, home, "privacy", "request", "erasure", "Some Org", "--identifier", "url=https://x")
    rid = out.split()[1]
    code, out, _ = run_cli(capsys, home, "privacy", "execute", rid)
    assert "completed" in out
    code, out, _ = run_cli(capsys, home, "privacy", "retention")
    assert "jobs" in out
    code, out, _ = run_cli(capsys, home, "backup", "create")
    assert code == 0 and "backup written" in out and "encrypted" in out
    path = out.split("backup written: ")[1].split(" (")[0]
    code, out, _ = run_cli(capsys, home, "backup", "verify", path)
    assert code == 0 and out.startswith("OK")
    code, out, _ = run_cli(capsys, home, "backup", "list")
    assert "wcp-backup-" in out
    code, out, err = run_cli(capsys, home, "restore", path, stdin="", monkeypatch=monkeypatch)
    assert code == 1 and "--yes" in err
    code, out, _ = run_cli(capsys, home, "restore", path, "--yes")
    assert code == 0 and "restored" in out
    code, out, _ = run_cli(capsys, home, "audit", "verify")
    assert code == 0 and out.startswith("OK")
    code, out, _ = run_cli(capsys, home, "audit", "list", "--limit", "5")
    assert "backup.restore" in out
    code, out, _ = run_cli(capsys, home, "audit", "export", str(tmp_path / "a.jsonl"))
    assert (tmp_path / "a.jsonl").is_file()
    code, out, _ = run_cli(capsys, home, "migrate", "--status")
    assert "platform" in out
    code, out, _ = run_cli(capsys, home, "connectors", "list")
    assert code == 0
    code, out, _ = run_cli(capsys, home, "version")
    assert "WebCheck Pro" in out
    code, out, err = run_cli(capsys, home, "no-such-command")
    assert code == 2 and "scan no-such-command" in err
    code, out, _ = run_cli(capsys, home, "config", "path")
    assert "config.toml" in out


def test_cli_domain_command_and_help(tmp_path, capsys, monkeypatch, plugin_dir):
    home = tmp_path / "cli2"
    monkeypatch.delenv("WCP_MASTER_PASSPHRASE", raising=False)
    code, _, err = run_cli(capsys, home, "init", "--no-admin")
    assert code == 0, err
    code, _, _ = run_cli(capsys, home, "config", "set", "general.plugins_extra", "wcp_demo_plugin")
    code, out, err = run_cli(capsys, home, "demo-add", "widget")
    assert code == 0 and "demo queued" in out, err
    code, out, _ = run_cli(capsys, home, "worker", "--once", "--kinds", "demo.count")
    assert "processed 1" in out
    with pytest.raises(SystemExit):
        run_cli(capsys, home, "--help")
    assert "demo-add" in capsys.readouterr().out
    code, out, _ = run_cli(capsys, home, "plugins")
    assert "wcp_demo_plugin" in out and "loaded" in out


def test_main_dispatch(tmp_path, capsys, monkeypatch):
    import webcheck_pro.__main__ as entry
    from webcheck_pro.platform.cli import is_platform_command
    assert is_platform_command(["worker"]) and is_platform_command(["--home", "x", "init"])
    assert not is_platform_command([]) and not is_platform_command(["example.com"])
    assert not is_platform_command(["-style", "fusion"])
    assert entry.main(["version"]) == 0 and "WebCheck Pro" in capsys.readouterr().out
    assert entry.main(["scan", "--list-modules", "--no-color"]) == 0
    assert "modules." in capsys.readouterr().out
    assert entry.main(["--cli", "--list-modules", "--no-color"]) == 0     # legacy path still works

"""Upgrade tests: an older database (fewer domains / older schema versions) is migrated in place
without data loss and every applied version is recorded."""

from __future__ import annotations

import sqlalchemy as sa

from deploy_helpers import clean_env, run
from webcheck_pro.platform.migrations import add_column, sql
from webcheck_pro.platform.services import Platform


def _versions(p):
    return p.migrations.current_versions(p.db.engine)


def _recorded(p):
    with p.db.engine.connect() as c:
        return {(d, v) for d, v in c.execute(sa.text("SELECT domain, version FROM schema_migrations"))}


def test_platform_only_db_upgrades_to_all_domains(tmp_path):
    # 1) "older install": only the platform domain (no plugin packages yet) + real data
    old = Platform.for_testing(tmp_path, load_plugins=False)
    try:
        base = _versions(old)
        assert base.get("platform", 0) >= 1
        old.security.create_user("analyst1", "Analyst-Password-123", ["analyst"])
        old.secrets.set("nvd_api_key", "secret-value-1")
        old.audit.record("test", "deploy.upgrade", "test", "1", {})
        old_domains = set(base)
    finally:
        old.close()

    # 2) new version: all plugins loaded -> remaining domains migrate, platform untouched
    new = Platform.for_testing(tmp_path, load_plugins=True)
    try:
        after = _versions(new)
        assert after["platform"] == base["platform"]
        latest = new.migrations.latest()
        for domain, version in latest.items():
            assert after.get(domain) == version, f"{domain} not migrated to {version}"
        assert not new.migrations.pending(new.db.engine)
        assert not new.migrations.verify(new.db.engine)
        rec = _recorded(new)
        for domain, version in latest.items():
            assert (domain, version) in rec, domain
        # data preserved
        assert new.security.get_user("analyst1") is not None
        assert new.secrets.get("nvd_api_key") == "secret-value-1"
        assert new.audit.verify_chain().ok
        assert set(after) >= old_domains
    finally:
        new.close()


def test_incremental_domain_upgrade_preserves_rows(tmp_path):
    """Simulate app version N (domain v1) -> N+1 (v1..v3): only v2, v3 run; rows survive."""
    def register_v1(p):
        p.migrations.register("deploytest", 1, sql(
            "CREATE TABLE IF NOT EXISTS deploytest_items (id INTEGER PRIMARY KEY, name VARCHAR(100) NOT NULL)"),
            "initial")

    p1 = Platform.for_testing(tmp_path, migrate=False)
    try:
        register_v1(p1)
        p1.migrate()
        with p1.db.engine.begin() as c:
            c.execute(sa.text("INSERT INTO deploytest_items (id, name) VALUES (1, 'alpha'), (2, 'beta')"))
        assert _versions(p1)["deploytest"] == 1
    finally:
        p1.close()

    p2 = Platform.for_testing(tmp_path, migrate=False)
    try:
        register_v1(p2)
        p2.migrations.register("deploytest", 2, add_column("deploytest_items", "score", "DOUBLE PRECISION",
                                                           sqlite="REAL"), "score column")
        p2.migrations.register("deploytest", 3, sql("UPDATE deploytest_items SET score = 1.5 WHERE score IS NULL"),
                               "backfill")
        applied = p2.migrate()
        assert ("deploytest", 2) in applied and ("deploytest", 3) in applied
        assert ("deploytest", 1) not in applied
        with p2.db.engine.connect() as c:
            rows = c.execute(sa.text("SELECT id, name, score FROM deploytest_items ORDER BY id")).all()
        assert [tuple(r) for r in rows] == [(1, "alpha", 1.5), (2, "beta", 1.5)]
        assert {("deploytest", 1), ("deploytest", 2), ("deploytest", 3)} <= _recorded(p2)
        assert p2.migrate() == []          # idempotent
    finally:
        p2.close()


def test_cli_migrate_status_on_upgraded_home(tmp_path, installed_venv):
    """The installed CLI migrates a home created by the platform-only (older) schema."""
    home = tmp_path / "home"
    old = Platform.for_testing(home, load_plugins=False)
    try:
        old.security.create_user("keepme", "Keep-Me-Password-1", ["viewer"])
        old.config.save()
    finally:
        old.close()
    env = clean_env(WCP_HOME=str(home))
    cli = installed_venv.script("webcheck-pro")
    run([cli, "migrate"], env=env, cwd=tmp_path)
    r = run([cli, "migrate", "--status"], env=env, cwd=tmp_path)
    assert "pending:" not in r.stdout and "WARNING" not in r.stdout
    r = run([cli, "user", "list"], env=env, cwd=tmp_path)
    assert "keepme" in r.stdout

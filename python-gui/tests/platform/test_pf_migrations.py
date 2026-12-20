import pytest
from sqlalchemy import Integer, String, Table, Column, MetaData, inspect, text

from webcheck_pro.platform.migrations import (MigrationChecksumError, MigrationError, MigrationRegistry,
                                              add_column, create_index, create_tables, sql)

md = MetaData()
widgets_v1 = Table("demo_widgets", md, Column("id", Integer, primary_key=True), Column("name", String(50)))


def test_platform_schema_applied(platform):
    v = platform.migrations.current_versions(platform.db.engine)
    assert v["platform"] == 1
    names = set(inspect(platform.db.engine).get_table_names())
    for t in ("jobs", "job_events", "schedules", "audit_log", "users", "roles", "api_tokens", "secrets",
              "cache_entries", "search_documents", "privacy_consents", "privacy_requests", "notifications"):
        assert t in names
    assert platform.migrate() == []          # idempotent


def test_upgrade_preserves_data_and_orders(platform):
    eng = platform.db.engine
    reg = MigrationRegistry()
    calls = []
    reg.register("demo", 1, [create_tables(widgets_v1), lambda ctx: calls.append(1)], "widgets")
    assert reg.migrate(eng) == [("demo", 1)]
    with eng.begin() as c:
        c.execute(text("INSERT INTO demo_widgets (id, name) VALUES (1, 'kept')"))
    # later release adds v2 and v3 (registered out of order on purpose)
    reg.register("demo", 3, sql("UPDATE demo_widgets SET colour = 'red' WHERE colour IS NULL"), "default colour")
    reg.register("demo", 2, [add_column("demo_widgets", "colour", "VARCHAR(20)"),
                             create_index("ix_demo_widgets_colour", "demo_widgets", ["colour"])], "colour")
    assert [m.version for m in reg.pending(eng)] == [2, 3]
    assert reg.migrate(eng) == [("demo", 2), ("demo", 3)]
    with eng.connect() as c:
        row = c.execute(text("SELECT name, colour FROM demo_widgets WHERE id = 1")).one()
    assert tuple(row) == ("kept", "red")
    assert reg.current_versions(eng)["demo"] == 3
    assert calls == [1]
    assert reg.migrate(eng) == []


def test_add_column_idempotent_on_fresh_install(platform):
    md2 = MetaData()
    t = Table("demo_fresh", md2, Column("id", Integer, primary_key=True), Column("extra", String(5)))
    reg = MigrationRegistry()
    reg.register("fresh", 1, [create_tables(t)])
    reg.register("fresh", 2, [add_column("demo_fresh", "extra", "VARCHAR(5)")])
    assert reg.migrate(platform.db.engine) == [("fresh", 1), ("fresh", 2)]


def test_checksum_mismatch_detected(platform):
    eng = platform.db.engine
    reg = MigrationRegistry()
    reg.register("chk", 1, sql("CREATE TABLE chk_a (id INTEGER PRIMARY KEY)"))
    reg.migrate(eng)
    changed = MigrationRegistry()
    changed.register("chk", 1, sql("CREATE TABLE chk_a (id INTEGER PRIMARY KEY, x INTEGER)"))
    assert changed.verify(eng)
    with pytest.raises(MigrationChecksumError):
        changed.migrate(eng)
    assert changed.migrate(eng, allow_checksum_mismatch=True) == []


def test_requires_across_domains(platform):
    eng = platform.db.engine
    reg = MigrationRegistry()
    order = []
    reg.register("aaa", 1, lambda ctx: order.append("aaa1"), requires=[("zzz", 1)])
    reg.register("zzz", 1, lambda ctx: order.append("zzz1"))
    reg.migrate(eng)
    assert order == ["zzz1", "aaa1"]
    bad = MigrationRegistry()
    bad.register("lonely", 1, lambda ctx: None, requires=[("ghost", 1)])
    with pytest.raises(MigrationError, match="unsatisfiable"):
        bad.migrate(eng)


def test_failed_migration_rolls_back(platform):
    eng = platform.db.engine
    reg = MigrationRegistry()

    def boom(ctx):
        ctx.execute("CREATE TABLE demo_half (id INTEGER PRIMARY KEY)")
        raise RuntimeError("nope")
    reg.register("half", 1, boom)
    with pytest.raises(MigrationError, match="nope"):
        reg.migrate(eng)
    assert reg.current_versions(eng)["half"] == 0
    assert "demo_half" not in inspect(eng).get_table_names()


def test_registration_rules():
    reg = MigrationRegistry()
    step = sql("SELECT 1")
    reg.register("d", 1, step)
    reg.register("d", 1, step)            # identical re-registration is fine
    with pytest.raises(MigrationError):
        reg.register("d", 1, sql("SELECT 2"))
    with pytest.raises(MigrationError):
        reg.register("d", 0, step)
    with pytest.raises(MigrationError):
        reg.register("bad domain!", 1, step)

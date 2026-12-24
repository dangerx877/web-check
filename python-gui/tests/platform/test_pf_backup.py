import shutil
import zipfile

import pytest

from webcheck_pro.platform.backup import BackupError

PW = "Correct-Horse-42"


def _seed(p):
    p.security.create_user("alice", PW, ["analyst"])
    p.secrets.set("connector.nvd.api_key", "KEY-XYZ")
    p.search.index("web", "home", title="Acme home page", body="renewable energy solutions")
    jid = p.jobs.enqueue("demo.kind", {"x": 1})
    p.audit.record("alice", "seed.done", "test", "1", {"n": 1})
    return jid


def _check(p):
    assert p.security.get_user("alice") is not None
    assert p.security.authenticate("alice", PW).has("crawl:run")
    assert p.secrets.get("connector.nvd.api_key") == "KEY-XYZ"
    assert [h.doc_id for h in p.search.search("renewable").items] == ["home"]
    assert p.audit.verify_chain().ok
    assert p.audit.query(action="seed.done")


def test_sqlite_file_backup_roundtrip_encrypted(sqlite_platform, tmp_path):
    p = sqlite_platform
    _seed(p)
    info = p.backup.create(tmp_path / "bk")
    assert info.encrypted and info.path.suffix == ".wcpbak" and info.method == "sqlite"
    assert b"KEY-XYZ" not in info.path.read_bytes() and b"SQLite format" not in info.path.read_bytes()
    assert p.backup.verify(info.path).ok
    p.security.delete_user("alice")
    p.search.delete("web", "home")
    res = p.backup.restore(info.path)
    assert res["method"] == "sqlite"
    _check(p)
    assert p.audit.query(action="backup.restore")


def test_unencrypted_and_tamper_detection(sqlite_platform, tmp_path):
    p = sqlite_platform
    _seed(p)
    plain = p.backup.create(tmp_path, encrypt=False, label="manual")
    assert plain.path.suffix == ".zip"
    with zipfile.ZipFile(plain.path) as zf:
        assert {"manifest.json", "database.sqlite", "config.toml"} <= set(zf.namelist()) or \
            {"manifest.json", "database.sqlite"} <= set(zf.namelist())
    assert p.backup.verify(plain.path).manifest["label"] == "manual"
    enc = p.backup.create(tmp_path)
    data = bytearray(enc.path.read_bytes())
    data[len(data) // 2] ^= 0xFF
    bad = tmp_path / "wcp-backup-tampered.wcpbak"
    bad.write_bytes(bytes(data))
    assert not p.backup.verify(bad).ok
    trunc = tmp_path / "wcp-backup-truncated.wcpbak"
    trunc.write_bytes(enc.path.read_bytes()[: -100])
    assert not p.backup.verify(trunc).ok
    with pytest.raises(BackupError):
        p.backup.restore(bad)


def test_passphrase_backup_with_key(sqlite_platform, tmp_path):
    p = sqlite_platform
    _seed(p)
    with pytest.raises(BackupError):
        p.backup.create(tmp_path, include_key=True)
    info = p.backup.create(tmp_path, passphrase="long backup passphrase", include_key=True)
    assert not p.backup.verify(info.path).ok                     # no passphrase given
    assert not p.backup.verify(info.path, passphrase="wrong").ok
    vr = p.backup.verify(info.path, passphrase="long backup passphrase")
    assert vr.ok and "master.key" in vr.manifest["files"]


def test_logical_backup_roundtrip(platform, tmp_path):
    p = platform
    jid = _seed(p)
    info = p.backup.create(tmp_path, method="logical")
    assert info.method == "logical"
    p.security.delete_user("alice")
    p.secrets.delete("connector.nvd.api_key")
    p.search.delete("web", "home")
    res = p.backup.restore(info.path)
    assert res["tables"]["users"] >= 1 and res["tables"]["audit_log"] >= 1
    _check(p)
    assert p.jobs.get(jid).payload == {"x": 1}
    new = p.jobs.enqueue("demo.kind")                 # sequences continue after restored ids
    assert new > jid
    p.audit.record("x", "after.restore")
    assert p.audit.verify_chain().ok


def test_cross_database_logical_restore(tmp_path):
    from pf_pg import PG_URL, drop_schema, pg_available
    if not pg_available():
        pytest.skip("PostgreSQL not reachable")
    from webcheck_pro.platform.services import Platform
    src = Platform.for_testing(tmp_path / "home")
    schema = "wcpt_x" + __import__("uuid").uuid4().hex[:10]
    try:
        _seed(src)
        info = src.backup.create(tmp_path / "bk", method="logical")
        dst = Platform.for_testing(tmp_path / "home", database_url=PG_URL, database_schema=schema)  # same key file
        try:
            dst.backup.restore(info.path)
            _check(dst)
        finally:
            dst.close()
    finally:
        src.close()
        drop_schema(schema)


@pytest.mark.skipif(shutil.which("pg_dump") is None or shutil.which("pg_restore") is None, reason="no pg tools")
def test_pg_dump_roundtrip(make_platform, backend, tmp_path):
    if backend[0] is None:
        pytest.skip("PostgreSQL only")
    p = make_platform()
    if not p.backup.pg_tools_match():
        # auto mode must then fall back to the portable logical export (and still round-trip)
        _seed(p)
        info = p.backup.create(tmp_path / "bk")
        assert info.method == "logical"
        with pytest.raises(BackupError, match="does not match"):
            p.backup.create(tmp_path / "bk2", method="pg_dump")
        p.security.delete_user("alice")
        p.backup.restore(info.path)
        _check(p)
        return
    _seed(p)
    info = p.backup.create(tmp_path / "bk")
    assert info.method == "pg_dump"
    p.security.delete_user("alice")
    p.backup.restore(info.path)
    _check(p)


def test_prune_and_scheduled_backup(sqlite_platform, tmp_path):
    p = sqlite_platform
    p.config.backups.dir = str(tmp_path / "auto")
    p.config.backups.keep = 2
    for _ in range(3):
        p.backup.create()
    assert len(p.backup.list()) == 3
    removed = p.backup.prune()
    assert len(removed) == 1 and len(p.backup.list()) == 2
    jid = p.jobs.enqueue("platform.backup")
    from webcheck_pro.platform.worker import Worker
    Worker(p).run_until_idle(30)
    job = p.jobs.get(jid)
    assert job.status == "succeeded", job.error
    assert len(p.backup.list()) == 2 and job.result["pruned"]


def test_pg_version_mismatch_falls_back_to_logical(make_platform, backend, tmp_path, monkeypatch):
    """A pg_dump newer than the server (e.g. 17 vs 16 on CI) must not be used automatically."""
    if backend[0] is None:
        pytest.skip("PostgreSQL only")
    p = make_platform()
    monkeypatch.setattr(type(p.backup), "pg_tool_major", lambda self, tool="pg_dump": 99)
    assert not p.backup.pg_tools_match()
    _seed(p)
    info = p.backup.create(tmp_path / "bk")
    assert info.method == "logical"
    with pytest.raises(BackupError, match="does not match"):
        p.backup.create(tmp_path / "bk2", method="pg_dump")
    p.security.delete_user("alice")
    p.backup.restore(info.path)
    _check(p)

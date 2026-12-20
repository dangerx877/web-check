import datetime as dt
import json

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Mapped, mapped_column

from webcheck_pro.platform.audit import AuditLog
from webcheck_pro.platform.cache import Cache
from webcheck_pro.platform.crypto import (CryptoError, DecryptionError, EncryptedJSON, EncryptedText, KeyManager,
                                          KeyRing, reencrypt_all)
from webcheck_pro.platform.db import Base
from webcheck_pro.platform.migrations import MigrationRegistry, create_tables


# ------------------------------------------------------------------- cache --
class Clock:
    def __init__(self):
        self.now = dt.datetime(2030, 1, 1, tzinfo=dt.timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, s):
        self.now += dt.timedelta(seconds=s)


def test_cache_ttl_types_and_stale(platform):
    clock = Clock()
    c = Cache(platform.db, max_bytes=10_000_000, clock=clock)
    c.set("ns", "bytes", b"\x00\x01", ttl=10)
    c.set("ns", "text", "héllo", ttl=10)
    c.set("ns", "json", {"a": [1, 2]}, ttl=None, meta={"etag": "x"})
    assert c.get("ns", "bytes") == b"\x00\x01" and c.get("ns", "text") == "héllo"
    assert c.get("ns", "json") == {"a": [1, 2]} and c.get("other", "json") is None
    clock.advance(11)
    assert c.get("ns", "text") is None
    e = c.get_entry("ns", "text", allow_stale=True)
    assert e.stale and e.value == "héllo"
    assert c.touch("ns", "text", 60) and c.get("ns", "text") == "héllo"
    assert c.get_entry("ns", "json").meta == {"etag": "x"}
    calls = []
    assert c.get_or_set("ns", "lazy", lambda: calls.append(1) or 5, ttl=100) == 5
    assert c.get_or_set("ns", "lazy", lambda: calls.append(1) or 6, ttl=100) == 5 and calls == [1]
    assert c.purge_expired() == 1           # "bytes"
    assert c.delete("ns", "lazy") and c.clear("ns") == 2


def test_cache_size_cap_lru(platform):
    clock = Clock()
    c = Cache(platform.db, max_bytes=38_000, clock=clock)
    for i in range(7):
        c.set("big", f"k{i}", b"x" * 5000, ttl=10_000)
        clock.advance(120)
    assert c.total_size() == 35_000
    c.get("big", "k0")                       # recently used -> survives eviction
    clock.advance(120)
    c.set("big", "k7", b"x" * 5000, ttl=10_000)   # 40 000 > 38 000 -> evict LRU down to 90 %
    assert c.total_size() <= 34_200
    assert c.get("big", "k0") is not None and c.get("big", "k7") is not None
    assert c.get("big", "k1") is None and c.get("big", "k2") is None
    c.set("big", "huge", b"y" * 20_000)      # > max/4 refused
    assert c.get("big", "huge") is None
    assert c.stats()["big"]["entries"] == 6


# ------------------------------------------------------------------ crypto --
def test_keyring_roundtrip_aad_and_wrong_key():
    ring = KeyRing.generate()
    tok = ring.encrypt_text("s3cret", b"ctx")
    assert tok.startswith("wcp1.") and "s3cret" not in tok
    assert ring.decrypt_text(tok, b"ctx") == "s3cret"
    with pytest.raises(DecryptionError):
        ring.decrypt_text(tok, b"other")
    with pytest.raises(DecryptionError):
        KeyRing.generate().decrypt_text(tok, b"ctx")
    tampered = tok[:-3] + ("A" if tok[-3] != "A" else "B") + tok[-2:]
    with pytest.raises(DecryptionError):
        ring.decrypt_text(tampered, b"ctx")
    with pytest.raises(DecryptionError):
        ring.decrypt("garbage")


def test_key_manager_persist_rotate_passphrase(tmp_path):
    km = KeyManager(tmp_path / "master.key", passphrase="", scrypt_n=2 ** 10)
    tok = km.ring.encrypt_text("v1")
    old_kid = km.ring.active
    new_kid = km.rotate()
    assert new_kid != old_kid
    km2 = KeyManager(tmp_path / "master.key", passphrase="", scrypt_n=2 ** 10)
    assert km2.ring.active == new_kid and km2.ring.decrypt_text(tok) == "v1"
    km2.change_passphrase("correct horse")
    raw = (tmp_path / "master.key").read_text()
    assert '"protected": true' in raw and km2.ring.to_json()["keys"][new_kid] not in raw
    with pytest.raises(CryptoError, match="passphrase"):
        KeyManager(tmp_path / "master.key", passphrase="").ring
    with pytest.raises(CryptoError, match="wrong"):
        KeyManager(tmp_path / "master.key", passphrase="nope", scrypt_n=2 ** 10).ring
    km3 = KeyManager(tmp_path / "master.key", passphrase="correct horse")
    assert km3.ring.decrypt_text(tok) == "v1"
    with pytest.raises(CryptoError):
        km3.retire(km3.ring.active)
    km3.retire(old_kid)
    with pytest.raises(DecryptionError, match="unknown key"):
        km3.ring.decrypt_text(tok)


class _Vault(Base):
    __tablename__ = "test_vault"
    id: Mapped[int] = mapped_column(primary_key=True)
    secret: Mapped[str | None] = mapped_column(EncryptedText("vault"), nullable=True)
    blob: Mapped[dict | None] = mapped_column(EncryptedJSON("vault-json"), nullable=True)


def test_encrypted_columns_and_rotation(platform):
    reg = MigrationRegistry()
    reg.register("testvault", 1, [create_tables(_Vault)])
    reg.migrate(platform.db.engine)
    with platform.db.session_scope() as s:
        s.add(_Vault(id=1, secret="api-key-123", blob={"user": "x", "n": 2}))
        s.add(_Vault(id=2, secret=None))
    with platform.db.connect() as c:
        raw = c.execute(text("SELECT secret, blob FROM test_vault WHERE id = 1")).one()
    assert "api-key-123" not in raw[0] and raw[0].startswith("wcp1.") and "user" not in raw[1]
    old = platform.keys.ring.active
    platform.keys.rotate()
    assert reencrypt_all(platform.db) >= 2      # vault secret + blob (+ any platform secrets)
    with platform.db.connect() as c:
        raw2 = c.execute(text("SELECT secret FROM test_vault WHERE id = 1")).scalar_one()
    assert raw2.split(".")[1] == platform.keys.ring.active != old
    with platform.db.session_scope(readonly=True) as s:
        v = s.get(_Vault, 1)
        assert v.secret == "api-key-123" and v.blob == {"user": "x", "n": 2}
    assert reencrypt_all(platform.db) == 0
    platform.keys.retire(old)
    with platform.db.session_scope(readonly=True) as s:
        assert s.get(_Vault, 1).secret == "api-key-123"


def test_secret_store(platform, monkeypatch):
    st = platform.secrets
    st.set("connector.nvd.api_key", "KEY-1", description="NVD", actor="alice")
    assert st.get("connector.nvd.api_key") == "KEY-1" and st.has("connector.nvd.api_key")
    st.set("connector.nvd.api_key", "KEY-2", actor="alice")
    assert st.get("connector.nvd.api_key") == "KEY-2"
    names = st.list_names()
    assert "connector.nvd.api_key" in names
    assert "KEY-2" not in repr(st.list())
    monkeypatch.setenv("WCP_SECRET_CONNECTOR_NVD_API_KEY", "FROM-ENV")
    assert st.get("connector.nvd.api_key") == "FROM-ENV"
    monkeypatch.delenv("WCP_SECRET_CONNECTOR_NVD_API_KEY")
    assert st.delete("connector.nvd.api_key", actor="alice") and not st.delete("connector.nvd.api_key")
    assert st.get("connector.nvd.api_key") is None
    with pytest.raises(ValueError):
        st.set("bad name!", "x")
    with pytest.raises(ValueError):
        st.set("ok", "")
    acts = [e.action for e in platform.audit.query(target_type="secret")]
    assert acts.count("secret.create") == 1 and "secret.update" in acts and "secret.delete" in acts
    assert all("KEY" not in e.details_json for e in platform.audit.query(target_type="secret"))


# ------------------------------------------------------------------- audit --
def test_audit_chain_and_tamper_detection(platform, tmp_path):
    a = platform.audit
    base = a.count()
    for i in range(5):
        a.record("alice", "thing.do", "thing", i, {"i": i, "password": "hunter2", "nested": {"api_key": "k"}})
    e = a.query(action="thing.do", limit=1)[0]
    assert "hunter2" not in e.details_json and e.details["password"] == "[redacted]"
    assert e.details["nested"]["api_key"] == "[redacted]"
    res = a.verify_chain()
    assert res.ok and res.checked == base + 5
    head = a.head()
    exported = tmp_path / "audit.jsonl"
    assert a.export(exported) == base + 5
    assert AuditLog.verify_export(exported).ok
    a.export(tmp_path / "audit.csv", "csv")
    assert (tmp_path / "audit.csv").read_text(encoding="utf-8").startswith("id,ts,actor")
    # append-only is enforced by the database
    with pytest.raises(Exception):
        with platform.db.connect() as c:
            c.execute(text("UPDATE audit_log SET actor = 'mallory' WHERE id = :i"), {"i": head[0]})
    with pytest.raises(Exception):
        with platform.db.connect() as c:
            c.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": head[0]})
    # an attacker with DDL rights drops the trigger and edits an entry -> detected
    from webcheck_pro.platform.audit import DROP_IMMUTABILITY_SQL
    with platform.db.connect() as c:
        for stmt in DROP_IMMUTABILITY_SQL[platform.db.dialect_name]:
            c.exec_driver_sql(stmt)
        c.execute(text("UPDATE audit_log SET details_json = '{}' WHERE id = :i"), {"i": head[0] - 2})
    bad = a.verify_chain()
    assert not bad.ok and bad.first_bad_id == head[0] - 2 and "modified" in " ".join(bad.problems)
    lines = exported.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["actor"] = "mallory"
    lines[1] = json.dumps(rec)
    exported.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not AuditLog.verify_export(exported).ok


def test_audit_deletion_and_truncation_detected(platform):
    a = platform.audit
    for i in range(4):
        a.record("bob", "x.y", "t", i)
    head = a.head()
    from webcheck_pro.platform.audit import DROP_IMMUTABILITY_SQL
    with platform.db.connect() as c:
        for stmt in DROP_IMMUTABILITY_SQL[platform.db.dialect_name]:
            c.exec_driver_sql(stmt)
        c.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": head[0]})
    assert a.verify_chain().ok                                 # truncation of the tail ...
    assert not a.verify_chain(expected_head=head).ok           # ... is caught with a stored head
    with platform.db.connect() as c:
        c.execute(text("DELETE FROM audit_log WHERE id = :i"), {"i": head[0] - 2})
    r = a.verify_chain()
    assert not r.ok and any("gap" in p for p in r.problems)


def test_audit_record_in_caller_transaction(platform):
    with pytest.raises(RuntimeError):
        with platform.db.session_scope() as s:
            platform.audit.record("carol", "atomic.test", session=s)
            raise RuntimeError("rollback")
    assert platform.audit.query(action="atomic.test") == []
    assert platform.audit.verify_chain().ok

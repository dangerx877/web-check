"""Tests for the platform-services deep dive (docs/improvements/18-platform.md).

Job queue (dedupe race, lost-lock detection, stale backoff, release, graceful drain), cron DST, audit
anchors and incremental verification, scrypt bounds/KDF upgrade, key retirement safety, backup
snapshot consistency / header bounds / erasure replay / age retention, privacy pseudonyms and partial
re-runs, RBAC validation and matrix consistency, database settings.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import re
import struct
import threading
import time
import zipfile
from pathlib import Path

import pytest
from sqlalchemy import String, delete, select, text, update
from sqlalchemy.orm import Mapped, mapped_column

from webcheck_pro.platform.db import Base, Database, utcnow
from webcheck_pro.platform.jobs import Job
from webcheck_pro.platform.migrations import MigrationRegistry, create_tables

UTC = dt.UTC


# =================================================================== jobs ==
def _events(p, jid):
    return [e.message for e in p.jobs.events_since(jid)]


def test_dedupe_key_is_race_free(platform):
    q = platform.jobs
    ids: list[int] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(8)

    def producer():
        try:
            barrier.wait()
            ids.append(q.enqueue("demo.dedupe", {"n": 1}, dedupe_key="same-key"))
        except BaseException as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=producer) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert not errors and len(ids) == 8
    assert len(set(ids)) == 1
    assert len(q.list(kind="demo.dedupe")) == 1


def _make_stale(p, jid):
    with p.db.session_scope() as s:
        s.execute(update(Job).where(Job.id == jid).values(heartbeat=utcnow() - dt.timedelta(minutes=10)))


def _make_runnable(p, jid):
    with p.db.session_scope() as s:
        s.execute(update(Job).where(Job.id == jid).values(run_after=utcnow() - dt.timedelta(seconds=1)))


def test_heartbeat_reports_lost_and_cancelled_jobs(platform):
    q = platform.jobs
    jid = q.enqueue("demo.hb", max_attempts=3)
    job1 = q.claim("w1", ["demo.hb"])
    assert q.heartbeat("w1", [jid]) == []
    _make_stale(platform, jid)
    assert q.recover_stale(60) == 1
    _make_runnable(platform, jid)
    job2 = q.claim("w2", ["demo.hb"])
    assert job2.id == jid
    assert q.heartbeat("w1", [jid]) == [jid]            # w1 lost the lock: it must stop
    assert q.heartbeat("w2", [jid]) == []
    # the stale worker's late writes neither change the job nor add misleading events
    before = len(_events(platform, jid))
    assert q.fail(job1, "late failure") == "lost"
    q.mark_cancelled(job1)
    q.set_progress(jid, 0.5, "late progress", token=job1.claim_token)
    assert len(_events(platform, jid)) == before
    assert q.get(jid).status == "running" and q.get(jid).locked_by == "w2"
    q.cancel(jid)
    assert q.heartbeat("w2", [jid]) == [jid]            # cancellation requested
    assert q.heartbeat("w2", [999999]) == [999999]      # job deleted


def test_stale_recovery_backs_off_and_logs_only_real_recoveries(platform):
    q = platform.jobs
    q.backoff_base = 30.0
    jid = q.enqueue("demo.poison", max_attempts=3)
    q.claim("dead", ["demo.poison"])
    _make_stale(platform, jid)
    assert q.recover_stale(60) == 1
    job = q.get(jid)
    assert job.status == "queued" and job.run_after >= utcnow() + dt.timedelta(seconds=25)
    assert "stopped responding" in job.error
    assert q.claim("w", ["demo.poison"]) is None        # not immediately re-run by every worker
    n_events = len(_events(platform, jid))
    assert q.recover_stale(60) == 0 and len(_events(platform, jid)) == n_events


def test_release_returns_job_without_consuming_attempt(platform):
    q = platform.jobs
    jid = q.enqueue("demo.rel", max_attempts=2)
    job = q.claim("w", ["demo.rel"])
    assert q.get(jid).attempts == 1
    assert q.release(job) is True
    j = q.get(jid)
    assert j.status == "queued" and j.attempts == 0 and j.locked_by is None
    assert q.release(job) is False                      # token no longer valid


def test_purge_with_absolute_cutoff(platform):
    q = platform.jobs
    q.handler("demo.ok")(lambda ctx, p: 1)
    jid = q.enqueue("demo.ok")
    from webcheck_pro.platform.worker import Worker
    Worker(platform, concurrency=1).run_until_idle(10)
    assert q.get(jid).status == "succeeded"
    assert q.purge(before=utcnow() - dt.timedelta(days=1)) == 0
    assert q.purge(before=utcnow() + dt.timedelta(seconds=1)) == 1
    with pytest.raises(ValueError):
        q.purge()


def test_graceful_stop_keeps_heartbeating_while_draining(platform):
    from webcheck_pro.platform.worker import Worker
    q = platform.jobs
    started, stopping = threading.Event(), threading.Event()
    seen: dict[str, dt.datetime] = {}

    @q.handler("demo.long")
    def long_job(ctx, payload):
        started.set()
        stopping.wait(10)
        seen["stop_called"] = utcnow()
        time.sleep(0.6)                                  # drain lasts several heartbeat intervals
        seen["heartbeat"] = q.get(ctx.job_id).heartbeat
        return "done"
    jid = q.enqueue("demo.long")
    w = Worker(platform, concurrency=1, heartbeat_interval=0.05, poll_interval=0.02, stale_after=0.3).start()
    assert started.wait(10)
    stopping.set()
    w.stop(wait=True)
    assert q.get(jid).status == "succeeded"
    assert seen["heartbeat"] > seen["stop_called"]       # heartbeats continued during the drain


# =========================================================== cron and DST ==
def _tz(name):
    from webcheck_pro.platform.scheduler import CronError, get_timezone
    try:
        return get_timezone(name)
    except CronError:
        pytest.skip(f"time zone {name} unavailable (install tzdata)")


def _fires(expr, start, n, tz):
    from webcheck_pro.platform.scheduler import CronExpr
    c, t, out = CronExpr.parse(expr), start, []
    for _ in range(n):
        t = c.next_after(t, tz)
        out.append(t.astimezone(tz).strftime("%H:%M%z"))
    return out


def test_cron_fall_back_frequent_jobs_run_in_repeated_hour():
    ny = _tz("America/New_York")      # 2026-11-01 02:00 EDT -> 01:00 EST
    start = dt.datetime(2026, 11, 1, 4, 0, tzinfo=UTC)
    assert _fires("*/30 * * * *", start, 7, ny) == [
        "00:30-0400", "01:00-0400", "01:30-0400", "01:00-0500", "01:30-0500", "02:00-0500", "02:30-0500"]
    assert _fires("0 * * * *", start, 3, ny) == ["01:00-0400", "01:00-0500", "02:00-0500"]


def test_cron_fall_back_fixed_time_fires_once():
    ny = _tz("America/New_York")
    out = _fires("30 1 * * *", dt.datetime(2026, 10, 31, 12, tzinfo=UTC), 3, ny)
    assert out == ["01:30-0400", "01:30-0500", "01:30-0500"]          # one per day, no double run


def test_cron_spring_forward_and_half_hour_dst():
    ny = _tz("America/New_York")      # 2026-03-08 02:00 EST -> 03:00 EDT
    assert _fires("30 2 * * *", dt.datetime(2026, 3, 7, 12, tzinfo=UTC), 2, ny) == ["03:30-0400", "02:30-0400"]
    assert _fires("*/30 * * * *", dt.datetime(2026, 3, 8, 6, 0, tzinfo=UTC), 3, ny) == [
        "01:30-0500", "03:00-0400", "03:30-0400"]
    lh = _tz("Australia/Lord_Howe")   # 30-minute DST shift, 2026-04-05 02:00 -> 01:30
    assert _fires("*/15 * * * *", dt.datetime(2026, 4, 4, 14, 0, tzinfo=UTC), 6, lh) == [
        "01:15+1100", "01:30+1100", "01:45+1100", "01:30+1030", "01:45+1030", "02:00+1030"]


def test_cron_fire_times_strictly_increase_across_a_year():
    from webcheck_pro.platform.scheduler import CronExpr
    berlin = _tz("Europe/Berlin")
    c = CronExpr.parse("*/20 * * * *")
    t = dt.datetime(2026, 1, 1, tzinfo=UTC)
    seen = set()
    for _ in range(3 * 24 * 400):
        n = c.next_after(t, berlin)
        assert n > t and n not in seen and (n - t) <= dt.timedelta(minutes=20)
        seen.add(n)
        t = n


# ================================================================== audit ==
def _tamper_rewrite_chain(p):
    """An attacker with DB write access drops the triggers and recomputes every hash."""
    from webcheck_pro.platform.audit import (
        DROP_IMMUTABILITY_SQL,
        GENESIS_HASH,
        IMMUTABILITY_SQL,
        AuditEntry,
        compute_hash,
    )
    d = p.db.dialect_name
    with p.db.connect() as c:
        for st in DROP_IMMUTABILITY_SQL[d]:
            c.exec_driver_sql(st)
        rows = c.execute(select(AuditEntry.__table__).order_by(AuditEntry.id)).all()
        prev = GENESIS_HASH
        for r in rows:
            actor = "mallory" if r.id == 2 else r.actor
            h = compute_hash(r.id, r.ts, actor, r.action, r.target_type, r.target_id, r.details_json, prev)
            c.execute(update(AuditEntry.__table__).where(AuditEntry.id == r.id)
                      .values(actor=actor, prev_hash=prev, entry_hash=h))
            prev = h
        for st in IMMUTABILITY_SQL[d]:
            c.exec_driver_sql(st)


def test_audit_anchor_detects_wholesale_rewrite(platform):
    a = platform.audit
    for i in range(5):
        a.record("alice", "demo.act", "t", str(i), {"i": i})
    rec = a.anchor()
    assert rec and a.verify_anchors().ok and a.verify_anchors().last == (rec["id"], rec["hash"])
    _tamper_rewrite_chain(platform)
    assert a.verify_chain().ok                          # the bare chain cannot notice ...
    av = a.verify_anchors()
    assert not av.ok and "history rewritten" in av.problems[0]   # ... the keyed anchor does


def test_audit_anchor_file_tampering_and_incremental_verify(platform):
    a = platform.audit
    for i in range(3):
        a.record("bob", "demo.act", "t", str(i))
    rec = a.anchor()
    for i in range(4):
        a.record("bob", "demo.more", "t", str(i))
    v = a.verify_chain(since=(rec["id"], rec["hash"]))
    assert v.ok and v.checked == 4 and v.head_id == rec["id"] + 4
    assert not a.verify_chain(since=(rec["id"], "0" * 64)).ok
    lines = a.anchor_file.read_text(encoding="utf-8").splitlines()
    forged = json.loads(lines[0])
    forged["id"] = forged["id"] + 2
    a.anchor_file.write_text(json.dumps(forged) + "\n", encoding="utf-8")
    av = a.verify_anchors()
    assert not av.ok and "MAC invalid" in av.problems[0]


def test_audit_checkpoint_job_refuses_to_anchor_tampered_chain(platform):
    from webcheck_pro.platform.jobs import PermanentJobError
    platform.audit.record("alice", "demo.act")
    r = platform.audit_checkpoint()
    assert r["anchor"] and platform.audit.read_anchors()
    assert platform.scheduler.get("platform.audit-anchor") is not None
    platform.audit.record("alice", "demo.act2")
    _tamper_rewrite_chain(platform)
    n = len(platform.audit.read_anchors())
    with pytest.raises(PermanentJobError):
        platform.audit_checkpoint()
    assert len(platform.audit.read_anchors()) == n       # no new anchor over a tampered chain
    assert platform.audit.query(action="audit.verify_failed")


def test_audit_problem_list_is_bounded(sqlite_platform):
    from webcheck_pro.platform import audit as audit_mod
    p = sqlite_platform
    for i in range(30):
        p.audit.record("x", "demo.bulk", "t", str(i))
    with p.db.connect() as c:
        for st in audit_mod.DROP_IMMUTABILITY_SQL["sqlite"]:
            c.exec_driver_sql(st)
        c.execute(update(audit_mod.AuditEntry.__table__).values(actor="evil"))
    old = audit_mod.MAX_PROBLEMS
    audit_mod.MAX_PROBLEMS = 5
    try:
        v = p.audit.verify_chain()
    finally:
        audit_mod.MAX_PROBLEMS = old
    assert not v.ok and len(v.problems) == 6 and "further problems" in v.problems[-1]


# ================================================================= crypto ==
def test_scrypt_parameter_bounds():
    from webcheck_pro.platform.crypto import CryptoError, check_scrypt_n, derive_key
    assert check_scrypt_n(2 ** 17) == 2 ** 17
    for bad in (2 ** 30, 2 ** 9, 3000, "x", None):
        with pytest.raises(CryptoError):
            check_scrypt_n(bad)
    with pytest.raises(CryptoError):
        derive_key("pw", b"short", 2 ** 10)


def test_default_scrypt_cost_meets_owasp():
    from webcheck_pro.platform.config import Config
    from webcheck_pro.platform.crypto import DEFAULT_SCRYPT_N
    assert DEFAULT_SCRYPT_N >= 2 ** 17 and Config().security.scrypt_n >= 2 ** 17
    from webcheck_pro.platform.config import ConfigError
    cfg = Config()
    cfg.security.scrypt_n = 2 ** 25
    with pytest.raises(ConfigError, match="scrypt_n"):
        cfg.validate()


def test_key_file_with_hostile_cost_is_rejected(tmp_path):
    from webcheck_pro.platform.crypto import CryptoError, KeyManager
    kf = tmp_path / "master.key"
    assert KeyManager(kf, passphrase="pw-1", scrypt_n=2 ** 10).ring.keys
    doc = json.loads(kf.read_text())
    doc["n"] = 2 ** 40
    kf.write_text(json.dumps(doc))
    t = time.perf_counter()
    with pytest.raises(CryptoError):
        _ = KeyManager(kf, passphrase="pw-1", scrypt_n=2 ** 10).ring
    assert time.perf_counter() - t < 2


def test_key_file_kdf_is_upgraded_on_unlock(tmp_path):
    from webcheck_pro.platform.crypto import KeyManager
    kf = tmp_path / "master.key"
    ring = KeyManager(kf, passphrase="pw-1", scrypt_n=2 ** 10).ring
    assert json.loads(kf.read_text())["n"] == 2 ** 10
    ring2 = KeyManager(kf, passphrase="pw-1", scrypt_n=2 ** 11).ring
    assert ring2.keys == ring.keys and json.loads(kf.read_text())["n"] == 2 ** 11
    assert KeyManager(kf, passphrase="pw-1", scrypt_n=2 ** 10).ring.keys == ring.keys   # never downgraded
    assert json.loads(kf.read_text())["n"] == 2 ** 11


def test_retire_refuses_key_still_in_use(platform):
    from webcheck_pro.platform.crypto import CryptoError, keys_in_use, reencrypt_all
    km = platform.keys
    platform.secrets.set("connector.x.api_key", "VALUE-1")
    old = km.ring.active
    km.rotate()
    assert keys_in_use(platform.db, km.ring).get(old) == 1
    with pytest.raises(CryptoError, match="reencrypt_all"):
        km.retire(old, platform.db)
    assert reencrypt_all(platform.db, km.ring) >= 1
    km.retire(old, platform.db)
    assert old not in km.ring.keys and platform.secrets.get("connector.x.api_key") == "VALUE-1"


# ================================================================= backup ==
def test_passphrase_backup_header_cost_is_bounded(sqlite_platform, tmp_path):
    from webcheck_pro.platform.backup import MAGIC, BackupError
    p = sqlite_platform
    header = json.dumps({"mode": "passphrase", "salt": base64.b64encode(b"s" * 16).decode(), "n": 2 ** 40,
                         "nonce_prefix": base64.b64encode(b"\0" * 8).decode(), "chunk": 1 << 20},
                        sort_keys=True).encode()
    f = tmp_path / "wcp-backup-20260101T000000-abcdef.wcpbak"
    f.write_bytes(MAGIC + struct.pack(">I", len(header)) + header + struct.pack(">I", 16) + b"\0" * 16)
    t = time.perf_counter()
    vr = p.backup.verify(f, passphrase="whatever")
    assert not vr.ok and "corrupt backup header" in vr.problems[0]
    assert time.perf_counter() - t < 2
    with pytest.raises(BackupError):
        p.backup.restore(f, passphrase="whatever")


def test_verify_rejects_size_mismatch(sqlite_platform, tmp_path):
    p = sqlite_platform
    info = p.backup.create(tmp_path / "bk", encrypt=False)
    with zipfile.ZipFile(info.path) as zf:
        manifest = json.loads(zf.read("manifest.json"))
        members = {n: zf.read(n) for n in zf.namelist() if n != "manifest.json"}
    manifest["files"]["database.sqlite"]["size"] += 1
    bad = tmp_path / "bk" / "wcp-backup-20200101T000000-bad000.zip"
    with zipfile.ZipFile(bad, "w") as zf:
        zf.writestr("manifest.json", json.dumps(manifest))
        for n, data in members.items():
            zf.writestr(n, data)
    vr = p.backup.verify(bad)
    assert not vr.ok and "differs from manifest" in vr.problems[0]


class _Writer:
    """Text sink that, on the first data row, commits a write through another connection."""

    def __init__(self, on_first_row):
        self.lines: list[str] = []
        self._hook = on_first_row

    def write(self, s: str) -> int:
        if self._hook and s.startswith('{"t":'):
            hook, self._hook = self._hook, None
            hook()
        self.lines.append(s)
        return len(s)


def test_logical_export_reads_one_consistent_snapshot(platform):
    from webcheck_pro.platform.backup import export_logical
    platform.audit.record("alice", "before.export")

    def concurrent_write():
        platform.audit.record("alice", "during.export")        # separate connection + commit
    out = _Writer(concurrent_write)
    export_logical(platform.db.engine, out)
    dump = "".join(out.lines)
    assert "before.export" in dump and "during.export" not in dump
    assert platform.audit.query(action="during.export")       # the write itself succeeded (not blocked)


class _Person(Base):
    __tablename__ = "test_pfimp_people"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(100))


@pytest.mark.parametrize("method", ["sqlite", "logical"])
def test_restore_reapplies_later_erasures(sqlite_platform, tmp_path, method):
    p = sqlite_platform
    reg = MigrationRegistry()
    reg.register("testpfimp", 1, [create_tables(_Person)])
    reg.migrate(p.db.engine)
    with p.db.session_scope() as s:
        s.add_all([_Person(id=1, name="John Example"), _Person(id=2, name="Acme Ltd")])
    p.privacy.register_erasure_handler(
        "test_pfimp_people",
        lambda session, req: session.execute(delete(_Person).where(_Person.name == req.subject)).rowcount)
    info = p.backup.create(tmp_path / "bk", method=method)
    rid = p.privacy.submit_request("erasure", "John Example", requested_by="dpo")
    assert p.privacy.execute_request(rid, actor="dpo").status == "completed"
    res = p.backup.restore(info.path)
    assert len(res["erasures_reapplied"]) == 1
    with p.db.session_scope(readonly=True) as s:
        assert [x.name for x in s.execute(select(_Person)).scalars()] == ["Acme Ltd"]
    again = p.backup.restore(info.path)          # the replay itself is idempotent
    assert len(again["erasures_reapplied"]) == 1
    with p.db.session_scope(readonly=True) as s:
        assert [x.name for x in s.execute(select(_Person)).scalars()] == ["Acme Ltd"]


def test_restore_archives_anchor_file(sqlite_platform, tmp_path):
    p = sqlite_platform
    info = p.backup.create(tmp_path / "bk")
    p.audit.record("alice", "after.backup")
    p.audit.anchor()
    res = p.backup.restore(info.path)
    assert res["anchors_archived"] and Path(res["anchors_archived"]).is_file()
    assert p.audit.verify_anchors().ok and p.audit.read_anchors() == []


def test_backup_age_retention_keeps_newest(sqlite_platform, tmp_path):
    p = sqlite_platform
    d = tmp_path / "bk"
    d.mkdir()
    names = ["wcp-backup-20240101T000000-aaaaaa.zip", "wcp-backup-20250101T000000-bbbbbb.wcpbak",
             "wcp-backup-20260101T000000-cccccc.zip", "unrelated.zip"]
    for n in names:
        (d / n).write_bytes(b"x")
    removed = p.backup.prune_older_than(dt.datetime(2025, 6, 1, tzinfo=UTC), directory=d)
    assert sorted(f.name for f in removed) == names[:2]
    assert sorted(f.name for f in d.iterdir()) == sorted(names[2:])
    # nothing newer than the cutoff: the newest archive survives anyway
    assert p.backup.prune_older_than(dt.datetime(2030, 1, 1, tzinfo=UTC), directory=d) == []
    assert "backups" in p.privacy.retention_types()


def test_scheduled_backup_job_verifies_archive(sqlite_platform):
    from webcheck_pro.platform.worker import Worker
    p = sqlite_platform
    jid = p.jobs.enqueue("platform.backup")
    Worker(p, concurrency=1).run_until_idle(60)
    job = p.jobs.get(jid)
    assert job.status == "succeeded" and job.result["verified"] is True


# ================================================================ privacy ==
def test_audit_log_never_stores_subject_identifiers(platform):
    pv = platform.privacy
    pv.record_consent("Jane Q. Example", "newsletter", source="web")
    pv.revoke_consent("Jane Q. Example", "newsletter")
    rid = pv.submit_request("erasure", "Jane Q. Example", requested_by="dpo")
    pv.register_erasure_handler("noop", lambda s, r: 0)
    pv.execute_request(rid, actor="dpo")
    dump = "".join(e.details_json + e.target_id for e in platform.audit.iter_all())
    assert "Jane" not in dump
    ref = pv.subject_ref("Jane Q. Example")
    assert ref in dump and ref == pv.subject_ref("  jane q.  EXAMPLE ") and ref != pv.subject_ref("Jane R. Example")
    assert re.fullmatch(r"subj:[0-9a-f]{24}", ref)


def test_partial_request_can_be_rerun_and_missing_handlers_are_not_completed(platform):
    pv = platform.privacy
    rid = pv.submit_request("erasure", "Org Contact")
    assert pv.execute_request(rid).status == "partial"            # nothing registered: not "completed"
    calls = {"n": 0}

    def flaky(session, req):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("temporarily unavailable")
        return 2
    pv.register_erasure_handler("flaky", flaky)
    assert pv.execute_request(rid).status == "partial"
    r = pv.execute_request(rid)
    assert r.status == "completed" and r.result["flaky"] == {"affected": 2}
    with pytest.raises(ValueError):
        pv.execute_request(rid)


def test_detect_sensitive_scales_linearly():
    from webcheck_pro.platform.privacy import detect_sensitive

    def run(reps):
        txt = "a@b.co 4111 1111 1111 1111 +1 415 555 0100 " * reps
        t = time.perf_counter()
        n = len(detect_sensitive(txt))
        return n, time.perf_counter() - t
    n1, t1 = run(5000)
    n2, t2 = run(40000)
    assert n1 == 15000 and n2 == 120000
    assert t2 < max(0.5, t1) * 8 * 3        # 8x input: well below the 64x of quadratic growth


# =================================================================== rbac ==
def test_create_role_validates_permissions_and_name(platform):
    sec = platform.security
    with pytest.raises(ValueError, match="unknown permissions"):
        sec.create_role("ops", ["data:raed"])
    with pytest.raises(ValueError, match="unknown permissions"):
        sec.create_role("ops", ["nosuchdomain:*"])
    with pytest.raises(ValueError, match="role names"):
        sec.create_role("Bad Name!", ["data:read"])
    sec.create_role("ops", ["data:*", "jobs:manage"])
    m = sec.permission_matrix()
    assert m["ops"]["data:export"] and not m["ops"]["users:manage"]
    assert all(m["admin"].values()) and not any(v for k, v in m["viewer"].items() if not k.endswith(":read"))


def test_builtin_roles_and_code_reference_only_known_permissions(tmp_path):
    """Every permission granted to a built-in role or checked anywhere in the code base exists."""
    from webcheck_pro.platform.services import Platform
    p = Platform.for_testing(tmp_path / "rbac", load_plugins=True)
    try:
        sec = p.security
        for role, (_, perms) in sec.role_defaults.items():
            unknown = [x for x in perms if not sec.is_known_permission(x)]
            assert not unknown, f"role {role} grants unknown {unknown}"
        root = Path(__file__).resolve().parents[2] / "webcheck_pro"
        rx = re.compile(r"""(?:require|\.has|_require\([^,]+,)\s*\(?\s*["']([a-z0-9_.-]+:[a-z0-9_.*-]+)["']""")
        used = set()
        for f in root.rglob("*.py"):
            used.update(rx.findall(f.read_text(encoding="utf-8", errors="replace")))
        assert {"data:read", "vuln:manage", "metrics:read"} <= used
        unknown = sorted(u for u in used if not sec.is_known_permission(u))
        assert not unknown, f"permissions checked in code but never registered: {unknown}"
    finally:
        p.close()


def test_last_admin_protection_under_concurrency(platform):
    sec = platform.security
    pw = "Correct-Horse-42"
    sec.create_user("adm1", pw, ["admin"])
    sec.create_user("adm2", pw, ["admin"])
    results: list[str] = []
    barrier = threading.Barrier(2)

    def demote(u):
        barrier.wait()
        try:
            sec.set_roles(u, ["viewer"])
            results.append("ok")
        except ValueError:
            results.append("refused")
    ts = [threading.Thread(target=demote, args=(u,)) for u in ("adm1", "adm2")]
    for t in ts:
        t.start()
    for t in ts:
        t.join(30)
    assert sorted(results) == ["ok", "refused"]
    assert sum("admin" in roles for _, roles in sec.list_users()) == 1


# =============================================================== database ==
def test_sqlite_pragmas(sqlite_platform):
    with sqlite_platform.db.connect(readonly=True) as c:
        assert c.exec_driver_sql("PRAGMA journal_mode").scalar().lower() == "wal"
        assert c.exec_driver_sql("PRAGMA busy_timeout").scalar() == 30000
        assert c.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
        assert c.exec_driver_sql("PRAGMA journal_size_limit").scalar() == 64 * 1024 * 1024


def test_postgres_schema_name_is_validated():
    with pytest.raises(ValueError, match="schema"):
        Database("postgresql+psycopg://u:p@127.0.0.1:1/db", schema='x"; DROP TABLE users; --')


def test_postgres_pool_settings(platform):
    db = platform.db
    if not db.is_postgres:
        pytest.skip("PostgreSQL only")
    assert db.engine.pool._recycle == 1800 and db.engine.pool._pre_ping
    with db.connect(readonly=True) as c:
        assert c.execute(text("SELECT current_setting('application_name')")).scalar() == "webcheck-pro"


# ========================================================= authentication ==
def test_locked_account_is_not_revealed_by_wrong_password(platform):
    from webcheck_pro.platform.security import AuthenticationError
    sec = platform.security
    pw = "Correct-Horse-42"
    sec.create_user("lockme", pw, ["viewer"])
    for _ in range(sec.settings.max_failed_logins):
        with pytest.raises(AuthenticationError):
            sec.authenticate("lockme", "wrong-password-1")
    with pytest.raises(AuthenticationError) as wrong:
        sec.authenticate("lockme", "wrong-password-2")
    with pytest.raises(AuthenticationError) as nouser:
        sec.authenticate("no-such-user", "wrong-password-2")
    assert wrong.value.reason == nouser.value.reason == "invalid_credentials"
    with pytest.raises(AuthenticationError) as right:
        sec.authenticate("lockme", pw)
    assert right.value.reason == "locked"          # only someone with the password learns of the lock


def test_failed_mfa_enrolment_codes_count_towards_lockout(platform):
    import pyotp

    from webcheck_pro.platform.security import AuthenticationError
    sec = platform.security
    sec.create_user("enrol", "Correct-Horse-42", ["viewer"])
    enr = sec.begin_mfa_enrolment("enrol")
    good = pyotp.TOTP(enr.secret).now()
    bad = "000000" if good != "000000" else "111111"
    for _ in range(sec.settings.max_failed_logins):
        with pytest.raises(AuthenticationError) as ei:
            sec.confirm_mfa("enrol", bad)
        assert ei.value.reason == "mfa_invalid"
    assert sec.get_user("enrol").locked_until is not None
    with pytest.raises(AuthenticationError) as ei:
        sec.confirm_mfa("enrol", good)              # locked: even the right code is refused
    assert ei.value.reason == "locked"
    assert platform.audit.query(action="mfa.enrol_failure")


# =================================================================== http ==
def test_safe_url_masks_credentials():
    from webcheck_pro.platform.http import _redact_urls, _safe_url
    u = "https://user:pa55@api.example.com/v1?api_token=SECRET1&apiKey=SECRET2&q=acme&sessionid=S3"
    out = _safe_url(u)
    for secret in ("SECRET1", "SECRET2", "S3", "pa55", "user:"):
        assert secret not in out
    assert "q=acme" in out and "api.example.com" in out
    assert "SECRET1" not in _redact_urls(f"ConnectError: failed for url '{u}'")
    assert _safe_url("https://example.com/plain") == "https://example.com/plain"


def test_deadline_error_does_not_leak_query_credentials(tmp_path):
    import httpx

    from webcheck_pro.platform.http import DeadlineExceeded
    from webcheck_pro.platform.services import Platform

    def handler(request):
        raise httpx.ConnectError("connection refused for " + str(request.url))
    p = Platform.for_testing(tmp_path / "h", transport=httpx.MockTransport(handler))
    # A clock that moves 1 s per reading: deterministic on Windows, whose monotonic clock only ticks every ~15 ms
    # (a 1 ns deadline would otherwise not have passed yet at the first check).
    ticks = iter(range(10**6))
    p.http.clock = lambda: float(next(ticks))
    try:
        c = p.http.client("leak-test")
        with pytest.raises(DeadlineExceeded) as ei:
            c.get("https://api.example.com/x?api_token=TOPSECRET&q=1", deadline=1e-9)
        assert "TOPSECRET" not in str(ei.value) and "api_token=***" in str(ei.value)
        with pytest.raises(Exception) as ei2:
            c.get("https://api.example.com/y?api_key=TOPSECRET2", retries=0)
        assert "TOPSECRET2" not in str(ei2.value)
    finally:
        p.close()


def test_retry_after_http_date_is_utc_regardless_of_local_tz():
    import os
    import subprocess
    import sys
    code = ("import time, email.utils; from webcheck_pro.platform.http import parse_retry_after as p; "
            "now = 1_800_000_000.0; d = email.utils.formatdate(now + 120, usegmt=False).rsplit(' ', 1)[0]; "
            "vals = [p(d + ' -0000', now), p(email.utils.formatdate(now + 120, usegmt=True), now), "
            "p(d + ' +0000', now)]; print(vals); assert all(abs(v - 120) < 1 for v in vals), vals")
    if not hasattr(time, "tzset"):
        pytest.skip("TZ switching needs time.tzset (POSIX)")
    env = dict(os.environ, TZ="America/Los_Angeles", PYTHONPATH=str(Path(__file__).resolve().parents[2]))
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0, r.stdout + r.stderr

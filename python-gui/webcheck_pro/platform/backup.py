"""Backup & restore (``platform.backup``).

Archive = zip with ``manifest.json`` (checksums, versions) and the database:

* SQLite: a consistent copy made with the SQLite **online backup API** (``database.sqlite``).
* PostgreSQL: ``pg_dump --format=custom`` (``database.pgdump``) when ``pg_dump`` is on PATH, otherwise –
  or with ``method="logical"`` on any database – a portable **logical JSON-lines export** of every table
  (``database.jsonl``). Logical backups restore into either dialect (SQLite <-> PostgreSQL migration).

Optionally ``config.toml`` (never contains secrets) and – only for passphrase-encrypted archives – the
master key file. Archives are encrypted (``backups.encrypt``) with the master key or a passphrase using
chunked AES-256-GCM (``.wcpbak``); truncation and reordering are detected.

Consistency: the logical export reads every table inside one snapshot (PostgreSQL ``REPEATABLE READ
READ ONLY``; SQLite a deferred read transaction, which in WAL mode does not block writers), so
foreign keys between tables stay consistent. Restores re-apply data-subject erasures that were
completed *after* the backup was taken, so restoring an old archive cannot resurrect erased data.

    info = platform.backup.create()                 # -> BackupInfo(path=..., ...)
    platform.backup.verify(info.path).ok
    platform.backup.restore(info.path)
    platform.backup.prune()                         # keep newest backups.keep archives
"""

from __future__ import annotations

import base64
import datetime as _dt
import decimal
import hashlib
import io
import json
import logging
import os
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import MetaData, text

from .crypto import CryptoError, check_scrypt_n, derive_key
from .paths import ensure_dir

if TYPE_CHECKING:  # pragma: no cover
    from .services import Platform

log = logging.getLogger(__name__)
MAGIC = b"WCPBAK1\n"
CHUNK = 1 << 20
FORMAT_VERSION = 1
SKIP_TABLES = {"schema_migrations"}     # target schema is produced by the current migrations


class BackupError(Exception):
    pass


@dataclass
class BackupInfo:
    path: Path
    created_at: _dt.datetime
    size: int
    encrypted: bool
    method: str
    manifest: dict[str, Any] = field(default_factory=dict)


@dataclass
class VerifyResult:
    ok: bool
    problems: list[str]
    manifest: dict[str, Any]


# ------------------------------------------------------------ encryption --
def _encrypt_stream(src: BinaryIO, dst: BinaryIO, key: bytes, header: dict[str, Any]) -> None:
    prefix = os.urandom(8)
    header = dict(header, nonce_prefix=base64.b64encode(prefix).decode(), chunk=CHUNK)
    hb = json.dumps(header, sort_keys=True).encode()
    dst.write(MAGIC + struct.pack(">I", len(hb)) + hb)
    aes = AESGCM(key)
    counter = 0
    cur = src.read(CHUNK)
    while True:
        nxt = src.read(CHUNK)
        final = not nxt
        aad = hb + struct.pack(">IB", counter, 1 if final else 0)
        ct = aes.encrypt(prefix + struct.pack(">I", counter), cur, aad)
        dst.write(struct.pack(">I", len(ct)) + ct)
        if final:
            break
        counter += 1
        cur = nxt


def _read_header(src: BinaryIO) -> tuple[dict[str, Any], bytes]:
    if src.read(len(MAGIC)) != MAGIC:
        raise BackupError("not an encrypted WebCheck Pro backup")
    (hl,) = struct.unpack(">I", src.read(4))
    if hl > 65536:
        raise BackupError("corrupt backup header")
    hb = src.read(hl)
    return json.loads(hb), hb


def _decrypt_stream(src: BinaryIO, dst: BinaryIO, key: bytes, header: dict[str, Any], hb: bytes) -> None:
    prefix = base64.b64decode(header["nonce_prefix"])
    aes = AESGCM(key)
    counter = 0

    def read_chunk() -> bytes | None:
        lb = src.read(4)
        if not lb:
            return None
        if len(lb) != 4:
            raise BackupError("truncated backup")
        (n,) = struct.unpack(">I", lb)
        if n > CHUNK + 64:
            raise BackupError("corrupt backup chunk")
        data = src.read(n)
        if len(data) != n:
            raise BackupError("truncated backup")
        return data
    cur = read_chunk()
    if cur is None:
        raise BackupError("empty backup")
    while cur is not None:
        nxt = read_chunk()
        final = nxt is None
        aad = hb + struct.pack(">IB", counter, 1 if final else 0)
        try:
            dst.write(aes.decrypt(prefix + struct.pack(">I", counter), cur, aad))
        except InvalidTag:
            raise BackupError("backup decryption failed (wrong key/passphrase, truncated or tampered)") from None
        counter += 1
        cur = nxt


# ------------------------------------------------------- logical export --
def _enc(v: Any) -> Any:
    if isinstance(v, (bytes, bytearray, memoryview)):
        return {"$b64": base64.b64encode(bytes(v)).decode()}
    if isinstance(v, _dt.datetime):
        return {"$dt": v.isoformat()}
    if isinstance(v, _dt.date):
        return {"$d": v.isoformat()}
    if isinstance(v, decimal.Decimal):
        return {"$dec": str(v)}
    if isinstance(v, (dict, list)):
        return {"$json": v}
    return v


def _dec(v: Any) -> Any:
    if isinstance(v, dict) and len(v) == 1:
        (k, x), = v.items()
        if k == "$b64":
            return base64.b64decode(x)
        if k == "$dt":
            return _dt.datetime.fromisoformat(x)
        if k == "$d":
            return _dt.date.fromisoformat(x)
        if k == "$dec":
            return decimal.Decimal(x)
        if k == "$json":
            return x
    return v


def _excluded_tables(conn: Any) -> set[str]:
    out = set(SKIP_TABLES)
    if conn.dialect.name == "sqlite":
        for (name,) in conn.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='table' AND sql LIKE 'CREATE VIRTUAL TABLE%'"):
            out.add(name)
            out.update(f"{name}_{s}" for s in ("data", "idx", "content", "docsize", "config"))
    return out


def _ordered_tables(md: MetaData) -> list[Any]:
    from .db import Base
    known = [t.name for t in Base.metadata.sorted_tables]
    tables = {t.name: t for t in md.sorted_tables}
    order = [tables[n] for n in known if n in tables]
    order += [t for t in md.sorted_tables if t.name not in known]
    return order


SKIP_COLUMNS = {("search_documents", "tsv")}


def export_logical(engine: Any, out: io.TextIOBase) -> dict[str, int]:
    counts: dict[str, int] = {}
    if engine.dialect.name == "postgresql":
        opts: dict[str, Any] = {"isolation_level": "REPEATABLE READ", "postgresql_readonly": True}
    else:
        opts = {"sqlite_begin": "DEFERRED"}     # one read snapshot, never takes the write lock
    with engine.execution_options(**opts).connect() as conn, conn.begin():
        excluded = _excluded_tables(conn)
        md = MetaData()
        md.reflect(conn, only=lambda name, _m: name not in excluded and not name.startswith("sqlite_"))
        for t in _ordered_tables(md):
            cols = [c.name for c in t.columns if (t.name, c.name) not in SKIP_COLUMNS]
            out.write(json.dumps({"table": t.name, "columns": cols}) + "\n")
            n = 0
            pk = list(t.primary_key.columns)
            q = t.select().with_only_columns(*[t.c[c] for c in cols])
            if pk:
                q = q.order_by(*pk)
            for row in conn.execution_options(stream_results=True).execute(q):
                out.write(json.dumps({"t": t.name, "r": [_enc(v) for v in row]}, default=str) + "\n")
                n += 1
            counts[t.name] = n
    return counts


def import_logical(platform: "Platform", src: io.TextIOBase) -> dict[str, int]:
    """Replace the contents of the (migrated) target database with a logical export."""
    from .audit import DROP_IMMUTABILITY_SQL, IMMUTABILITY_SQL
    engine = platform.db.engine
    dialect = engine.dialect.name
    counts: dict[str, int] = {}
    with engine.begin() as conn:
        excluded = _excluded_tables(conn)
        md = MetaData()
        md.reflect(conn, only=lambda name, _m: name not in excluded and not name.startswith("sqlite_"))
        order = _ordered_tables(md)
        for stmt in DROP_IMMUTABILITY_SQL[dialect]:
            conn.exec_driver_sql(stmt)
        if dialect == "postgresql":
            if order:
                conn.exec_driver_sql("TRUNCATE " + ", ".join(f'"{t.name}"' for t in order) + " CASCADE")
        else:
            conn.exec_driver_sql("PRAGMA defer_foreign_keys=ON")
            for t in reversed(order):
                conn.execute(t.delete())
        current: Any = None
        cols: list[str] = []
        keep: list[int] = []
        batch: list[dict[str, Any]] = []

        def flush() -> None:
            if batch and current is not None:
                conn.execute(current.insert(), batch)
                counts[current.name] = counts.get(current.name, 0) + len(batch)
                batch.clear()
        for line in src:
            if not line.strip():
                continue
            rec = json.loads(line)
            if "table" in rec:
                flush()
                current = md.tables.get(rec["table"])
                if current is None:
                    log.warning("backup table %s does not exist in this version; skipped", rec["table"])
                    continue
                cols = rec["columns"]
                keep = [i for i, c in enumerate(cols) if c in current.c]
                continue
            if current is None or rec.get("t") != current.name:
                continue
            row = rec["r"]
            batch.append({cols[i]: _dec(row[i]) for i in keep})
            if len(batch) >= 500:
                flush()
        flush()
        for stmt in IMMUTABILITY_SQL[dialect]:
            conn.exec_driver_sql(stmt)
        if dialect == "postgresql":
            for t in order:
                for c in t.primary_key.columns:
                    if c.autoincrement is not False and str(c.type).upper() in ("INTEGER", "BIGINT"):
                        conn.execute(text(
                            f"SELECT setval(pg_get_serial_sequence(:t, :c), coalesce((SELECT max(\"{c.name}\") "
                            f"FROM \"{t.name}\"), 0) + 1, false) WHERE pg_get_serial_sequence(:t, :c) IS NOT NULL"),
                            {"t": t.name, "c": c.name})
    platform.search.rebuild()
    return counts


# ------------------------------------------------------------------ manager --
def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


class BackupManager:
    def __init__(self, platform: "Platform"):
        self.platform = platform

    @property
    def directory(self) -> Path:
        return self.platform.config.backup_dir

    # ------------------------------------------------------------ create --
    def create(self, dest_dir: str | os.PathLike | None = None, *, method: str = "auto", encrypt: bool | None = None,
               passphrase: str | None = None, include_config: bool | None = None, include_key: bool = False,
               label: str = "", actor: str = "system") -> BackupInfo:
        """Create a backup archive. ``method``: auto | sqlite | pg_dump | logical."""
        cfg = self.platform.config
        db = self.platform.db
        encrypt = cfg.backups.encrypt if encrypt is None else encrypt
        if passphrase:
            encrypt = True
        include_config = cfg.backups.include_config if include_config is None else include_config
        if include_key and not passphrase:
            raise BackupError("including the master key requires passphrase encryption")
        if method == "auto":
            method = "sqlite" if db.is_sqlite and db.sqlite_path else (
                "pg_dump" if db.is_postgres and self.pg_tools_match() else "logical")
        if method == "sqlite" and not (db.is_sqlite and db.sqlite_path):
            raise BackupError("method 'sqlite' needs a file-based SQLite database")
        if method == "pg_dump" and not db.is_postgres:
            raise BackupError("method 'pg_dump' needs PostgreSQL")
        if method == "pg_dump" and not self.pg_tools_match():
            raise BackupError(f"pg_dump {self.pg_tool_major() or 'not found'} does not match PostgreSQL server "
                              f"{self.pg_server_major()}: install the matching client tools or use method='logical'")
        dest = ensure_dir(dest_dir or self.directory)
        now = _dt.datetime.now(_dt.timezone.utc)
        stem = f"wcp-backup-{now.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:6]}"
        work = Path(tempfile.mkdtemp(prefix=".wcp-bak-", dir=dest))
        try:
            files: dict[str, Path] = {}
            if method == "sqlite":
                files["database.sqlite"] = work / "database.sqlite"
                src = sqlite3.connect(db.sqlite_path)
                dst = sqlite3.connect(str(files["database.sqlite"]))
                try:
                    src.backup(dst)
                finally:
                    dst.close()
                    src.close()
            elif method == "pg_dump":
                files["database.pgdump"] = work / "database.pgdump"
                self._pg_dump(files["database.pgdump"])
            elif method == "logical":
                files["database.jsonl"] = work / "database.jsonl"
                with files["database.jsonl"].open("w", encoding="utf-8", newline="\n") as fh:
                    export_logical(db.engine, fh)
            else:
                raise BackupError(f"unknown backup method {method!r}")
            if include_config and cfg.path and Path(cfg.path).is_file():
                files["config.toml"] = Path(cfg.path)
            if include_key:
                files["master.key"] = self.platform.keys.key_file
            from .. import __version__
            manifest = {
                "format": FORMAT_VERSION, "app_version": __version__, "created_at": now.isoformat(),
                "dialect": db.dialect_name, "method": method, "label": label,
                "migrations": self.platform.migrations.current_versions(db.engine),
                "files": {n: {"sha256": _sha256_file(p), "size": p.stat().st_size} for n, p in files.items()},
            }
            zpath = work / "archive.zip"
            with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
                zf.writestr("manifest.json", json.dumps(manifest, indent=1))
                for n, p in files.items():
                    zf.write(p, n)
            if encrypt:
                out = dest / f"{stem}.wcpbak"
                key, header = self._key_for_encrypt(passphrase)
                with zpath.open("rb") as fi, out.open("wb") as fo:
                    _encrypt_stream(fi, fo, key, header)
            else:
                out = dest / f"{stem}.zip"
                shutil.move(str(zpath), str(out))
        finally:
            shutil.rmtree(work, ignore_errors=True)
        info = BackupInfo(out, now, out.stat().st_size, bool(encrypt), method, manifest)
        self.platform.audit.record(actor, "backup.create", "backup", out.name,
                                   {"method": method, "encrypted": bool(encrypt), "size": info.size})
        return info

    def _key_for_encrypt(self, passphrase: str | None) -> tuple[bytes, dict[str, Any]]:
        if passphrase:
            salt = os.urandom(16)
            n = self.platform.config.security.scrypt_n
            return derive_key(passphrase, salt, n), {"mode": "passphrase", "salt": base64.b64encode(salt).decode(), "n": n}
        kid, key = self.platform.keys.ring.raw_key()
        return key, {"mode": "master", "kid": kid}

    def _key_for_decrypt(self, header: dict[str, Any], passphrase: str | None) -> bytes:
        if header.get("mode") == "passphrase":
            if not passphrase:
                raise BackupError("this backup is passphrase-encrypted; a passphrase is required")
            try:   # header values are untrusted: bound the scrypt cost before deriving
                return derive_key(passphrase, base64.b64decode(header["salt"]), check_scrypt_n(header.get("n")))
            except (CryptoError, KeyError, ValueError) as e:
                raise BackupError(f"corrupt backup header: {e}") from None
        ring = self.platform.keys.ring
        kid = header.get("kid")
        if kid not in ring.keys:
            raise BackupError(f"backup was encrypted with master key {kid}, which is not in this key ring")
        return ring.keys[kid]

    def _pg_url_env(self) -> tuple[str, dict[str, str]]:
        from sqlalchemy.engine import make_url
        u = make_url(self.platform.db.url)
        env = dict(os.environ)
        if u.password:
            env["PGPASSWORD"] = u.password
        dsn = u.set(drivername="postgresql", password=None).render_as_string(hide_password=False)
        return dsn, env

    def pg_tool_major(self, tool: str = "pg_dump") -> int | None:
        """Major version of the pg_dump/pg_restore on PATH (``pg_dump (PostgreSQL) 17.2`` -> 17)."""
        exe = shutil.which(tool)
        if not exe:
            return None
        try:
            r = subprocess.run([exe, "--version"], capture_output=True, text=True, encoding="utf-8",
                               errors="replace", timeout=30)
        except (OSError, subprocess.SubprocessError):
            return None
        for tok in r.stdout.split():
            head = tok.split(".")[0]
            if head.isdigit():
                return int(head)
        return None

    def pg_server_major(self) -> int | None:
        from sqlalchemy import text
        try:
            with self.platform.db.engine.connect() as conn:
                return int(conn.execute(text("SHOW server_version_num")).scalar()) // 10000
        except Exception:  # noqa: BLE001
            return None

    def pg_tools_match(self) -> bool:
        """pg_dump/pg_restore are only safe at the server's major version: a newer pg_dump writes settings
        (e.g. ``transaction_timeout`` in 17) that an older server rejects on restore, and an older one
        refuses to dump a newer server. On a mismatch, automatic backups use the portable logical export."""
        if not self.platform.db.is_postgres:
            return False
        server = self.pg_server_major()
        return server is not None and self.pg_tool_major("pg_dump") == server == self.pg_tool_major("pg_restore")

    def _pg_dump(self, out: Path) -> None:
        dsn, env = self._pg_url_env()
        args = [shutil.which("pg_dump") or "pg_dump", "--format=custom", "--no-owner", f"--file={out}"]
        if self.platform.db.schema:
            args.append(f"--schema={self.platform.db.schema}")
        args.append(dsn)
        r = subprocess.run(args, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
        if r.returncode != 0:
            raise BackupError(f"pg_dump failed: {r.stderr.strip()[:2000]}")

    # ---------------------------------------------------------- open/verify --
    def _open_zip(self, path: Path, passphrase: str | None, work: Path) -> Path:
        with path.open("rb") as fh:
            head = fh.read(len(MAGIC))
        if head != MAGIC:
            return path
        zpath = work / "archive.zip"
        with path.open("rb") as fi, zpath.open("wb") as fo:
            header, hb = _read_header(fi)
            _decrypt_stream(fi, fo, self._key_for_decrypt(header, passphrase), header, hb)
        return zpath

    def verify(self, path: str | os.PathLike, *, passphrase: str | None = None) -> VerifyResult:
        p = Path(path)
        problems: list[str] = []
        manifest: dict[str, Any] = {}
        work = Path(tempfile.mkdtemp(prefix=".wcp-verify-", dir=p.parent))
        try:
            try:
                zpath = self._open_zip(p, passphrase, work)
                with zipfile.ZipFile(zpath) as zf:
                    manifest = json.loads(zf.read("manifest.json"))
                    for name, meta in manifest.get("files", {}).items():
                        try:
                            zinfo = zf.getinfo(name)
                        except KeyError:
                            problems.append(f"{name} missing from archive")
                            continue
                        if zinfo.file_size != meta.get("size"):
                            # also stops decompression bombs before anything is extracted
                            problems.append(f"{name}: size {zinfo.file_size} differs from manifest")
                            continue
                        data_path = Path(zf.extract(zinfo, work))
                        if _sha256_file(data_path) != meta["sha256"]:
                            problems.append(f"{name}: checksum mismatch")
                        if name == "database.sqlite":
                            con = sqlite3.connect(str(data_path))
                            try:
                                res = con.execute("PRAGMA integrity_check").fetchone()[0]
                            finally:
                                con.close()
                            if res != "ok":
                                problems.append(f"database.sqlite integrity check: {res}")
                        elif name == "database.jsonl":
                            with data_path.open(encoding="utf-8") as fh:
                                for i, line in enumerate(fh, 1):
                                    try:
                                        json.loads(line)
                                    except ValueError:
                                        problems.append(f"database.jsonl line {i} is not valid JSON")
                                        break
            except (BackupError, zipfile.BadZipFile, KeyError, ValueError, OSError) as e:
                problems.append(str(e))
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return VerifyResult(not problems, problems, manifest)

    # ----------------------------------------------------------- restore --
    def restore(self, path: str | os.PathLike, *, passphrase: str | None = None, restore_config: bool = False,
                actor: str = "system") -> dict[str, Any]:
        """Restore a backup into the configured database (replacing its contents). Workers and
        schedulers using this database should be stopped first."""
        p = Path(path)
        vr = self.verify(p, passphrase=passphrase)
        if not vr.ok:
            raise BackupError("backup verification failed: " + "; ".join(vr.problems))
        manifest = vr.manifest
        db = self.platform.db
        work = Path(tempfile.mkdtemp(prefix=".wcp-restore-", dir=p.parent))
        result: dict[str, Any] = {"method": manifest["method"]}
        erasures = self._completed_erasures()
        try:
            zpath = self._open_zip(p, passphrase, work)
            with zipfile.ZipFile(zpath) as zf:
                names = set(zf.namelist())
                if "database.sqlite" in names:
                    if not (db.is_sqlite and db.sqlite_path):
                        raise BackupError("SQLite file backups restore only into SQLite (use a logical backup)")
                    src_path = Path(zf.extract("database.sqlite", work))
                    db.dispose()
                    src = sqlite3.connect(str(src_path))
                    dst = sqlite3.connect(db.sqlite_path)
                    try:
                        src.backup(dst)
                    finally:
                        dst.close()
                        src.close()
                    db.dispose()
                elif "database.pgdump" in names:
                    if not db.is_postgres:
                        raise BackupError("pg_dump backups restore only into PostgreSQL")
                    dump = Path(zf.extract("database.pgdump", work))
                    dsn, env = self._pg_url_env()
                    tool = shutil.which("pg_restore")
                    if not tool:
                        raise BackupError("pg_restore not found on PATH")
                    db.dispose()
                    r = subprocess.run([tool, "--clean", "--if-exists", "--no-owner", f"--dbname={dsn}", str(dump)],
                                       env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
                    if r.returncode != 0:
                        raise BackupError(f"pg_restore failed: {r.stderr.strip()[:2000]}")
                elif "database.jsonl" in names:
                    self.platform.migrate()
                    with zf.open("database.jsonl") as fh:
                        result["tables"] = import_logical(self.platform, io.TextIOWrapper(fh, encoding="utf-8"))
                if restore_config and "config.toml" in names and self.platform.config.path:
                    data = zf.read("config.toml")
                    from .paths import write_private_file
                    write_private_file(self.platform.config.path, data)
            result["migrated"] = self.platform.migrate()     # upgrade older backups to the current schema
        finally:
            shutil.rmtree(work, ignore_errors=True)
        result["erasures_reapplied"] = self._reapply_erasures(erasures, actor)
        result["anchors_archived"] = self._archive_anchors()
        self.platform.audit.record(actor, "backup.restore", "backup", p.name, {"method": manifest["method"]})
        return result

    # ------------------------------------------------- privacy on restore --
    def _completed_erasures(self) -> list[dict[str, Any]]:
        """Completed erasure requests in the current database (read before it is replaced)."""
        from sqlalchemy import select

        from .privacy import DataSubjectRequest, RequestKind, RequestStatus
        try:
            with self.platform.db.session_scope(readonly=True) as s:
                rows = s.execute(select(DataSubjectRequest).where(
                    DataSubjectRequest.kind == RequestKind.ERASURE.value,
                    DataSubjectRequest.status == RequestStatus.COMPLETED.value)).scalars().all()
                return [{"id": r.id, "subject": r.subject, "identifiers": dict(r.identifiers or {}),
                         "created_at": r.created_at} for r in rows]
        except Exception:  # noqa: BLE001 - empty/unmigrated target database
            return []

    def _reapply_erasures(self, erasures: list[dict[str, Any]], actor: str) -> list[int]:
        """Execute again every erasure that the restored database does not know as completed."""
        if not erasures:
            return []
        from sqlalchemy import select

        from .privacy import DataSubjectRequest, RequestKind, RequestStatus
        with self.platform.db.session_scope(readonly=True) as s:
            done = {(r.subject, json.dumps(r.identifiers or {}, sort_keys=True)) for r in s.execute(
                select(DataSubjectRequest).where(DataSubjectRequest.kind == RequestKind.ERASURE.value,
                                                 DataSubjectRequest.status == RequestStatus.COMPLETED.value)).scalars()}
        out = []
        pv = self.platform.privacy
        for e in erasures:
            if (e["subject"], json.dumps(e["identifiers"], sort_keys=True)) in done:
                continue
            rid = pv.submit_request(RequestKind.ERASURE, e["subject"], identifiers=e["identifiers"],
                                    details=f"re-applied after backup restore (original request {e['id']})",
                                    requested_by=actor)
            pv.execute_request(rid, actor=actor)
            out.append(rid)
        return out

    def _archive_anchors(self) -> str | None:
        """Anchors describe the replaced chain; keep them aside instead of reporting false tampering."""
        f = getattr(self.platform.audit, "anchor_file", None)
        if not f or not Path(f).is_file():
            return None
        dest = Path(f).with_name(f"{Path(f).stem}.pre-restore-{_dt.datetime.now(_dt.timezone.utc):%Y%m%dT%H%M%S}"
                                 f"-{uuid.uuid4().hex[:4]}{Path(f).suffix}")
        os.replace(f, dest)
        return str(dest)

    # --------------------------------------------------------- retention --
    def list(self, directory: str | os.PathLike | None = None) -> list[Path]:
        d = Path(directory or self.directory)
        if not d.is_dir():
            return []
        files = [f for f in d.iterdir() if f.is_file() and f.name.startswith("wcp-backup-")
                 and f.suffix in (".zip", ".wcpbak")]
        return sorted(files, key=lambda f: f.name, reverse=True)

    def prune_older_than(self, cutoff: _dt.datetime, *, keep_min: int = 1,
                         directory: str | os.PathLike | None = None) -> list[Path]:
        """Delete archives created before ``cutoff`` (privacy retention), always keeping the newest
        ``keep_min``. The creation time is taken from the file name (``wcp-backup-YYYYmmddTHHMMSS``)."""
        removed = []
        for f in self.list(directory)[max(0, keep_min):]:
            try:
                created = _dt.datetime.strptime(f.name[len("wcp-backup-"):][:15], "%Y%m%dT%H%M%S").replace(
                    tzinfo=_dt.timezone.utc)
            except ValueError:
                continue
            if created < cutoff:
                try:
                    f.unlink()
                    removed.append(f)
                except OSError as e:
                    log.warning("could not delete old backup %s: %s", f, e)
        return removed

    def prune(self, keep: int | None = None, directory: str | os.PathLike | None = None) -> list[Path]:
        keep = self.platform.config.backups.keep if keep is None else keep
        removed = []
        for f in self.list(directory)[max(0, keep):]:
            try:
                f.unlink()
                removed.append(f)
            except OSError as e:
                log.warning("could not delete old backup %s: %s", f, e)
        return removed

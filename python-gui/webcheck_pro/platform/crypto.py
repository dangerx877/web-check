"""Encryption at rest.

* A **key ring** (one active AES-256-GCM key + older keys for decryption) lives in
  ``<config_dir>/master.key`` (owner-only permissions, best effort). If ``WCP_MASTER_PASSPHRASE`` is
  set, the key file is itself encrypted with a scrypt-derived key, so a stolen file alone is useless.
  scrypt defaults to N=2^17, r=8, p=1 (OWASP Password Storage Cheat Sheet minimum); files written with
  weaker parameters are re-wrapped with the configured ones on the next successful unlock. Cost
  parameters read from files are bounded (N <= 2^20) so a crafted file cannot exhaust memory.
* Tokens look like ``wcp1.<kid>.<base64url(nonce || ciphertext+tag)>``; the key id makes rotation
  possible (:meth:`KeyManager.rotate` + :func:`reencrypt_all`).
* :class:`EncryptedText` / :class:`EncryptedJSON` SQLAlchemy column types encrypt transparently using
  the process-wide key ring set by ``Platform.open`` (:func:`set_default_keyring`).
* :class:`SecretStore` keeps API credentials and passwords (``platform.secrets``); values are never
  logged and an environment variable ``WCP_SECRET_<NAME>`` (non-alphanumerics -> ``_``) overrides
  the stored value (container deployments).
"""

from __future__ import annotations

import base64
import datetime as _dt
import json
import os
import re
import secrets as _secrets
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from sqlalchemy import String, Text, select
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

from .db import Base, Database, UTCDateTime, utcnow
from .paths import write_private_file

PASSPHRASE_ENV = "WCP_MASTER_PASSPHRASE"
TOKEN_PREFIX = "wcp1"


class CryptoError(Exception):
    pass


class DecryptionError(CryptoError):
    """Wrong key, corrupted or tampered ciphertext."""


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class KeyRing:
    """In-memory set of AES-256-GCM keys; ``active`` encrypts, any known key decrypts."""

    def __init__(self, keys: dict[str, bytes], active: str):
        if active not in keys:
            raise CryptoError("active key id not in key ring")
        for kid, k in keys.items():
            if len(k) != 32:
                raise CryptoError(f"key {kid} is not 256 bits")
        self.keys = dict(keys)
        self.active = active

    @classmethod
    def generate(cls) -> "KeyRing":
        kid = _secrets.token_hex(4)
        return cls({kid: AESGCM.generate_key(256)}, kid)

    def add_key(self) -> str:
        kid = _secrets.token_hex(4)
        while kid in self.keys:
            kid = _secrets.token_hex(4)
        self.keys[kid] = AESGCM.generate_key(256)
        self.active = kid
        return kid

    def encrypt(self, data: bytes, aad: bytes = b"") -> str:
        nonce = os.urandom(12)
        ct = AESGCM(self.keys[self.active]).encrypt(nonce, data, aad or None)
        return f"{TOKEN_PREFIX}.{self.active}.{_b64e(nonce + ct)}"

    def decrypt(self, token: str, aad: bytes = b"") -> bytes:
        try:
            prefix, kid, payload = token.split(".", 2)
        except (ValueError, AttributeError):
            raise DecryptionError("not an encrypted token") from None
        if prefix != TOKEN_PREFIX:
            raise DecryptionError("unknown token format")
        key = self.keys.get(kid)
        if key is None:
            raise DecryptionError(f"unknown key id {kid} (key ring missing a retired key?)")
        try:
            raw = _b64d(payload)
            return AESGCM(key).decrypt(raw[:12], raw[12:], aad or None)
        except (InvalidTag, ValueError):
            raise DecryptionError("decryption failed (wrong key or tampered data)") from None

    def key_id_of(self, token: str) -> str | None:
        parts = token.split(".", 2) if isinstance(token, str) else []
        return parts[1] if len(parts) == 3 and parts[0] == TOKEN_PREFIX else None

    def encrypt_text(self, s: str, aad: bytes = b"") -> str:
        return self.encrypt(s.encode("utf-8"), aad)

    def decrypt_text(self, token: str, aad: bytes = b"") -> str:
        return self.decrypt(token, aad).decode("utf-8")

    # -- raw-bytes helpers used by backup (chunked framing lives there) ---
    def raw_key(self, kid: str | None = None) -> tuple[str, bytes]:
        kid = kid or self.active
        return kid, self.keys[kid]

    def to_json(self) -> dict[str, Any]:
        return {"active": self.active, "keys": {k: _b64e(v) for k, v in self.keys.items()}}

    @classmethod
    def from_json(cls, d: dict[str, Any]) -> "KeyRing":
        return cls({k: _b64d(v) for k, v in d["keys"].items()}, d["active"])


DEFAULT_SCRYPT_N = 2 ** 17       # OWASP minimum for scrypt (r=8, p=1): 128 MiB per derivation
MIN_SCRYPT_N = 2 ** 10           # accepted when reading (test configurations use it)
MAX_SCRYPT_N = 2 ** 20           # 1 GiB: refuse larger values from untrusted files (memory DoS)


def check_scrypt_n(n: Any) -> int:
    """Validate a scrypt cost parameter taken from a file or header."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        raise CryptoError("invalid scrypt cost parameter") from None
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_N or n & (n - 1):
        raise CryptoError(f"scrypt cost parameter {n} outside the accepted range 2^10..2^20 (power of two)")
    return n


def derive_key(passphrase: str, salt: bytes, n: int = DEFAULT_SCRYPT_N) -> bytes:
    n = check_scrypt_n(n)
    if len(salt) < 16:
        raise CryptoError("scrypt salt must be at least 16 bytes")
    return Scrypt(salt=salt, length=32, n=n, r=8, p=1).derive(passphrase.encode("utf-8"))


class KeyManager:
    """Loads/creates/rotates the key ring stored in ``key_file``."""

    def __init__(self, key_file: str | os.PathLike, passphrase: str | None = None,
                 scrypt_n: int = DEFAULT_SCRYPT_N):
        self.key_file = Path(key_file)
        self.passphrase = passphrase if passphrase is not None else (os.environ.get(PASSPHRASE_ENV) or None)
        self.scrypt_n = scrypt_n
        self._ring: KeyRing | None = None
        self._lock = threading.Lock()

    @property
    def ring(self) -> KeyRing:
        with self._lock:
            if self._ring is None:
                self._ring = self._load_or_create()
            return self._ring

    @property
    def protected(self) -> bool:
        return bool(self.passphrase)

    def _load_or_create(self) -> KeyRing:
        if self.key_file.is_file():
            return self._read()
        ring = KeyRing.generate()
        self._write(ring)
        return ring

    def _read(self) -> KeyRing:
        try:
            doc = json.loads(self.key_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise CryptoError(f"cannot read master key file {self.key_file}: {e}") from None
        if doc.get("protected"):
            if not self.passphrase:
                raise CryptoError(f"{self.key_file} is passphrase-protected; set {PASSPHRASE_ENV}")
            file_n = check_scrypt_n(doc.get("n", self.scrypt_n))
            key = derive_key(self.passphrase, _b64d(doc["salt"]), file_n)
            try:
                plain = AESGCM(key).decrypt(_b64d(doc["nonce"]), _b64d(doc["ciphertext"]), b"wcp-keyring")
            except InvalidTag:
                raise CryptoError("wrong master passphrase") from None
            ring = KeyRing.from_json(json.loads(plain))
            if file_n < self.scrypt_n:
                try:   # upgrade the KDF cost transparently (like argon2 check_needs_rehash)
                    self._write(ring)
                except OSError:
                    pass
            return ring
        return KeyRing.from_json(doc["keyring"])

    def _write(self, ring: KeyRing) -> None:
        if self.passphrase:
            salt, nonce = os.urandom(16), os.urandom(12)
            key = derive_key(self.passphrase, salt, self.scrypt_n)
            ct = AESGCM(key).encrypt(nonce, json.dumps(ring.to_json()).encode(), b"wcp-keyring")
            doc = {"version": 1, "protected": True, "kdf": "scrypt", "n": self.scrypt_n, "salt": _b64e(salt),
                   "nonce": _b64e(nonce), "ciphertext": _b64e(ct)}
        else:
            doc = {"version": 1, "protected": False, "keyring": ring.to_json()}
        write_private_file(self.key_file, json.dumps(doc, indent=1).encode("utf-8"))

    def save(self) -> None:
        self._write(self.ring)

    def rotate(self) -> str:
        """Add a new active key (old keys stay for decryption). Run :func:`reencrypt_all` afterwards,
        then optionally :meth:`retire` old keys."""
        ring = self.ring
        with self._lock:
            kid = ring.add_key()
            self._write(ring)
        return kid

    def retire(self, kid: str, db: Database | None = None, metadata: Any = None) -> None:
        """Remove an old key. With ``db``, refuse while encrypted columns still use it (run
        :func:`reencrypt_all` first) – retiring a key in use makes that data unreadable forever."""
        ring = self.ring
        if kid == ring.active:
            raise CryptoError("cannot retire the active key")
        if db is not None:
            used = keys_in_use(db, ring, metadata).get(kid, 0)
            if used:
                raise CryptoError(f"key {kid} still encrypts {used} value(s); run reencrypt_all() first")
        with self._lock:
            ring.keys.pop(kid, None)
            self._write(ring)

    def change_passphrase(self, new_passphrase: str | None) -> None:
        ring = self.ring
        with self._lock:
            self.passphrase = new_passphrase or None
            self._write(ring)


# ------------------------------------------------------ process default ring --
_default_ring: KeyRing | None = None
_default_lock = threading.Lock()


def set_default_keyring(ring: KeyRing | None) -> None:
    global _default_ring
    with _default_lock:
        _default_ring = ring


def get_default_keyring() -> KeyRing:
    ring = _default_ring
    if ring is None:
        raise CryptoError("no key ring configured (open a Platform first)")
    return ring


class EncryptedText(TypeDecorator):
    """Text column encrypted with the default key ring. ``purpose`` is bound as AEAD associated
    data, so a ciphertext copied into a different column (purpose) fails to decrypt."""
    impl = Text
    cache_ok = True

    def __init__(self, purpose: str = "", *args: Any, **kw: Any):
        super().__init__(*args, **kw)
        self.purpose = purpose

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        return get_default_keyring().encrypt_text(str(value), self.purpose.encode())

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        return get_default_keyring().decrypt_text(value, self.purpose.encode())


class EncryptedJSON(EncryptedText):
    """JSON-serialisable value stored encrypted (not queryable)."""
    cache_ok = True

    def process_bind_param(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        return get_default_keyring().encrypt_text(json.dumps(value, separators=(",", ":")), self.purpose.encode())

    def process_result_value(self, value: Any, dialect: Any) -> Any:
        if value is None:
            return None
        return json.loads(get_default_keyring().decrypt_text(value, self.purpose.encode()))


def encrypted_columns(metadata: Any = None) -> list[tuple[Any, Any]]:
    """``[(table, column)]`` of every Encrypted* column in the metadata."""
    md = metadata if metadata is not None else Base.metadata
    out = []
    for t in md.sorted_tables:
        for c in t.columns:
            if isinstance(c.type, EncryptedText):
                out.append((t, c))
    return out


def keys_in_use(db: Database, ring: KeyRing | None = None, metadata: Any = None) -> dict[str, int]:
    """``{key id: number of stored Encrypted* values}`` across all encrypted columns."""
    from sqlalchemy import column, table
    from sqlalchemy import inspect as sa_inspect
    ring = ring or get_default_keyring()
    counts: dict[str, int] = {}
    existing = set(sa_inspect(db.engine).get_table_names())
    for t, c in encrypted_columns(metadata):
        if t.name not in existing:
            continue
        raw_t = table(t.name, column(c.name))
        with db.connect(readonly=True) as conn:
            for (token,) in conn.execute(select(raw_t.c[c.name]).where(raw_t.c[c.name].isnot(None))):
                kid = ring.key_id_of(token) or "?"
                counts[kid] = counts.get(kid, 0) + 1
    return counts


def reencrypt_all(db: Database, ring: KeyRing | None = None, metadata: Any = None) -> int:
    """Re-encrypt every Encrypted* value not under the active key. Returns rows updated."""
    from sqlalchemy import inspect as sa_inspect
    from sqlalchemy import column, table, update
    ring = ring or get_default_keyring()
    n = 0
    insp_tables = set(sa_inspect(db.engine).get_table_names())
    for t, c in encrypted_columns(metadata):
        if t.name not in insp_tables:
            continue
        pk = list(t.primary_key.columns)
        raw_t = table(t.name, *[column(p.name) for p in pk], column(c.name))
        aad = c.type.purpose.encode()
        with db.connect() as conn:
            rows = conn.execute(select(*[raw_t.c[p.name] for p in pk], raw_t.c[c.name])
                                .where(raw_t.c[c.name].isnot(None))).all()
            for r in rows:
                token = r[-1]
                if ring.key_id_of(token) == ring.active:
                    continue
                new = ring.encrypt(ring.decrypt(token, aad), aad)
                cond = [raw_t.c[p.name] == r[i] for i, p in enumerate(pk)]
                conn.execute(update(raw_t).where(*cond).values({c.name: new}))
                n += 1
    return n


# ------------------------------------------------------------ secret store --
class Secret(Base):
    __tablename__ = "secrets"
    name: Mapped[str] = mapped_column(String(200), primary_key=True)
    value: Mapped[str] = mapped_column(EncryptedText("secret"), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_at: Mapped[_dt.datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(200), nullable=False, default="")


_SECRET_NAME = re.compile(r"^[A-Za-z0-9_.:\-]{1,200}$")


def env_name_for(name: str) -> str:
    return "WCP_SECRET_" + re.sub(r"[^A-Za-z0-9]", "_", name).upper()


@dataclass
class SecretInfo:
    name: str
    description: str
    updated_at: _dt.datetime | None
    updated_by: str
    source: str        # "store" | "env"


class SecretStore:
    """Encrypted credential store. Names are free-form, e.g. ``connector.nvd.api_key``."""

    def __init__(self, db: Database, audit: Callable[..., Any] | None = None, env: dict | None = None):
        self.db = db
        self._audit = audit
        self._env = env if env is not None else os.environ

    def _check(self, name: str) -> None:
        if not _SECRET_NAME.match(name or ""):
            raise ValueError("secret names: 1-200 chars of letters, digits, _ . : -")

    def get(self, name: str, default: str | None = None) -> str | None:
        self._check(name)
        env_val = self._env.get(env_name_for(name))
        if env_val:
            return env_val
        with self.db.session_scope(readonly=True) as s:
            row = s.get(Secret, name)
            return row.value if row is not None else default

    def has(self, name: str) -> bool:
        return self.get(name) not in (None, "")

    def set(self, name: str, value: str, *, description: str = "", actor: str = "system") -> None:
        self._check(name)
        if not isinstance(value, str) or value == "":
            raise ValueError("secret value must be a non-empty string")
        with self.db.session_scope() as s:
            row = s.get(Secret, name)
            if row is None:
                s.add(Secret(name=name, value=value, description=description, updated_by=actor))
                action = "secret.create"
            else:
                row.value = value
                row.updated_at = utcnow()
                row.updated_by = actor
                if description:
                    row.description = description
                action = "secret.update"
        if self._audit:
            self._audit(actor, action, "secret", name, {})

    def delete(self, name: str, *, actor: str = "system") -> bool:
        self._check(name)
        with self.db.session_scope() as s:
            row = s.get(Secret, name)
            if row is None:
                return False
            s.delete(row)
        if self._audit:
            self._audit(actor, "secret.delete", "secret", name, {})
        return True

    def list(self) -> list[SecretInfo]:
        """Names and metadata only – never values."""
        with self.db.session_scope(readonly=True) as s:
            rows = s.execute(select(Secret.name, Secret.description, Secret.updated_at, Secret.updated_by)
                             .order_by(Secret.name)).all()
        out = [SecretInfo(r.name, r.description, r.updated_at, r.updated_by, "store") for r in rows]
        known = {i.name for i in out}
        for k in self._env:
            if k.startswith("WCP_SECRET_") and not any(env_name_for(n) == k for n in known):
                out.append(SecretInfo(k[len("WCP_SECRET_"):].lower(), "(environment)", None, "", "env"))
        return out

    def list_names(self) -> list[str]:
        return [i.name for i in self.list()]

    def __repr__(self) -> str:   # never leak values
        return "<SecretStore>"

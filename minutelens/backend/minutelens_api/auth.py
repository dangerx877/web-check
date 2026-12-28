"""Device enrollment and token sessions (contract §8, §11, §12; security review SR-01/02/03/18/28).

* Enrollment codes: 100 bits, 20 Crockford-base32 characters shown as XXXXX-XXXXX-XXXXX-XXXXX (case-insensitive,
  hyphens ignored). Valid 10 minutes, consumed atomically, stored only as SHA-256. At most 3 outstanding codes.
  Unknown, used, revoked and expired codes all give the same `unauthenticated` error.
* Access and refresh tokens: opaque `secrets.token_urlsafe(32)` (256 bits) with prefixes mla_/mlr_. Only SHA-256
  hashes are stored. Access 15 min; refresh 30 days sliding, rotated on every use; absolute session cap 90 days from
  enrollment. Revocation/logout take effect on the next request.
* Refresh reuse: presenting the immediately-previous refresh token within 30 s returns the same new pair (race grace,
  held in process memory only); any other reuse of a rotated token revokes the device.
* There is no shared password anywhere.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import sqlite3
import threading
from dataclasses import dataclass

from .db import Database
from .errors import ApiError

log = logging.getLogger("minutelens.auth")

ACCESS_PREFIX = "mla_"
REFRESH_PREFIX = "mlr_"
CODE_PREFIX = "ML1"
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
MAX_OUTSTANDING_CODES = 3
REFRESH_GRACE_MS = 30_000
SESSION_CAP_MS = 90 * 86_400_000
GENERIC_AUTH = "Authentication required."
GENERIC_CODE = "Invalid or expired enrollment code."


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def short_hash(token_or_hash: str) -> str:
    """First 8 hex chars of the token hash, for log attribution (never log the token)."""
    h = token_or_hash if len(token_or_hash) == 64 else token_hash(token_or_hash)
    return h[:8]


def new_enrollment_code() -> str:
    raw = "".join(secrets.choice(CROCKFORD) for _ in range(20))     # 20 × 5 bits = 100 bits
    return "-".join(raw[i:i + 5] for i in range(0, 20, 5))


def normalize_code(code: str) -> str | None:
    c = "".join(ch for ch in code.upper() if ch.isalnum())
    if len(c) == 23 and c.startswith(CODE_PREFIX):
        c = c[3:]
    c = c.translate(str.maketrans({"I": "1", "L": "1", "O": "0"}))
    if len(c) != 20 or any(ch not in CROCKFORD for ch in c):
        return None
    return "-".join(c[i:i + 5] for i in range(0, 20, 5))


def clean_device_name(name: object) -> str:
    if not isinstance(name, str):
        raise ApiError("invalid_input", "device_name must be a string.")
    n = name.strip()
    if not (1 <= len(n) <= 64) or not n.isprintable():
        raise ApiError("invalid_input", "device_name must be 1–64 printable characters.")
    return n


@dataclass
class TokenPair:
    access_token: str
    access_expires_ms: int
    refresh_token: str
    refresh_expires_ms: int
    device_id: str


@dataclass
class Principal:
    device_id: str
    device_name: str
    access_expires_ms: int
    token_tag: str            # short hash for log attribution


class AuthService:
    def __init__(self, db: Database, *, access_ttl_s: int, refresh_ttl_s: int, enroll_ttl_s: int,
                 session_cap_ms: int = SESSION_CAP_MS):
        self.db = db
        self.access_ttl_ms = access_ttl_s * 1000
        self.refresh_ttl_ms = refresh_ttl_s * 1000
        self.enroll_ttl_ms = enroll_ttl_s * 1000
        self.session_cap_ms = session_cap_ms
        self._grace: dict[str, tuple[int, TokenPair]] = {}     # previous refresh hash -> (rotated_ms, new pair)
        self._grace_lock = threading.Lock()

    # ---- admin (CLI only; there is no admin HTTP endpoint) ------------------------------------------------
    def create_enrollment_code(self, device_name: str, now_ms: int) -> tuple[str, int]:
        name = clean_device_name(device_name)
        with self.db.tx() as c:
            n = c.execute("SELECT COUNT(*) FROM enrollment_codes WHERE used_ms IS NULL AND revoked_ms IS NULL "
                          "AND expires_ms > ?", (now_ms,)).fetchone()[0]
            if n >= MAX_OUTSTANDING_CODES:
                raise ApiError("forbidden", f"{n} unused codes are outstanding; run `codes revoke` or wait for expiry.")
            code = new_enrollment_code()
            expires = now_ms + self.enroll_ttl_ms
            c.execute("INSERT INTO enrollment_codes(code_hash, device_name, created_ms, expires_ms) VALUES (?,?,?,?)",
                      (token_hash(code), name, now_ms, expires))
        return code, expires

    def revoke_codes(self, now_ms: int) -> int:
        return self.db.execute("UPDATE enrollment_codes SET revoked_ms=? WHERE used_ms IS NULL AND revoked_ms IS NULL",
                               (now_ms,)).rowcount

    def revoke_device(self, device_id: str, now_ms: int, reason: str = "admin") -> bool:
        with self.db.tx() as c:
            n = c.execute("UPDATE devices SET revoked_ms=?, revoke_reason=? WHERE device_id=? AND revoked_ms IS NULL",
                          (now_ms, reason, device_id)).rowcount
            c.execute("UPDATE access_tokens SET revoked_ms=? WHERE device_id=? AND revoked_ms IS NULL",
                      (now_ms, device_id))
            c.execute("UPDATE refresh_tokens SET state='revoked' WHERE device_id=? AND state<>'revoked'", (device_id,))
        with self._grace_lock:
            for k in [k for k, (_, p) in self._grace.items() if p.device_id == device_id]:
                del self._grace[k]
        if n:
            log.warning("security_event=device_revoked device_id=%s reason=%s", device_id, reason)
        return n > 0

    def revoke_all(self, now_ms: int) -> int:
        ids = [r["device_id"] for r in self.db.all("SELECT device_id FROM devices WHERE revoked_ms IS NULL")]
        return sum(1 for d in ids if self.revoke_device(d, now_ms, reason="admin_all"))

    def list_devices(self) -> list[sqlite3.Row]:
        return self.db.all("SELECT device_id, name, created_ms, last_seen_ms, revoked_ms, revoke_reason FROM devices "
                           "ORDER BY created_ms")

    def is_active(self, device_id: str, now_ms: int) -> bool:
        row = self.db.one("SELECT revoked_ms, session_cap_ms FROM devices WHERE device_id=?", (device_id,))
        return row is not None and row["revoked_ms"] is None and row["session_cap_ms"] > now_ms

    # ---- API ---------------------------------------------------------------------------------------------
    def enroll(self, code: str, device_name: str, now_ms: int) -> TokenPair:
        clean_device_name(device_name)          # validated; the admin-chosen label is what is stored
        norm = normalize_code(code) if isinstance(code, str) and len(code) <= 64 else None
        if norm is None:
            raise ApiError("unauthenticated", GENERIC_CODE)
        h = token_hash(norm)
        with self.db.tx() as c:
            # Atomic consume: exactly one row must change.
            cur = c.execute("UPDATE enrollment_codes SET used_ms=? WHERE code_hash=? AND used_ms IS NULL "
                            "AND revoked_ms IS NULL AND expires_ms > ?", (now_ms, h, now_ms))
            if cur.rowcount != 1:
                raise ApiError("unauthenticated", GENERIC_CODE)
            row = c.execute("SELECT code_hash, device_name FROM enrollment_codes WHERE code_hash=?", (h,)).fetchone()
            if not hmac.compare_digest(row["code_hash"], h):     # defensive; lookup was by hash
                raise ApiError("unauthenticated", GENERIC_CODE)
            device_id = "dev_" + secrets.token_hex(8)
            c.execute("INSERT INTO devices(device_id, name, created_ms, session_cap_ms, last_seen_ms) VALUES (?,?,?,?,?)",
                      (device_id, row["device_name"], now_ms, now_ms + self.session_cap_ms, now_ms))
            c.execute("UPDATE enrollment_codes SET device_id=? WHERE code_hash=?", (device_id, h))
            pair = self._issue(c, device_id, now_ms + self.session_cap_ms, now_ms, generation=1, parent=None)
        log.info("security_event=enrolled device_id=%s", device_id)
        return pair

    def refresh(self, refresh_token: str, now_ms: int) -> TokenPair:
        if not isinstance(refresh_token, str) or not refresh_token.startswith(REFRESH_PREFIX) \
                or not (20 <= len(refresh_token) <= 100):
            raise ApiError("unauthenticated", GENERIC_AUTH)
        h = token_hash(refresh_token)
        reuse_device: str | None = None
        with self.db.tx() as c:
            row = c.execute("SELECT r.token_hash, r.device_id, r.generation, r.expires_ms, r.state, r.rotated_ms, "
                            "d.revoked_ms, d.session_cap_ms FROM refresh_tokens r JOIN devices d "
                            "ON d.device_id = r.device_id WHERE r.token_hash=?", (h,)).fetchone()
            if row is None or not hmac.compare_digest(row["token_hash"], h):
                raise ApiError("unauthenticated", GENERIC_AUTH)
            if row["revoked_ms"] is not None or row["state"] == "revoked":
                raise ApiError("unauthenticated", GENERIC_AUTH)
            if row["state"] == "rotated":
                # Immediately-previous token within the grace window -> same new pair.
                child = c.execute("SELECT state FROM refresh_tokens WHERE parent_hash=?", (h,)).fetchone()
                if child is not None and child["state"] == "active" and row["rotated_ms"] is not None \
                        and now_ms - row["rotated_ms"] <= REFRESH_GRACE_MS:
                    with self._grace_lock:
                        g = self._grace.get(h)
                    if g is not None:
                        return g[1]
                    raise ApiError("unauthenticated", GENERIC_AUTH)   # grace pair lost (restart): fail, don't revoke
                reuse_device = row["device_id"]
            elif row["expires_ms"] <= now_ms or row["session_cap_ms"] <= now_ms:
                raise ApiError("session_expired", "The session expired. Enroll this device again.")
            else:
                cur = c.execute("UPDATE refresh_tokens SET state='rotated', rotated_ms=? WHERE token_hash=? "
                                "AND state='active'", (now_ms, h))
                if cur.rowcount != 1:
                    raise ApiError("unauthenticated", GENERIC_AUTH)
                c.execute("UPDATE devices SET last_seen_ms=? WHERE device_id=?", (now_ms, row["device_id"]))
                pair = self._issue(c, row["device_id"], row["session_cap_ms"], now_ms,
                                   generation=row["generation"] + 1, parent=h)
                with self._grace_lock:
                    self._grace = {k: v for k, v in self._grace.items() if now_ms - v[0] <= REFRESH_GRACE_MS}
                    self._grace[h] = (now_ms, pair)
                return pair
        log.warning("security_event=refresh_reuse device_id=%s", reuse_device)
        self.revoke_device(reuse_device, now_ms, reason="refresh_token_reuse")
        raise ApiError("unauthenticated", GENERIC_AUTH)

    def logout(self, device_id: str, now_ms: int) -> None:
        self.revoke_device(device_id, now_ms, reason="logout")

    def authenticate(self, authorization: str | None, now_ms: int) -> Principal:
        if not authorization:
            raise ApiError("unauthenticated", GENERIC_AUTH)
        scheme, _, token = authorization.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token.startswith(ACCESS_PREFIX) or not (20 <= len(token) <= 100):
            raise ApiError("unauthenticated", GENERIC_AUTH)
        h = token_hash(token)
        row = self.db.one("SELECT a.token_hash, a.device_id, a.expires_ms, a.revoked_ms, d.name, d.revoked_ms AS drev "
                          "FROM access_tokens a JOIN devices d ON d.device_id=a.device_id WHERE a.token_hash=?", (h,))
        if row is None or not hmac.compare_digest(row["token_hash"], h):
            raise ApiError("unauthenticated", GENERIC_AUTH)
        if row["drev"] is not None or row["revoked_ms"] is not None:
            raise ApiError("unauthenticated", GENERIC_AUTH)
        if row["expires_ms"] <= now_ms:
            raise ApiError("session_expired", "The access token expired; refresh it.")
        return Principal(row["device_id"], row["name"], row["expires_ms"], h[:8])

    # ---- internals ---------------------------------------------------------------------------------------
    def _issue(self, c: sqlite3.Connection, device_id: str, cap_ms: int, now_ms: int, *, generation: int,
               parent: str | None) -> TokenPair:
        access = ACCESS_PREFIX + secrets.token_urlsafe(32)
        refresh = REFRESH_PREFIX + secrets.token_urlsafe(32)
        a_exp = min(now_ms + self.access_ttl_ms, cap_ms)
        r_exp = min(now_ms + self.refresh_ttl_ms, cap_ms)
        c.execute("INSERT INTO access_tokens(token_hash, device_id, created_ms, expires_ms) VALUES (?,?,?,?)",
                  (token_hash(access), device_id, now_ms, a_exp))
        c.execute("INSERT INTO refresh_tokens(token_hash, device_id, generation, parent_hash, created_ms, expires_ms, "
                  "state) VALUES (?,?,?,?,?,?, 'active')",
                  (token_hash(refresh), device_id, generation, parent, now_ms, r_exp))
        return TokenPair(access, a_exp, refresh, r_exp, device_id)

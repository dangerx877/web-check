import pyotp
import pytest

from webcheck_pro.platform.security import (AuthenticationError, PasswordPolicyError, PermissionDenied, Principal,
                                            permission_matches)

PW = "Correct-Horse-42"


class FakeClock:
    def __init__(self, t=1_900_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_password_policy_and_argon2(platform):
    sec = platform.security
    assert sec.check_password_policy("short") != []
    assert sec.check_password_policy("password1234") != []
    assert sec.check_password_policy("aaaaaaaaaaaaaaa") != []
    assert sec.check_password_policy("alice-is-great-99", "alice") != []
    assert sec.check_password_policy(PW, "bob") == []
    h = sec.hash_password(PW)
    assert h.startswith("$argon2id$") and sec.verify_password(h, PW) and not sec.verify_password(h, PW + "x")
    assert not sec.verify_password("not-a-hash", PW)
    with pytest.raises(PasswordPolicyError):
        sec.create_user("weak", "123")


def test_users_roles_rbac(platform):
    sec = platform.security
    assert not sec.has_users()
    sec.bootstrap_admin("Admin", PW)
    with pytest.raises(ValueError):
        sec.bootstrap_admin("second", PW)
    sec.create_user("ann", PW, ["analyst"])
    sec.create_user("aud", PW, ["auditor"])
    sec.create_user("vic", PW)
    with pytest.raises(ValueError):
        sec.create_user("ann", PW)
    with pytest.raises(ValueError):
        sec.create_user("x", PW, ["nope"])
    admin = sec.authenticate("ADMIN", PW)
    assert admin.has("anything:at-all") and admin.roles == ("admin",)
    ann = sec.authenticate("ann", PW)
    assert ann.has("crawl:run") and ann.has("vuln:manage") and not ann.has("users:manage")
    aud = sec.authenticate("aud", PW)
    assert aud.has("audit:read") and aud.has("data:read") and not aud.has("scan:run")
    vic = sec.authenticate("vic", PW)
    assert vic.has("data:read") and not vic.has("data:export")
    with pytest.raises(PermissionDenied):
        vic.require("data:delete")
    sec.register_permission("crawl:schedule", "Schedule crawls", roles=["analyst"])
    sec.sync_roles()
    assert sec.authenticate("ann", PW).has("crawl:schedule")
    sec.set_roles("vic", ["viewer", "auditor"])
    assert sec.authenticate("vic", PW).has("audit:read")
    with pytest.raises(ValueError, match="last active admin"):
        sec.set_roles("admin", ["viewer"])
    with pytest.raises(ValueError, match="last active admin"):
        sec.delete_user("admin")
    sec.set_active("vic", False)
    with pytest.raises(AuthenticationError) as ei:
        sec.authenticate("vic", PW)
    assert ei.value.reason == "disabled"
    sec.create_role("reader-plus", ["data:read", "data:export"])
    sec.set_roles("vic", ["reader-plus"])
    assert [r for r, in [(x.name,) for x in sec.list_roles()]].count("reader-plus") == 1
    assert {u.username for u, _ in sec.list_users()} == {"admin", "ann", "aud", "vic"}
    sec.delete_user("aud")
    assert sec.get_user("aud") is None


def test_permission_patterns():
    assert permission_matches(["*"], "x:y")
    assert permission_matches(["vuln:*"], "vuln:manage") and not permission_matches(["vuln:*"], "crawl:run")
    assert permission_matches(["data:read"], "data:read") and not permission_matches(["data:read"], "data:readx")
    assert Principal.system().has("users:manage")


def test_lockout_and_unlock(platform):
    sec = platform.security
    clock = FakeClock()
    sec.clock = clock
    sec.create_user("lou", PW)
    for _ in range(platform.config.security.max_failed_logins):
        with pytest.raises(AuthenticationError) as ei:
            sec.authenticate("lou", "wrong-password")
        assert ei.value.reason == "invalid_credentials"
    with pytest.raises(AuthenticationError) as ei:
        sec.authenticate("lou", PW)                      # correct password, but locked
    assert ei.value.reason == "locked"
    clock.t += platform.config.security.lockout_minutes * 60 + 1
    assert sec.authenticate("lou", PW).username == "lou"
    for _ in range(platform.config.security.max_failed_logins):
        with pytest.raises(AuthenticationError):
            sec.authenticate("lou", "wrong")
    sec.unlock("lou")
    assert sec.authenticate("lou", PW)
    with pytest.raises(AuthenticationError) as ei:
        sec.authenticate("nobody", PW)
    assert ei.value.reason == "invalid_credentials"
    with pytest.raises(AuthenticationError):
        sec.authenticate("bad user!", PW)
    assert any(e.details.get("reason") == "locked" for e in platform.audit.query(action="auth.failure"))


def test_totp_mfa_replay_and_recovery_codes(platform):
    sec = platform.security
    clock = FakeClock()
    sec.clock = clock
    sec.create_user("mia", PW)
    enr = sec.begin_mfa_enrolment("mia")
    assert enr.provisioning_uri.startswith("otpauth://totp/") and "WebCheck" in enr.provisioning_uri
    totp = pyotp.TOTP(enr.secret)
    with pytest.raises(AuthenticationError):
        sec.confirm_mfa("mia", "000000" if totp.at(clock.t) != "000000" else "111111")
    codes = sec.confirm_mfa("mia", totp.at(clock.t))
    assert len(codes) == 10 and len(set(codes)) == 10
    with platform.db.connect() as c:
        from sqlalchemy import text
        raw = c.execute(text("SELECT mfa_secret FROM users WHERE username='mia'")).scalar_one()
    assert enr.secret not in raw
    with pytest.raises(AuthenticationError) as ei:
        sec.authenticate("mia", PW)
    assert ei.value.reason == "mfa_required"
    clock.t += 30
    code = totp.at(clock.t)
    assert sec.authenticate("mia", PW, code).username == "mia"
    with pytest.raises(AuthenticationError) as ei:       # same code again: replay
        sec.authenticate("mia", PW, code)
    assert ei.value.reason == "mfa_invalid"
    clock.t += 30
    assert sec.authenticate("mia", PW, totp.at(clock.t - 30 + 60))  # +1 step drift accepted
    clock.t += 300
    with pytest.raises(AuthenticationError):
        sec.authenticate("mia", PW, totp.at(clock.t - 120))          # too old
    assert sec.authenticate("mia", PW, recovery_code=codes[0].upper()).username == "mia"
    with pytest.raises(AuthenticationError):
        sec.authenticate("mia", PW, recovery_code=codes[0])
    new_codes = sec.regenerate_recovery_codes("mia")
    with pytest.raises(AuthenticationError):
        sec.authenticate("mia", PW, recovery_code=codes[1])
    assert sec.authenticate("mia", PW, recovery_code=new_codes[1])
    sec.disable_mfa("mia")
    assert sec.authenticate("mia", PW)


def test_mfa_required_flag(platform):
    platform.config.security.mfa_required = True
    platform.security.create_user("nora", PW)
    assert platform.security.authenticate("nora", PW).needs_mfa_enrolment is True


def test_api_tokens(platform):
    sec = platform.security
    clock = FakeClock()
    sec.clock = clock
    sec.create_user("tom", PW, ["analyst"])
    token, t = sec.create_token("tom", "ci", scopes=["scan:run", "users:manage"], expires_days=1)
    assert token.startswith("wcp_")
    with platform.db.connect() as c:
        from sqlalchemy import text
        stored = c.execute(text("SELECT token_hash FROM api_tokens")).scalar_one()
    assert token not in stored and len(stored) == 64
    p = sec.authenticate_token(token)
    assert p.via == "token" and p.has("scan:run")
    assert not p.has("users:manage")          # scope beyond the user's permissions is dropped
    assert not p.has("crawl:run")             # outside the token scope
    full, _ = sec.create_token("tom", expires_days=0)
    assert sec.authenticate_token(full).has("crawl:run")
    for bad in ("", "wcp_nothex_xxx", token[:-1] + ("A" if token[-1] != "A" else "B")):
        with pytest.raises(AuthenticationError):
            sec.authenticate_token(bad)
    clock.t += 2 * 86400
    with pytest.raises(AuthenticationError):
        sec.authenticate_token(token)          # expired
    assert sec.authenticate_token(full)
    assert sec.revoke_token(sec.list_tokens("tom")[1].id) is True
    with pytest.raises(AuthenticationError):
        sec.authenticate_token(full)
    assert len(sec.list_tokens()) == 2


def test_local_principal(platform):
    p = platform.security.local_principal()
    assert p.via == "local" and p.has("settings:manage")

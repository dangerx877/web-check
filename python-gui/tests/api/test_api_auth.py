"""Authentication: login, MFA (one/two step, recovery codes), lockout, refresh rotation + reuse detection,
logout, password change, API token scopes, MFA enrolment (QR), enrol-only sessions, step-up."""

from __future__ import annotations

from api_helpers import PASSWORD, totp_at


def _enrol(api, clock, name):
    h = api.headers(name)
    r = api.post("/auth/mfa/enrol", headers=h)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    assert r.json()["provisioning_uri"].startswith("otpauth://totp/")
    png = api.get("/auth/mfa/qr.png", headers=h)
    assert png.status_code == 200 and png.headers["content-type"] == "image/png" and png.content[:8] == b"\x89PNG\r\n\x1a\n"
    clock.advance()
    r = api.post("/auth/mfa/confirm", headers=h, json={"code": totp_at(secret, clock())})
    assert r.status_code == 200, r.text
    codes = r.json()["recovery_codes"]
    assert len(codes) == 10
    return secret, codes


def test_login_and_me(api):
    api.user("alice", ["analyst"])
    tok = api.login("alice")
    assert tok["status"] == "ok" and tok["token_type"] == "bearer" and tok["refresh_token"].startswith("wcpr_")
    me = api.get("/auth/me", headers={"Authorization": "Bearer " + tok["access_token"]}).json()
    assert me["username"] == "alice" and "scan:run" in me["permissions"] and me["via"] == "password"


def test_bad_password_problem_json(api):
    api.user("bob", ["viewer"])
    r = api.post("/auth/login", json={"username": "bob", "password": "wrong-password-1"})
    assert r.status_code == 401
    assert r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    assert body["reason"] == "invalid_credentials" and body["status"] == 401 and body["request_id"]
    assert api.get("/auth/me").status_code == 401
    assert api.get("/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401


def test_lockout(api):
    api.user("carol", ["viewer"])
    n = api.p.config.security.max_failed_logins
    for _ in range(n):
        api.post("/auth/login", json={"username": "carol", "password": "nope-nope-nope"})
    r = api.post("/auth/login", json={"username": "carol", "password": PASSWORD})
    assert r.status_code == 423 and r.json()["reason"] == "locked"


def test_mfa_two_step_and_single_step(api, clock):
    api.user("dave", ["viewer"])
    secret, codes = _enrol(api, clock, "dave")
    r = api.post("/auth/login", json={"username": "dave", "password": PASSWORD})
    assert r.status_code == 200 and r.json()["status"] == "mfa_required"
    ch = r.json()["challenge_token"]
    assert r.json().get("access_token") is None
    clock.advance()
    bad = api.post("/auth/login/mfa", json={"challenge_token": ch, "totp": "000000"})
    assert bad.status_code == 401 and bad.json()["reason"] == "mfa_invalid"
    ok = api.post("/auth/login/mfa", json={"challenge_token": ch, "totp": totp_at(secret, clock())})
    assert ok.status_code == 200 and ok.json()["access_token"]
    # challenge is single use
    clock.advance()
    again = api.post("/auth/login/mfa", json={"challenge_token": ch, "totp": totp_at(secret, clock())})
    assert again.status_code == 401
    # same-step login with totp
    clock.advance()
    tok = api.login("dave", totp=totp_at(secret, clock()))
    assert tok["access_token"]
    # recovery code via challenge
    ch2 = api.post("/auth/login", json={"username": "dave", "password": PASSWORD}).json()["challenge_token"]
    rc = api.post("/auth/login/mfa", json={"challenge_token": ch2, "recovery_code": codes[0]})
    assert rc.status_code == 200
    ch3 = api.post("/auth/login", json={"username": "dave", "password": PASSWORD}).json()["challenge_token"]
    assert api.post("/auth/login/mfa", json={"challenge_token": ch3, "recovery_code": codes[0]}).status_code == 401


def test_refresh_rotation_and_reuse_detection(api):
    api.user("erin", ["viewer"])
    t1 = api.login("erin")
    r = api.post("/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert r.status_code == 200
    t2 = r.json()
    assert t2["refresh_token"] != t1["refresh_token"]
    h2 = {"Authorization": "Bearer " + t2["access_token"]}
    assert api.get("/auth/me", headers=h2).status_code == 200
    # replaying the rotated token = theft -> whole family revoked
    assert api.post("/auth/refresh", json={"refresh_token": t1["refresh_token"]}).status_code == 401
    assert api.post("/auth/refresh", json={"refresh_token": t2["refresh_token"]}).status_code == 401
    assert api.get("/auth/me", headers=h2).status_code == 401
    assert api.p.audit.query(action="auth.refresh_reuse")


def test_logout_revokes_session(api):
    api.user("frank", ["viewer"])
    t = api.login("frank")
    h = {"Authorization": "Bearer " + t["access_token"]}
    assert api.post("/auth/logout", headers=h, json={}).status_code == 200
    assert api.get("/auth/me", headers=h).status_code == 401
    assert api.post("/auth/refresh", json={"refresh_token": t["refresh_token"]}).status_code == 401


def test_password_change_revokes_tokens(api):
    api.user("gina", ["viewer"])
    h = api.headers("gina")
    r = api.post("/auth/password", headers=h, json={"current_password": "wrong", "new_password": "Another-Pass-77!"})
    assert r.status_code == 401
    r = api.post("/auth/password", headers=h, json={"current_password": PASSWORD, "new_password": "Another-Pass-77!"})
    assert r.status_code == 200
    assert api.get("/auth/me", headers=h).status_code == 401
    api.login("gina", "Another-Pass-77!")


def test_api_token_scopes(api):
    api.user("hank", ["analyst"])
    h = api.headers("hank")
    r = api.post("/tokens", headers=h, json={"name": "ci", "scopes": ["data:read"]})
    assert r.status_code == 201, r.text
    tok = r.json()["token"]
    th = {"Authorization": "Bearer " + tok}
    assert api.get("/jobs", headers=th).status_code == 200
    assert api.post("/scans", headers=th, json={"target": "https://example.com"}).status_code == 403
    # tokens cannot mint tokens or step up; cannot grant scopes the user lacks
    assert api.post("/tokens", headers=th, json={"name": "x"}).status_code == 403
    assert api.post("/tokens", headers=h, json={"name": "x", "scopes": ["users:manage"]}).status_code == 403
    tid = r.json()["id"]
    listed = api.get("/tokens", headers=h).json()
    assert any(t["id"] == tid for t in listed) and all("token" not in t for t in listed)
    assert api.c.delete(f"/api/v1/tokens/{tid}", headers=h).status_code == 200
    assert api.get("/jobs", headers=th).status_code == 401


def test_mfa_required_gives_enrol_only_session(api, clock):
    api.p.config.security.mfa_required = True
    api.user("ivy", ["analyst"])
    t = api.login("ivy")
    assert t["mfa_enrolment_required"] is True
    h = {"Authorization": "Bearer " + t["access_token"]}
    r = api.get("/jobs", headers=h)
    assert r.status_code == 403 and r.json()["type"].endswith("mfa-enrolment-required")
    assert api.get("/auth/me", headers=h).status_code == 200
    _enrol(api, clock, "ivy")
    api.p.config.security.mfa_required = False


def test_step_up_required_for_dangerous_operations(api, clock):
    api.user("root1", ["admin"])
    api.user("victim", ["viewer"])
    h = api.headers("root1")
    r = api.c.delete("/api/v1/users/victim", headers=h)
    assert r.status_code == 403 and r.json()["type"].endswith("step-up-required")
    bad = api.post("/auth/step-up", headers=h, json={"password": "wrong"})
    assert bad.status_code == 401
    su = api.post("/auth/step-up", headers=h, json={"password": PASSWORD})
    assert su.status_code == 200
    r = api.c.delete("/api/v1/users/victim", headers={**h, "X-Step-Up-Token": su.json()["step_up_token"]})
    assert r.status_code == 200
    # backup restore needs step-up too, and the step-up token is bound to the session
    other = api.headers("root1")
    b = api.post("/backups", headers=h, json={"encrypt": False}).json()["name"]
    r = api.post(f"/backups/{b}/restore", headers={**other, "X-Step-Up-Token": su.json()["step_up_token"]}, json={})
    assert r.status_code == 403
    r = api.get(f"/backups/{b}/download", headers=h)
    assert r.status_code == 403


def test_step_up_with_mfa_needs_code(api, clock):
    api.user("mfaadmin", ["admin"])
    secret, _ = _enrol(api, clock, "mfaadmin")
    clock.advance()
    h = {"Authorization": "Bearer " + api.login("mfaadmin", totp=totp_at(secret, clock()))["access_token"]}
    assert api.post("/auth/step-up", headers=h, json={"password": PASSWORD}).status_code == 401
    clock.advance()
    r = api.post("/auth/step-up", headers=h, json={"password": PASSWORD, "totp": totp_at(secret, clock())})
    assert r.status_code == 200
    b = api.post("/backups", headers=h, json={"encrypt": False}).json()["name"]
    v = api.post(f"/backups/{b}/verify", headers=h, json={})
    assert v.status_code == 200 and v.json()["ok"] is True
    d = api.get(f"/backups/{b}/download", headers={**h, "X-Step-Up-Token": r.json()["step_up_token"]})
    assert d.status_code == 200 and len(d.content) > 100

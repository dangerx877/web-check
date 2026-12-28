import datetime as dt
import io

from minutelens_api import admin
from minutelens_api.auth import new_enrollment_code, normalize_code, token_hash

from .conftest import enroll


async def test_enroll_once_and_code_reuse_rejected(client, core):
    code, _ = core.auth.create_enrollment_code("Phone", core.now_ms())
    r = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": "Galaxy"})
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"access_token", "access_expires_at", "refresh_token", "refresh_expires_at", "device_id"}
    assert body["access_token"].startswith("mla_") and body["refresh_token"].startswith("mlr_")
    assert body["access_expires_at"] == "2026-03-09T14:25:00Z"           # 15 min
    assert body["refresh_expires_at"] == "2026-04-08T14:10:00Z"          # 30 days
    r2 = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": "Galaxy"})
    assert r2.status_code == 401 and r2.json()["error"]["code"] == "unauthenticated"


async def test_unknown_used_expired_codes_same_error(client, core, clock):
    code, _ = core.auth.create_enrollment_code("Phone", core.now_ms())
    clock.advance(minutes=10, seconds=1)
    expired = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": "x"})
    unknown = await client.post("/v1/auth/enroll", json={"enrollment_code": new_enrollment_code(), "device_name": "x"})
    garbage = await client.post("/v1/auth/enroll", json={"enrollment_code": "123456", "device_name": "x"})
    assert expired.status_code == unknown.status_code == garbage.status_code == 401
    assert expired.json() == unknown.json() == garbage.json()


def test_code_format_entropy_and_normalization():
    c = new_enrollment_code()
    assert len(c) == 23 and c.count("-") == 3            # 20 Crockford chars = 100 bits
    assert normalize_code(c.lower().replace("-", " ")) == c
    assert normalize_code("ML1-" + c) == c


async def test_secrets_stored_only_as_hashes(client, core):
    code, _ = core.auth.create_enrollment_code("Phone", core.now_ms())
    r = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": "x"})
    t = r.json()
    dump = "\n".join(core.db.conn.iterdump())
    for secret in (code, t["access_token"], t["refresh_token"]):
        assert secret not in dump
    assert token_hash(t["access_token"]) in dump


async def test_max_three_outstanding_codes(core):
    import pytest
    from minutelens_api.errors import ApiError
    for _ in range(3):
        core.auth.create_enrollment_code("p", core.now_ms())
    with pytest.raises(ApiError):
        core.auth.create_enrollment_code("p", core.now_ms())
    assert core.auth.revoke_codes(core.now_ms()) == 3
    core.auth.create_enrollment_code("p", core.now_ms())


async def test_refresh_rotation_and_reuse_detection(client, core, clock):
    t1 = await enroll(client, core)
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert r.status_code == 200
    t2 = r.json()
    assert t2["refresh_token"] != t1["refresh_token"] and t2["access_token"] != t1["access_token"]
    # Within 30 s the immediately-previous token returns the same pair (race grace, SR-03).
    clock.advance(seconds=10)
    again = await client.post("/v1/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert again.status_code == 200 and again.json() == t2
    # Rotate again; then replaying the first token (older generation) revokes the device.
    clock.advance(seconds=5)
    t3 = (await client.post("/v1/auth/refresh", json={"refresh_token": t2["refresh_token"]})).json()
    reuse = await client.post("/v1/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert reuse.status_code == 401 and reuse.json()["error"]["code"] == "unauthenticated"
    for tok in (t3["access_token"], t2["access_token"]):
        r = await client.get("/v1/status", headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t3["refresh_token"]})
    assert r.status_code == 401


async def test_reuse_after_grace_window_revokes(client, core, clock):
    t1 = await enroll(client, core)
    t2 = (await client.post("/v1/auth/refresh", json={"refresh_token": t1["refresh_token"]})).json()
    clock.advance(seconds=31)
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t1["refresh_token"]})
    assert r.status_code == 401
    r = await client.get("/v1/status", headers={"Authorization": f"Bearer {t2['access_token']}"})
    assert r.status_code == 401


async def test_expired_access_is_session_expired_then_refresh_works(client, core, clock):
    t = await enroll(client, core)
    clock.advance(minutes=15, seconds=1)
    r = await client.get("/v1/status", headers={"Authorization": f"Bearer {t['access_token']}"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_expired"
    assert r.headers["www-authenticate"].startswith("Bearer")
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t["refresh_token"]})
    assert r.status_code == 200
    r = await client.get("/v1/status", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert r.status_code == 200


async def test_refresh_expiry_sliding_and_absolute_cap(client, core, clock):
    t = await enroll(client, core)
    clock.advance(days=31)
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t["refresh_token"]})
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_expired"
    # Sliding: refreshing every 20 days keeps it alive, but never past 90 days from enrollment.
    t = await enroll(client, core)
    for _ in range(4):
        clock.advance(days=20)
        r = await client.post("/v1/auth/refresh", json={"refresh_token": t["refresh_token"]})
        assert r.status_code == 200, r.text
        t = r.json()
    clock.advance(days=11)       # day 91
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t["refresh_token"]})
    assert r.status_code == 401 and r.json()["error"]["code"] == "session_expired"


async def test_logout_revokes_tokens(client, core):
    t = await enroll(client, core)
    h = {"Authorization": f"Bearer {t['access_token']}"}
    assert (await client.post("/v1/auth/logout", headers=h)).status_code == 204
    r = await client.get("/v1/status", headers=h)
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t["refresh_token"]})
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthenticated"


async def test_admin_cli_enroll_list_revoke(client, core, settings):
    out = io.StringIO()
    settings.public_url = "https://ml.example.ts.net"
    assert admin.main(["enroll", "--name", "Galaxy \x1b[31mS24"], settings=settings, out=out) == 2
    assert "\x1b" not in out.getvalue()                        # non-printable names refused, nothing echoed raw
    out = io.StringIO()
    assert admin.main(["enroll", "--name", "Galaxy S24"], settings=settings, out=out) == 0
    text = out.getvalue()
    code = next(line.split(": ", 1)[1] for line in text.splitlines() if line.startswith("Code: "))
    assert "Enrollment string: https://ml.example.ts.net/#ML1-" + code in text
    r = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": "S24"})
    assert r.status_code == 200
    t = r.json()
    out = io.StringIO()
    admin.main(["list"], settings=settings, out=out)
    assert t["device_id"] in out.getvalue() and "active" in out.getvalue()
    assert admin.main(["revoke", t["device_id"]], settings=settings, out=io.StringIO()) == 0
    r = await client.get("/v1/status", headers={"Authorization": f"Bearer {t['access_token']}"})
    assert r.status_code == 401
    t2 = await enroll(client, core)
    assert admin.main(["revoke", "--all", "--yes"], settings=settings, out=io.StringIO()) == 0
    r = await client.post("/v1/auth/refresh", json={"refresh_token": t2["refresh_token"]})
    assert r.status_code == 401


async def test_enroll_rate_limited_per_ip(client, core, app):
    from minutelens_api.ratelimit import TokenBuckets
    app.state.limiters["enroll_ip"].__init__(5, 5 / 60)
    codes = []
    for i in range(6):
        r = await client.post("/v1/auth/enroll", json={"enrollment_code": new_enrollment_code(), "device_name": "x"})
        codes.append(r.status_code)
    assert codes[:5] == [401] * 5 and codes[5] == 429
    assert int(r.headers["retry-after"]) >= 1
    assert r.json()["error"]["code"] == "rate_limited"
    assert isinstance(TokenBuckets, type)


async def test_unknown_json_fields_rejected(client):
    r = await client.post("/v1/auth/enroll", json={"enrollment_code": "x" * 20, "device_name": "x", "admin": True})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_input"


async def test_device_name_validation(client, core):
    code, _ = core.auth.create_enrollment_code("p", core.now_ms())
    r = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": "bad\x07name"})
    assert r.status_code == 400
    r = await client.post("/v1/auth/enroll", json={"enrollment_code": code, "device_name": "x" * 65})
    assert r.status_code == 400

"""Regression tests for the OWASP API Security Top 10 (2023) / ASVS audit of the REST API
(docs/improvements/17-api.md): object-level access to jobs, privilege escalation through user
administration, refresh-token rotation, JWT key handling, X-Forwarded-For spoofing, mass assignment,
SSE stream limits and re-authorization, OpenAPI error documentation."""

from __future__ import annotations

import asyncio
import json
import threading
import time

import jwt
import pytest
from api_helpers import PASSWORD, build_app


# ------------------------------------------------------------------ helpers --
def _tok(api, name):
    return api.login(name)


def _h(tok):
    return {"Authorization": "Bearer " + tok["access_token"]}


def _custom_role(api, name, perms):
    api.p.security.create_role(name, perms, "test role")


# ------------------------------------------- API1/API5: job object access --
@pytest.fixture
def jobs_api(api):
    api.user("adm", ["admin"])
    api.user("vw", ["viewer"])          # data:read, research:read, vuln:read; no ai:use, no backup:manage
    p = api.p
    ids = {
        "ai": p.jobs.enqueue("ai.ask", {"question": "secret question"}, created_by="adm"),
        "backup": p.jobs.enqueue("platform.backup", {"label": "x"}, created_by="adm"),
        "research": p.jobs.enqueue("research.search", {"q": "acme"}, created_by="adm"),
        "crawl": p.jobs.enqueue("crawler.crawl", {"url": "https://example.invalid"}, created_by="adm"),
    }
    api.ids = ids
    return api


def test_viewer_cannot_read_jobs_of_domains_it_lacks(jobs_api):
    api = jobs_api
    vh = api.headers("vw")
    for key in ("ai", "backup"):
        jid = api.ids[key]
        assert api.get(f"/jobs/{jid}", headers=vh).status_code == 404, key
        assert api.get(f"/jobs/{jid}/events", headers=vh).status_code == 404, key
        assert api.post(f"/jobs/{jid}/cancel", headers=vh).status_code == 404, key
    for key in ("research", "crawl"):
        assert api.get(f"/jobs/{api.ids[key]}", headers=vh).status_code == 200, key
    listed = {j["id"] for j in api.get("/jobs?limit=500", headers=vh).json()["items"]}
    assert api.ids["ai"] not in listed and api.ids["backup"] not in listed
    assert api.ids["research"] in listed and api.ids["crawl"] in listed
    total = api.get("/jobs", headers=vh).json()["total"]
    assert total == len(listed)                     # total counts only visible jobs (no side channel)
    # wildcard kind filter cannot be used to reach hidden kinds either
    assert api.get("/jobs?kind=ai.*", headers=vh).json()["items"] == []
    kinds = {k["kind"] for k in api.get("/jobs/kinds", headers=vh).json()}
    assert not any(k.startswith(("ai.", "platform.backup")) for k in kinds)


def test_admin_sees_every_job(jobs_api):
    api = jobs_api
    ah = api.headers("adm")
    for jid in api.ids.values():
        assert api.get(f"/jobs/{jid}", headers=ah).status_code == 200
    listed = {j["id"] for j in api.get("/jobs?limit=500", headers=ah).json()["items"]}
    assert set(api.ids.values()) <= listed


def test_scoped_api_token_limited_to_its_scopes(jobs_api):
    api = jobs_api
    tok, _ = api.p.security.create_token("adm", "ro", scopes=["data:read"])
    h = {"Authorization": "Bearer " + tok}
    assert api.get(f"/jobs/{api.ids['research']}", headers=h).status_code == 404     # needs research:read
    assert api.get(f"/jobs/{api.ids['crawl']}", headers=h).status_code == 200


def test_job_export_checks_kind_permission(jobs_api):
    api = jobs_api
    p = api.p
    from sqlalchemy import update

    from webcheck_pro.platform.jobs import Job
    with p.db.session_scope() as s:
        s.execute(update(Job).where(Job.id == api.ids["ai"]).values(status="succeeded", result={"answer": "x"}))
    api.user("exp", ["viewer"])
    _custom_role(api, "viewer_export", ["data:read", "data:export"])
    p.security.set_roles("exp", ["viewer", "viewer_export"])
    eh = api.headers("exp")
    assert api.get(f"/exports/jobs/{api.ids['ai']}?format=json", headers=eh).status_code == 404
    assert api.get(f"/exports/jobs/{api.ids['ai']}?format=json", headers=api.headers("adm")).status_code == 200


# ----------------------------------------------- API5: privilege escalation --
@pytest.fixture
def mgr_api(api):
    _custom_role(api, "usermgr", ["users:manage", "data:read", "research:read", "vuln:read"])
    api.user("mgr", ["usermgr"])
    api.user("root", ["admin"])
    api.user("plain", ["viewer"])
    api.mh = api.headers("mgr")
    return api


def test_user_manager_cannot_grant_admin(mgr_api):
    api, h = mgr_api, mgr_api.mh
    r = api.post("/users", headers=h, json={"username": "evil", "password": PASSWORD, "roles": ["admin"]})
    assert r.status_code == 403 and r.json()["type"].endswith("privilege-escalation")
    assert api.p.security.get_user("evil") is None
    r = api.c.patch("/api/v1/users/mgr", headers=h, json={"roles": ["admin"]})
    assert r.status_code == 403
    assert "admin" not in api.p.security.user_roles(api.p.security.get_user("mgr").id)
    # roles within the manager's own permissions are fine
    r = api.post("/users", headers=h, json={"username": "newviewer", "password": PASSWORD, "roles": ["viewer"]})
    assert r.status_code == 201, r.text


def test_user_manager_cannot_take_over_admin_account(mgr_api):
    api, h = mgr_api, mgr_api.mh
    r = api.post("/users/root/password", headers=h, json={"new_password": "Another-Strong-Pass-99"})
    assert r.status_code == 403
    assert api.login("root")["status"] == "ok"                       # password unchanged
    assert api.c.patch("/api/v1/users/root", headers=h, json={"is_active": False}).status_code == 403
    assert api.post("/users/root/unlock", headers=h).status_code == 403
    r = api.post("/tokens", headers=h, json={"name": "steal", "username": "root"})
    assert r.status_code == 403 and "token" not in r.json()
    # a token for root restricted to scopes the manager holds is acceptable
    r = api.post("/tokens", headers=h, json={"name": "ro", "username": "root", "scopes": ["data:read"]})
    assert r.status_code == 201, r.text
    # managing a less privileged user works
    r = api.post("/users/plain/password", headers=h, json={"new_password": "Another-Strong-Pass-99"})
    assert r.status_code == 200, r.text


def test_user_manager_cannot_define_powerful_roles(mgr_api):
    api, h = mgr_api, mgr_api.mh
    r = api.c.put("/api/v1/roles/super", headers=h, json={"permissions": ["*"]})
    assert r.status_code == 403
    r = api.c.put("/api/v1/roles/backup_ops", headers=h, json={"permissions": ["backup:manage"]})
    assert r.status_code == 403
    _custom_role(api, "ops", ["backup:manage"])
    r = api.c.put("/api/v1/roles/ops", headers=h, json={"permissions": ["data:read"]})
    assert r.status_code == 403                                     # cannot redefine a role it could not grant
    r = api.c.put("/api/v1/roles/readers", headers=h, json={"permissions": ["data:read"]})
    assert r.status_code == 200, r.text


def test_admin_unaffected_by_escalation_rules(mgr_api):
    api = mgr_api
    ah = api.headers("root")
    assert api.c.patch("/api/v1/users/mgr", headers=ah, json={"roles": ["admin"]}).status_code == 200
    assert api.c.put("/api/v1/roles/super", headers=ah, json={"permissions": ["*"]}).status_code == 200


# --------------------------------------------- API3: mass assignment / extra --
def test_unknown_request_fields_rejected(mgr_api):
    api = mgr_api
    ah = api.headers("root")
    r = api.c.patch("/api/v1/users/plain", headers=ah, json={"is_active": True, "is_admin": True})
    assert r.status_code == 422 and r.headers["content-type"].startswith("application/problem+json")
    assert any(e["loc"][-1] == "is_admin" for e in r.json()["errors"])
    r = api.post("/auth/login", json={"username": "plain", "password": PASSWORD, "role": "admin"})
    assert r.status_code == 422
    # validation errors never echo submitted values (passwords)
    r = api.post("/auth/login", json={"username": "plain", "password": "hunter2-secret", "x": 1})
    assert "hunter2-secret" not in r.text


# ------------------------------------------------ refresh token handling --
def test_refresh_rejected_after_password_change_outside_api(api):
    """GUI/CLI password changes (platform.security.set_password) must end API sessions too."""
    api.user("pw", ["viewer"])
    tok = api.login("pw")
    api.p.security.set_password("pw", "Brand-New-Password-77", actor="cli")
    r = api.post("/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r.status_code == 401
    assert api.get("/auth/me", headers=_h(tok)).status_code == 401
    # a login with the new password works and can refresh
    t2 = api.login("pw", "Brand-New-Password-77")
    assert api.post("/auth/refresh", json={"refresh_token": t2["refresh_token"]}).status_code == 200


def test_concurrent_refresh_only_one_wins(api):
    api.user("race", ["viewer"])
    tok = api.login("race")
    st = api.c.app.state.wcp
    results: list[str] = []
    barrier = threading.Barrier(6)

    def go():
        barrier.wait()
        try:
            st.auth.refresh(tok["refresh_token"])
            results.append("ok")
        except Exception as e:  # noqa: BLE001
            results.append(type(e).__name__)

    threads = [threading.Thread(target=go) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert results.count("ok") <= 1, results


# ---------------------------------------------------------------- JWT keys --
def test_jwt_algorithm_option_is_validated(sqlite_platform):
    from webcheck_pro.api.options import ApiOptions
    for bad in ("none", "RS256", "ES256", "HS1"):
        with pytest.raises(ValueError):
            ApiOptions.from_platform(sqlite_platform, env={}, jwt_algorithm=bad)
    assert ApiOptions.from_platform(sqlite_platform, env={}, jwt_algorithm="hs512").jwt_algorithm == "HS512"
    with pytest.raises(ValueError):
        ApiOptions.from_platform(sqlite_platform, env={}, access_token_ttl=0)


def test_forged_algorithms_rejected(api):
    api.user("j", ["viewer"])
    tok = api.login("j")
    claims = jwt.decode(tok["access_token"], options={"verify_signature": False})
    key = api.c.app.state.wcp.auth.keys()[0]
    none_tok = jwt.encode(claims, None, algorithm="none")
    assert api.get("/auth/me", headers={"Authorization": "Bearer " + none_tok}).status_code == 401
    hs512 = jwt.encode(claims, key, algorithm="HS512")
    assert api.get("/auth/me", headers={"Authorization": "Bearer " + hs512}).status_code == 401
    expired = jwt.encode({**claims, "exp": int(time.time()) - 60}, key, algorithm="HS256")
    assert api.get("/auth/me", headers={"Authorization": "Bearer " + expired}).status_code == 401
    future = jwt.encode({**claims, "nbf": int(time.time()) + 600}, key, algorithm="HS256")
    assert api.get("/auth/me", headers={"Authorization": "Bearer " + future}).status_code == 401
    no_exp = {k: v for k, v in claims.items() if k != "exp"}
    assert api.get("/auth/me", headers={"Authorization": "Bearer " + jwt.encode(no_exp, key, algorithm="HS256")}
                   ).status_code == 401
    # an access token cannot be used as an MFA challenge or a step-up token
    r = api.post("/auth/login/mfa", json={"challenge_token": tok["access_token"], "totp": "123456"})
    assert r.status_code == 401


def test_previous_key_only_valid_during_grace(api):
    import datetime as _dt

    from sqlalchemy import update

    from webcheck_pro.api.auth import JWT_SECRET_PREVIOUS, rotate_jwt_secret
    from webcheck_pro.platform.crypto import Secret
    api.user("rot", ["viewer"])
    tok = api.login("rot")
    st = api.c.app.state.wcp
    rotate_jwt_secret(api.p, actor="test")
    st.auth.invalidate_key_cache()
    assert api.get("/auth/me", headers=_h(tok)).status_code == 200          # within grace
    old = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=2)
    with api.p.db.session_scope() as s:
        s.execute(update(Secret).where(Secret.name == JWT_SECRET_PREVIOUS).values(updated_at=old))
    st.auth.invalidate_key_cache()
    assert api.get("/auth/me", headers=_h(tok)).status_code == 401          # previous key retired


def test_weak_jwt_secret_rejected(api):
    api.user("sa", ["admin"])
    h = api.headers("sa")
    r = api.c.put("/api/v1/secrets/api.jwt_secret", headers=h, json={"value": "short"})
    assert r.status_code == 422 and r.json()["type"].endswith("weak-secret")
    r = api.c.put("/api/v1/secrets/api.jwt_secret", headers=h, json={"value": "k" * 64})
    assert r.status_code == 200


# --------------------------------------------- X-Forwarded-For spoofing --
def test_forwarded_client_uses_rightmost_untrusted_hop():
    from webcheck_pro.api.middleware import forwarded_client
    assert forwarded_client("6.6.6.6, 203.0.113.7", 1) == "203.0.113.7"
    assert forwarded_client("6.6.6.6, 203.0.113.7, 10.0.0.2", 2) == "203.0.113.7"
    assert forwarded_client("203.0.113.7", 3) == "203.0.113.7"
    assert forwarded_client(" , ", 1) == ""


def test_spoofed_forwarded_for_does_not_bypass_ip_rate_limit(platform):
    from fastapi.testclient import TestClient
    app = build_app(platform, trust_proxy_headers=True, rate_limit_per_ip=0.001, rate_limit_burst=3)
    with TestClient(app) as c:
        codes = [c.get("/api/v1/auth/me", headers={"X-Forwarded-For": f"10.9.{i}.1, 198.51.100.5"}).status_code
                 for i in range(6)]
    assert codes.count(429) >= 3, codes


# ------------------------------------------------------- scans: filtering --
def test_scan_target_filter_counts_correctly(api):
    api.user("sc", ["admin"])
    h = api.headers("sc")
    from webcheck_pro.api.scan_job import KIND
    for i in range(7):
        api.p.jobs.enqueue(KIND, {"target": f"https://site{i}.example", "profile": "passive"}, created_by="sc")
    api.p.jobs.enqueue(KIND, {"target": "https://Wanted.example", "profile": "passive"}, created_by="sc")
    r = api.get("/scans?target=wanted&limit=1", headers=h).json()
    assert r["total"] == 1 and len(r["items"]) == 1 and r["items"][0]["target"] == "https://Wanted.example"
    # LIKE wildcards in the filter are literal
    assert api.get("/scans?target=%25&limit=5", headers=h).json()["total"] == 0
    assert api.get("/scans?status=bogus", headers=h).status_code == 422


# ------------------------------------------------------------ OpenAPI docs --
def test_openapi_documents_problem_errors(sqlite_platform):
    spec = build_app(sqlite_platform).openapi()
    assert "Problem" in spec["components"]["schemas"]
    assert "HTTPValidationError" not in spec["components"]["schemas"]
    me = spec["paths"]["/api/v1/auth/me"]["get"]["responses"]
    for code in ("401", "403", "429"):
        assert me[code]["content"] == {"application/problem+json": {"schema": {"$ref": "#/components/schemas/Problem"}}}
    login = spec["paths"]["/api/v1/auth/login"]["post"]["responses"]
    assert "401" not in login or "security" not in spec["paths"]["/api/v1/auth/login"]["post"]
    assert "422" in login and "413" in login
    assert spec["components"]["schemas"]["UserPatch"].get("additionalProperties") is False


def test_security_headers_on_errors(api):
    r = api.get("/auth/me")
    assert r.status_code == 401
    for h in ("x-content-type-options", "content-security-policy", "cache-control", "x-frame-options",
              "referrer-policy"):
        assert h in r.headers, h
    assert r.headers["cache-control"] == "no-store"


# --------------------------------------------------------------- SSE limits --
class _Stream:
    """Drive the ASGI app directly so a never-ending SSE response can be observed while it runs
    (Starlette's TestClient buffers the whole body)."""

    def __init__(self, app, path, headers):
        self.app, self.path, self.headers = app, path, headers
        self.status = None
        self.chunks: list[bytes] = []
        self.disconnect = asyncio.Event()
        self._sent = False
        self.task = None

    async def _receive(self):
        if not self._sent:
            self._sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await self.disconnect.wait()
        return {"type": "http.disconnect"}

    async def _send(self, msg):
        if msg["type"] == "http.response.start":
            self.status = msg["status"]
        elif msg["type"] == "http.response.body" and msg.get("body"):
            self.chunks.append(msg["body"])

    def start(self):
        path, _, qs = self.path.partition("?")
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
                 "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": qs.encode(),
                 "root_path": "", "server": ("testserver", 80), "client": ("127.0.0.1", 5555),
                 "headers": [(k.lower().encode(), v.encode()) for k, v in self.headers.items()]}
        self.task = asyncio.ensure_future(self.app(scope, self._receive, self._send))
        return self

    async def wait_for(self, needle: bytes, timeout: float = 15.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if needle in b"".join(self.chunks) or (self.task.done() and needle not in b"".join(self.chunks)):
                return needle in b"".join(self.chunks)
            await asyncio.sleep(0.05)
        return False

    async def close(self):
        self.disconnect.set()
        try:
            await asyncio.wait_for(self.task, 10)
        except Exception:  # noqa: BLE001
            self.task.cancel()


def test_sse_stream_limits_and_reauthorization(sqlite_platform):
    p = sqlite_platform
    p.security.create_user("sse", PASSWORD, ["viewer"])
    app = build_app(p, sse_max_streams_per_user=1, sse_auth_recheck_seconds=1)
    st = app.state.wcp
    tok = st.auth.issue(p.security.get_user("sse"), amr=["pwd"])
    hdr = {"Authorization": "Bearer " + tok["access_token"]}
    jid = p.jobs.enqueue("crawler.crawl", {"url": "https://example.invalid"}, created_by="sse")
    path = f"/api/v1/jobs/{jid}/events/stream"

    async def scenario():
        s1 = _Stream(app, path, hdr).start()
        assert await s1.wait_for(b"retry: 2000")
        assert s1.status == 200
        s2 = _Stream(app, path, hdr).start()
        await asyncio.wait_for(s2.task, 10)
        assert s2.status == 429 and b"too-many-streams" in b"".join(s2.chunks)
        # revoking the session closes the open stream at the next re-check
        claims = jwt.decode(tok["access_token"], options={"verify_signature": False})
        await asyncio.to_thread(st.auth.revoke_family, claims["sid"], "logout")
        assert await s1.wait_for(b"event: unauthorized")
        await asyncio.wait_for(s1.task, 10)
        assert st.sse_streams == {}                       # slot released
        # a fresh session may stream again
        t2 = await asyncio.to_thread(st.auth.issue, p.security.get_user("sse"), amr=["pwd"])
        s3 = _Stream(app, path, {"Authorization": "Bearer " + t2["access_token"]}).start()
        assert await s3.wait_for(b"retry: 2000")
        await s3.close()
        assert st.sse_streams == {}

    asyncio.run(scenario())


def test_sse_hidden_job_kind_is_404(sqlite_platform):
    p = sqlite_platform
    p.security.create_user("sse2", PASSWORD, ["viewer"])
    app = build_app(p)
    st = app.state.wcp
    tok = st.auth.issue(p.security.get_user("sse2"), amr=["pwd"])
    jid = p.jobs.enqueue("ai.ask", {"q": "x"}, created_by="admin")

    async def scenario():
        s = _Stream(app, f"/api/v1/jobs/{jid}/events/stream", {"Authorization": "Bearer " + tok["access_token"]})
        s.start()
        await asyncio.wait_for(s.task, 10)
        assert s.status == 404
        body = json.loads(b"".join(s.chunks))
        assert body["status"] == 404

    asyncio.run(scenario())


# ------------------------------------------------------- search namespaces --
def test_search_hides_namespaces_without_permission(api):
    api.user("srch", ["viewer"])
    p = api.p
    p.search.index("research_role", "1", title="Zebulon Quixote – Director", body="zebulon director acme")
    p.search.index("crawl", "https://acme.example/", title="Acme zebulon page", body="zebulon")
    vh = api.headers("srch")
    ns = {h["namespace"] for h in api.get("/search?q=zebulon", headers=vh).json()["items"]}
    assert ns == {"research_role", "crawl"}
    tok, _ = p.security.create_token("srch", "ro", scopes=["data:read"])
    th = {"Authorization": "Bearer " + tok}
    r = api.get("/search?q=zebulon", headers=th).json()
    assert {h["namespace"] for h in r["items"]} == {"crawl"} and r["total"] == 1
    r = api.get("/search?q=zebulon&namespace=research_role", headers=th).json()
    assert r["items"] == [] and r["total"] == 0


def test_audit_action_filter_escapes_like(api):
    api.user("aud", ["admin"])
    h = api.headers("aud")
    p = api.p
    p.audit.record("t", "abcXdef", "x", "1", {})
    p.audit.record("t", "abc_def", "x", "2", {})
    items = api.get("/audit?action=abc_*", headers=h).json()["items"]
    assert {e["action"] for e in items} == {"abc_def"}


def test_cross_origin_resource_policy_header(api):
    assert api.get("/health").headers.get("cross-origin-resource-policy") == "same-origin"

"""RBAC: route walker (no unprotected route), role matrix, audit of state changes, secrets never returned."""

from __future__ import annotations

import pytest

from api_helpers import build_app

ROLES = ("admin", "analyst", "auditor", "viewer")


def _deps(dependant):
    for d in dependant.dependencies:
        yield d.call
        yield from _deps(d)


def test_every_route_declares_access_control(sqlite_platform):
    from fastapi.routing import APIRoute

    from webcheck_pro.api.app import iter_routes
    from webcheck_pro.api.deps import PERM_MARK, PUBLIC_MARK
    app = build_app(sqlite_platform)
    public, missing, checked = [], [], 0
    for path, methods, _ep, route in iter_routes(app):
        if not isinstance(route, APIRoute):
            assert path.startswith("/api/") and ("docs" in path or "redoc" in path or "openapi" in path), path
            continue
        checked += 1
        calls = list(_deps(route.dependant))
        if any(getattr(c, PUBLIC_MARK, False) for c in calls):
            public.append(path)
        elif not any(getattr(c, PERM_MARK, None) for c in calls):
            missing.append(f"{sorted(methods)} {path}")
    assert not missing, f"routes without a permission dependency: {missing}"
    assert checked > 60
    assert sorted(set(public)) == sorted({"/health", "/api/v1/health", "/api/v1/ready", "/api/v1/auth/login",
                                          "/api/v1/auth/login/mfa", "/api/v1/auth/refresh"})


# (method, path, json, roles that must be allowed); every other role must get 403
MATRIX = [
    ("GET", "/jobs", None, ROLES),
    ("GET", "/scans", None, ROLES),
    ("POST", "/scans", {"target": "https://example.invalid", "profile": "passive"}, ("admin", "analyst")),
    ("GET", "/audit", None, ("admin", "auditor")),
    ("GET", "/audit/verify", None, ("admin", "auditor")),
    ("GET", "/users", None, ("admin",)),
    ("POST", "/users", {"username": "newbie", "password": "Very-Long-Pass-9!", "roles": ["viewer"]}, ("admin",)),
    ("GET", "/settings", None, ("admin",)),
    ("GET", "/secrets", None, ("admin",)),
    ("GET", "/privacy/retention", None, ("admin",)),
    ("GET", "/backups", None, ("admin",)),
    ("GET", "/metrics", None, ("admin", "auditor")),
    ("GET", "/search?q=test", None, ROLES),
    ("GET", "/vulnintel/status", None, ROLES),
    ("GET", "/research/status", None, ROLES),
    ("GET", "/ai/status", None, ("admin", "analyst")),
    ("POST", "/exports/table", {"rows": [{"a": 1}], "format": "csv"}, ("admin", "analyst")),
    ("PATCH", "/settings", {"changes": {"http.timeout": 25}}, ("admin",)),
    ("DELETE", "/users/nobody", None, ("admin",)),       # admin: 403 too (step-up) -> checked separately
]


@pytest.mark.parametrize("method,path,body,allowed", MATRIX)
def test_rbac_matrix(roles_api, method, path, body, allowed):
    api = roles_api
    for role in ROLES:
        r = api.c.request(method, "/api/v1" + path, headers=api.hdr[role], json=body)
        if role in allowed and not path.startswith("/users/nobody"):
            assert r.status_code != 403, (role, method, path, r.text)
            assert r.status_code < 500, r.text
        elif role not in allowed:
            assert r.status_code == 403, (role, method, path, r.status_code, r.text)


def test_state_changes_are_audited_with_ip_and_request_id(roles_api):
    api = roles_api
    r = api.c.patch("/api/v1/settings", headers={**api.hdr["admin"], "X-Request-ID": "req-abc-123"},
                    json={"changes": {"http.timeout": 33}})
    assert r.status_code == 200 and r.headers["x-request-id"] == "req-abc-123"
    entries = api.p.audit.query(action="api.request", actor="admin1")
    e = next(e for e in entries if e.details.get("request_id") == "req-abc-123")
    assert e.target_id == "PATCH /api/v1/settings" and e.details["ip"] and e.details["status"] == 200
    assert api.p.audit.query(action="settings.update", actor="admin1")
    # denied attempts are audited too
    api.c.patch("/api/v1/settings", headers=api.hdr["viewer"], json={"changes": {"http.timeout": 1}})
    denied = api.p.audit.query(action="api.request", actor="viewer1")
    assert any(x.details["status"] == 403 for x in denied)
    assert api.get("/audit/verify", headers=api.hdr["auditor"]).json()["ok"] is True


def test_secrets_never_returned(roles_api):
    api = roles_api
    h = api.hdr["admin"]
    assert api.c.put("/api/v1/secrets/connector.nvd.api_key", headers=h,
                     json={"value": "SUPERSECRETVALUE123", "description": "nvd"}).status_code == 200
    r = api.get("/secrets", headers=h)
    assert r.status_code == 200 and "connector.nvd.api_key" in r.text and "SUPERSECRETVALUE123" not in r.text
    assert "SUPERSECRETVALUE123" not in api.get("/settings", headers=h).text
    audit = api.get("/audit?limit=500", headers=h).text
    assert "SUPERSECRETVALUE123" not in audit
    assert api.c.delete("/api/v1/secrets/connector.nvd.api_key", headers=h).status_code == 200
    assert api.c.delete("/api/v1/secrets/connector.nvd.api_key", headers=h).status_code == 404


def test_settings_validation_and_blocked_keys(roles_api):
    api = roles_api
    h = api.hdr["admin"]
    r = api.c.patch("/api/v1/settings", headers=h, json={"changes": {"http.timeout": -1}})
    assert r.status_code == 422 and r.json()["problems"]
    assert api.c.patch("/api/v1/settings", headers=h,
                       json={"changes": {"database.url": "sqlite:///x"}}).status_code == 403
    assert api.c.patch("/api/v1/settings", headers=h,
                       json={"changes": {"general.plugins_extra": ["evil"]}}).status_code == 403


def test_users_admin_flow(roles_api):
    api = roles_api
    h = api.hdr["admin"]
    r = api.post("/users", headers=h, json={"username": "zed", "password": "short", "roles": ["viewer"]})
    assert r.status_code == 422 and r.json()["type"].endswith("password-policy")
    assert api.post("/users", headers=h, json={"username": "zed", "password": "Long-Enough-Pass-5",
                                               "roles": ["viewer"]}).status_code == 201
    assert api.post("/users", headers=h, json={"username": "zed", "password": "Long-Enough-Pass-5"}).status_code == 409
    zh = {"Authorization": "Bearer " + api.login("zed", "Long-Enough-Pass-5")["access_token"]}
    r = api.c.patch("/api/v1/users/zed", headers=h, json={"is_active": False})
    assert r.status_code == 200 and r.json()["is_active"] is False
    assert api.get("/auth/me", headers=zh).status_code == 401
    page = api.get("/users?limit=2&sort=-username", headers=h).json()
    assert page["total"] == 5 and len(page["items"]) == 2 and page["items"][0]["username"] == "zed"
    assert api.get("/users?sort=password_hash", headers=h).status_code == 400
    assert api.c.put("/api/v1/roles/scanner-plus", headers=h,
                     json={"permissions": ["scan:run", "scan:active"], "description": "x"}).status_code == 200
    assert api.c.put("/api/v1/roles/bad", headers=h, json={"permissions": ["nope:nope"]}).status_code == 400


def test_privacy_endpoints(roles_api):
    api = roles_api
    h = api.hdr["admin"]
    c = api.post("/privacy/consents", headers=h, json={"subject": "acme-ceo@example.com", "purpose": "contact"})
    assert c.status_code == 201
    assert api.get("/privacy/consents?subject=acme-ceo@example.com", headers=h).json()["total"] == 1
    assert api.post("/privacy/consents/revoke", headers=h, json={"subject": "acme-ceo@example.com"}).status_code == 200
    r = api.post("/privacy/requests", headers=h, json={"kind": "access", "subject": "acme-ceo@example.com"})
    assert r.status_code == 201
    rid = r.json()["id"]
    ex = api.post(f"/privacy/requests/{rid}/execute", headers=h)
    assert ex.status_code == 200 and ex.json()["status"] == "completed"
    assert api.post(f"/privacy/requests/{rid}/execute", headers=h).status_code == 409
    ret = api.get("/privacy/retention", headers=h).json()
    assert any(x["data_type"] == "jobs" for x in ret)
    assert api.c.put("/api/v1/privacy/retention/jobs", headers=h, json={"days": 10}).json()["days"] == 10
    assert api.post("/privacy/retention/purge", headers=h).status_code == 200


def test_notifications_endpoints(roles_api):
    api = roles_api
    h = api.hdr["admin"]
    api.p.notifications.notify("Test alert", "hello", severity="high", category="vuln.kev", channels=[])
    page = api.get("/notifications", headers=api.hdr["viewer"]).json()
    assert page["total"] >= 1
    assert "desktop" in api.get("/notifications/channels", headers=h).json()
    assert api.post("/notifications/channels/desktop/test", headers=h).status_code == 200
    assert api.post("/notifications/channels/nope/test", headers=h).status_code == 404
    assert api.c.put("/api/v1/notifications/rules", headers=h,
                     json={"rules": [{"category": "*", "min_severity": "bogus", "channels": []}]}).status_code == 422
    ok = api.c.put("/api/v1/notifications/rules", headers=h,
                   json={"rules": [{"category": "vuln.*", "min_severity": "high", "channels": ["desktop"]}]})
    assert ok.status_code == 200
    assert api.post("/notifications/read", headers=h, json={}).status_code == 200


def test_domain_router_not_installed_returns_503(roles_api):
    api = roles_api
    st = api.get("/crawler/status", headers=api.hdr["analyst"]).json()
    assert st["installed"] is False and st["router"] == "generic"
    r = api.post("/crawler/jobs", headers=api.hdr["analyst"], json={"kind": "crawler.crawl"})
    assert r.status_code == 503 and r.json()["type"].endswith("module-not-installed")

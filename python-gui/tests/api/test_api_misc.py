"""Cross-cutting behaviour: security headers, problem+json, rate limiting, body limit, ETags, metrics,
health/readiness, CORS, docs toggle, OpenAPI compatibility snapshot, server bind policy."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api_helpers import PASSWORD, Api, build_app

SNAPSHOT = Path(__file__).with_name("openapi_snapshot.json")


@pytest.fixture
def sapi(sqlite_platform):
    with TestClient(build_app(sqlite_platform)) as c:
        a = Api(sqlite_platform, c)
        a.user("adm", ["admin"])
        a.user("aud", ["auditor"])
        yield a


def test_security_headers_and_request_id(sapi):
    r = sapi.c.get("/api/v1/health")
    h = r.headers
    assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
    assert h["referrer-policy"] == "no-referrer" and "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["cache-control"] == "no-store" and re.fullmatch(r"[0-9a-f]{32}", h["x-request-id"])
    assert "strict-transport-security" not in h
    assert sapi.c.get("/health", headers={"X-Request-ID": "bad id with spaces"}).headers["x-request-id"] != "bad id with spaces"
    docs = sapi.c.get("/api/docs")
    assert docs.status_code == 200 and "cdn.jsdelivr.net" in docs.headers["content-security-policy"]
    assert "access-control-allow-origin" not in sapi.c.get("/api/v1/health", headers={"Origin": "https://evil.example"}).headers


def test_hsts_and_docs_disabled(sqlite_platform):
    with TestClient(build_app(sqlite_platform, behind_tls=True, docs_enabled=False)) as c:
        r = c.get("/api/v1/health")
        assert r.headers["strict-transport-security"].startswith("max-age=")
        assert c.get("/api/docs").status_code == 404 and c.get("/api/openapi.json").status_code == 404


def test_cors_allowlist(sqlite_platform):
    with TestClient(build_app(sqlite_platform, cors_origins=["https://app.example"])) as c:
        ok = c.get("/api/v1/health", headers={"Origin": "https://app.example"})
        assert ok.headers["access-control-allow-origin"] == "https://app.example"
        bad = c.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in bad.headers


def test_problem_json_errors(sapi):
    r = sapi.c.get("/api/v1/nope")
    assert r.status_code == 404 and r.headers["content-type"] == "application/problem+json"
    assert r.json()["instance"] == "/api/v1/nope" and r.json()["request_id"]
    v = sapi.c.post("/api/v1/auth/login", json={"username": ""})
    assert v.status_code == 422 and v.json()["type"].endswith("validation-error") and v.json()["errors"]
    h = sapi.headers("adm")
    q = sapi.c.get("/api/v1/search?q=%22unterminated", headers=h)
    assert q.status_code == 400 and q.json()["type"].endswith("query-syntax")


def test_body_size_limit(sqlite_platform):
    with TestClient(build_app(sqlite_platform, max_body_bytes=1000)) as c:
        r = c.post("/api/v1/auth/login", content=b"x" * 5000, headers={"content-type": "application/json"})
        assert r.status_code == 413 and r.headers["content-type"] == "application/problem+json"

        def gen():
            for _ in range(10):
                yield b"y" * 500
        r = c.post("/api/v1/auth/login", content=gen(), headers={"content-type": "application/json"})
        assert r.status_code == 413


def test_rate_limits(sqlite_platform):
    sqlite_platform.security.create_user("rl", PASSWORD, ["viewer"])
    app = build_app(sqlite_platform, rate_limit_per_ip=0.001, rate_limit_burst=5)
    with TestClient(app) as c:
        codes = [c.get("/api/v1/info").status_code for _ in range(8)]
        assert codes.count(429) >= 3
        r = c.get("/api/v1/info")
        assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
        assert c.get("/api/v1/health").status_code == 200        # probes exempt
    app = build_app(sqlite_platform, login_rate_per_minute=3)
    with TestClient(app) as c:
        codes = [c.post("/api/v1/auth/login", json={"username": "rl", "password": "wrong-pass-x"}).status_code
                 for _ in range(5)]
        assert codes[:3] == [401, 401, 401] and codes[-1] == 429
    app = build_app(sqlite_platform, rate_limit_per_user=0.001, rate_limit_user_burst=2)
    with TestClient(app) as c:
        tok = c.post("/api/v1/auth/login", json={"username": "rl", "password": PASSWORD}).json()["access_token"]
        h = {"Authorization": "Bearer " + tok}
        codes = [c.get("/api/v1/jobs", headers=h).status_code for _ in range(4)]
        assert codes[:2] == [200, 200] and codes[-1] == 429


def test_etag_conditional_get(sapi):
    h = sapi.headers("adm")
    r = sapi.c.get("/api/v1/jobs", headers=h)
    etag = r.headers["etag"]
    assert etag.startswith('W/"')
    r2 = sapi.c.get("/api/v1/jobs", headers={**h, "If-None-Match": etag})
    assert r2.status_code == 304 and r2.content == b""


def test_metrics_format(sapi):
    h = sapi.headers("aud")
    sapi.c.get("/api/v1/jobs", headers=h)
    assert sapi.c.get("/api/v1/metrics").status_code == 401
    r = sapi.c.get("/api/v1/metrics", headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain; version=0.0.4")
    text = r.text
    assert '# TYPE wcp_http_requests_total counter' in text
    assert re.search(r'wcp_http_requests_total\{method="GET",route="/api/v1/jobs",status="200"\} \d+', text)
    assert 'wcp_http_request_duration_seconds_bucket{le="+Inf",method="GET",route="/api/v1/jobs"}' in text
    assert "wcp_jobs{status=\"queued\"}" in text and "wcp_up 1" in text
    sample = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})? -?[0-9.e+Inf-]+$')
    families = set()
    for line in text.strip().splitlines():
        if line.startswith("# TYPE"):
            families.add(line.split()[2])
        elif not line.startswith("#"):
            assert sample.match(line), line
            name = re.split(r"[{ ]", line)[0]
            assert any(name == f or name.startswith(f + "_") for f in families), name


def test_ready_and_health(sapi):
    assert sapi.c.get("/health").json() == {"status": "ok"}
    r = sapi.c.get("/api/v1/ready")
    assert r.status_code == 200 and r.json()["checks"]["database"] == "ok"


def test_export_table_endpoint(sapi):
    h = sapi.headers("adm")
    rows = [{"name": "=HYPERLINK(\"http://x\")", "n": 1}]
    r = sapi.c.post("/api/v1/exports/table", headers=h,
                    json={"rows": rows, "format": "csv", "title": "../../etc/passwd<>"})
    assert r.status_code == 200 and r.content.splitlines()[1].startswith(b"\"'=HYPERLINK")
    cd = r.headers["content-disposition"]
    assert "/" not in cd.split("filename=")[1].split(";")[0] and cd.startswith("attachment;")
    r = sapi.c.post("/api/v1/exports/report", headers=h,
                    json={"format": "xlsx", "report": {"kind": "vuln", "vulnerabilities": [{"cve_id": "CVE-2024-1",
                                                                                             "severity": "high"}]}})
    assert r.status_code == 200 and r.content[:2] == b"PK"


def test_audit_export_and_verify(sapi):
    h = sapi.headers("aud")
    r = sapi.c.get("/api/v1/audit/export?format=jsonl", headers=h)
    assert r.status_code == 200
    lines = [json.loads(x) for x in r.text.splitlines()]
    assert lines and {"entry_hash", "prev_hash"} <= set(lines[0])
    page = sapi.c.get("/api/v1/audit?limit=2&action=user.*", headers=h).json()
    assert page["total"] >= 2 and len(page["items"]) == 2


# ------------------------------------------------------------ OpenAPI --
def test_openapi_compatibility_snapshot(sqlite_platform):
    from webcheck_pro.api.compat import breaking_changes
    spec = build_app(sqlite_platform).openapi()
    json.dumps(spec)
    assert spec["paths"]["/api/v1/scans"]["post"]
    if not SNAPSHOT.exists():          # first run: create the snapshot (commit it)
        SNAPSHOT.write_text(json.dumps(spec, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    old = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    problems = breaking_changes(old, spec)
    assert not problems, "breaking API changes (update tests/api/openapi_snapshot.json only if intended):\n" + \
        "\n".join(problems)


def test_compat_checker_detects_breaks(sqlite_platform):
    import copy

    from webcheck_pro.api.compat import breaking_changes
    spec = build_app(sqlite_platform).openapi()
    assert breaking_changes(spec, spec) == []
    new = copy.deepcopy(spec)
    del new["paths"]["/api/v1/audit/verify"]
    new["paths"]["/api/v1/jobs"]["get"]["parameters"] = [p for p in new["paths"]["/api/v1/jobs"]["get"]["parameters"]
                                                         if p["name"] != "kind"]
    new["paths"]["/api/v1/jobs"]["get"]["parameters"].append({"name": "x", "in": "query", "required": True})
    del new["components"]["schemas"]["JobOut"]["properties"]["progress"]
    probs = "\n".join(breaking_changes(spec, new))
    assert "removed path /api/v1/audit/verify" in probs
    assert "removed query parameter 'kind'" in probs and "new required query parameter 'x'" in probs
    assert "removed response field 'items[].progress'" in probs
    assert "removed response field 'progress'" in probs     # GET /jobs/{id}


def test_server_bind_policy():
    from webcheck_pro.api.server import check_bind, is_loopback
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0")
    assert check_bind("127.0.0.1", False, False) is None
    assert "refusing" in check_bind("0.0.0.0", False, False)
    assert check_bind("0.0.0.0", True, False) is None and check_bind("0.0.0.0", False, True) is None


def test_cli_command_registered_and_rotation(sqlite_platform):
    import argparse

    from webcheck_pro.api.auth import JWT_SECRET, JWT_SECRET_PREVIOUS
    cmd = sqlite_platform.cli.get("api")
    assert cmd is not None
    p = argparse.ArgumentParser()
    cmd.configure(p)
    app = build_app(sqlite_platform)
    with TestClient(app) as c:
        sqlite_platform.security.create_user("rot", PASSWORD, ["viewer"])
        tok = c.post("/api/v1/auth/login", json={"username": "rot", "password": PASSWORD}).json()["access_token"]
        old = sqlite_platform.secrets.get(JWT_SECRET)
        assert cmd.handler(sqlite_platform, p.parse_args(["--rotate-jwt-secret"])) == 0
        assert sqlite_platform.secrets.get(JWT_SECRET_PREVIOUS) == old != sqlite_platform.secrets.get(JWT_SECRET)
        app.state.wcp.auth.invalidate_key_cache()
        assert c.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + tok}).status_code == 200
    assert cmd.handler(sqlite_platform, p.parse_args(["--host", "0.0.0.0", "--port", "1"])) == 2

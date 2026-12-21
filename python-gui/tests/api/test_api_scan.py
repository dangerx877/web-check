"""Scan job end-to-end against the local vulnerable server, SSE event stream, report exports."""

from __future__ import annotations

import io
import json

import pytest

MODULES = ["http_info", "security_headers", "cookies", "sensitive_files"]


def _start(api, h, url, **kw):
    body = {"target": url, "profile": "standard", "modules": MODULES, "use_third_party": False, **kw}
    return api.post("/scans", headers=h, json=body)


def test_scan_end_to_end_with_worker_and_sse(roles_api, vuln_url):
    from webcheck_pro.platform.worker import Worker
    api = roles_api
    h = api.hdr["admin"]
    # analysts may scan, but not private/loopback targets (SSRF protection)
    r = _start(api, api.hdr["analyst"], vuln_url)
    assert r.status_code == 403 and r.json()["permission"] == "scan:private"
    r = _start(api, h, vuln_url)
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    assert r.json()["status"] == "queued" and r.json()["target"] == vuln_url
    worker = Worker(api.p, concurrency=1).start()
    try:
        events = []
        with api.c.stream("GET", f"/api/v1/jobs/{sid}/events/stream", headers=h) as resp:
            assert resp.status_code == 200
            assert resp.headers["content-type"].startswith("text/event-stream")
            cur = {}
            for line in resp.iter_lines():
                if line.startswith("event: "):
                    cur["event"] = line[7:]
                elif line.startswith("data: "):
                    cur["data"] = json.loads(line[6:])
                elif line == "" and cur:
                    events.append(cur)
                    cur = {}
        assert events[-1]["event"] == "end" and events[-1]["data"]["status"] == "succeeded", events[-3:]
        assert any(e["event"] == "progress" for e in events)
    finally:
        worker.stop()
    job = api.get(f"/scans/{sid}", headers=api.hdr["viewer"]).json()
    assert job["status"] == "succeeded" and job["summary"]["findings"] > 0
    rep = api.get(f"/scans/{sid}/report", headers=h).json()
    assert rep["target"].rstrip("/") == vuln_url.rstrip("/") and {r["module"] for r in rep["results"]} == set(MODULES)
    polled = api.get(f"/jobs/{sid}/events?after=0", headers=h).json()
    assert polled and polled[0]["id"] < polled[-1]["id"]
    # exports
    pdf = api.get(f"/scans/{sid}/export?format=pdf", headers=api.hdr["analyst"])
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF") and pdf.headers["content-type"] == "application/pdf"
    assert "attachment;" in pdf.headers["content-disposition"] and ".pdf" in pdf.headers["content-disposition"]
    xl = api.get(f"/scans/{sid}/export?format=xlsx", headers=h)
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(xl.content))
    assert "Findings" in wb.sheetnames and "Metadata" in wb.sheetnames
    csv_ = api.get(f"/scans/{sid}/export?format=csv&bom=true", headers=h)
    assert csv_.content.startswith(b"\xef\xbb\xbf") and csv_.headers["content-type"].startswith("text/csv")
    html = api.get(f"/scans/{sid}/export?format=html", headers=h)
    assert html.status_code == 200 and "sandbox" in html.headers["content-security-policy"]
    assert api.get(f"/scans/{sid}/export?format=exe", headers=h).status_code == 422
    assert api.get(f"/scans/{sid}/export?format=pdf", headers=api.hdr["viewer"]).status_code == 403
    gen = api.get(f"/exports/jobs/{sid}?format=json", headers=h)
    assert gen.status_code == 200 and json.loads(gen.content)["kind"] == "scan"
    lst = api.get("/scans", headers=h).json()
    assert lst["total"] == 1 and lst["items"][0]["id"] == sid


def test_active_scan_requires_authorisation_and_permission(roles_api):
    api = roles_api
    r = api.post("/scans", headers=api.hdr["admin"], json={"target": "https://example.invalid", "profile": "active"})
    assert r.status_code == 422 and r.json()["type"].endswith("authorization-required")
    r = api.post("/scans", headers=api.hdr["analyst"],
                 json={"target": "https://example.invalid", "profile": "active", "authorized": True})
    assert r.status_code == 403 and r.json()["permission"] == "scan:active"
    r = api.post("/scans", headers=api.hdr["admin"],
                 json={"target": "https://example.invalid", "profile": "active", "authorized": True})
    assert r.status_code == 202 and r.json()["authorized"] is True
    assert api.post("/scans", headers=api.hdr["admin"],
                    json={"target": "https://example.invalid", "modules": ["nope"]}).status_code == 422


def test_cancel_and_retry_jobs(roles_api):
    api = roles_api
    sid = api.post("/scans", headers=api.hdr["analyst"],
                   json={"target": "https://example.invalid", "profile": "passive"}).json()["id"]
    assert api.post(f"/jobs/{sid}/cancel", headers=api.hdr["viewer"]).status_code == 403
    assert api.post(f"/jobs/{sid}/cancel", headers=api.hdr["analyst"]).status_code == 200
    assert api.get(f"/jobs/{sid}", headers=api.hdr["viewer"]).json()["status"] == "cancelled"
    assert api.post(f"/jobs/{sid}/retry", headers=api.hdr["viewer"]).status_code == 403
    assert api.post(f"/jobs/{sid}/retry", headers=api.hdr["analyst"]).status_code == 200
    assert api.get(f"/jobs?status=queued&kind=scanner.scan", headers=api.hdr["viewer"]).json()["total"] == 1
    assert api.get("/jobs/999999", headers=api.hdr["viewer"]).status_code == 404
    assert any(k["kind"] == "scanner.scan" for k in api.get("/jobs/kinds", headers=api.hdr["viewer"]).json())


@pytest.mark.parametrize("limit,status", [(0, 422), (501, 422), (500, 200), (1, 200)])
def test_pagination_limits(roles_api, limit, status):
    assert roles_api.get(f"/jobs?limit={limit}", headers=roles_api.hdr["viewer"]).status_code == status

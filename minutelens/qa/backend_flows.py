#!/usr/bin/env python3
"""release-qa: exercise a RUNNING MinuteLens backend over HTTP (stdlib only).

Usage (backend already started with the env in the QA report):
    MINUTELENS_DB_PATH=... python3 qa/backend_flows.py http://127.0.0.1:8765 <phase> > out.json
phase: auth | data | limits | ratelimit | outage
Enrollment codes come from the real admin CLI (backend/.venv/bin/python -m minutelens_api.admin enroll).
Tokens and codes are redacted in all output. The only direct DB write is in the `auth` phase
(expired-session simulation: access_tokens.expires_ms set to the past for one QA device).
"""
from __future__ import annotations
import json, os, re, sqlite3, subprocess, sys, time, hashlib, urllib.request, urllib.error, urllib.parse

BASE = sys.argv[1].rstrip("/")
PHASE = sys.argv[2] if len(sys.argv) > 2 else "auth"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = os.path.join(ROOT, "backend/.venv/bin/python")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
LOG: list[dict] = []
SECRETS: list[str] = []


def red(s: str) -> str:
    for x in SECRETS:
        if x:
            s = s.replace(x, "<redacted:%s>" % hashlib.sha256(x.encode()).hexdigest()[:6])
    s = re.sub(r"ml[ar]_[A-Za-z0-9_\-]{20,}", "<token>", s)
    return s


_last_enroll = [0.0]


def http(method, path, body=None, token=None, headers=None, raw=None, note=""):
    if path == "/v1/auth/enroll" and not note.startswith("bad enroll"):
        # stay under the documented 5/min/IP enrollment limit (one per 12 s) so only the burst test trips it
        wait = 12.5 - (time.time() - _last_enroll[0])
        if wait > 0:
            time.sleep(wait)
        _last_enroll[0] = time.time()
    url = BASE + path
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    h = {"Content-Type": "application/json"} if data is not None else {}
    if token:
        h["Authorization"] = "Bearer " + token
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    t0 = time.time()
    try:
        with opener.open(req, timeout=60) as r:
            code, txt, hdrs = r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        code, txt, hdrs = e.code, e.read().decode(), dict(e.headers)
    try:
        js = json.loads(txt) if txt else None
    except ValueError:
        js = txt[:500]
    entry = {"note": note, "req": f"{method} {red(path)}", "status": code, "ms": int((time.time() - t0) * 1000)}
    if "Retry-After" in hdrs or "retry-after" in hdrs:
        entry["retry_after"] = hdrs.get("Retry-After") or hdrs.get("retry-after")
    entry["body"] = json.loads(red(json.dumps(js))) if js is not None else None
    LOG.append(entry)
    return code, js


def admin(*args):
    p = subprocess.run([PY, "-m", "minutelens_api.admin", *args], cwd=os.path.join(ROOT, "backend"),
                       capture_output=True, text=True, env=os.environ)
    out = p.stdout + p.stderr
    m = re.search(r"Code: (\S+)", out)
    if m:
        SECRETS.append(m.group(1))
    LOG.append({"note": "admin CLI", "cmd": "admin " + " ".join(args), "rc": p.returncode, "out": red(out)[-1500:]})
    return out, (m.group(1) if m else None)


def enroll(name):
    _, code = admin("enroll", "--name", name)
    c, js = http("POST", "/v1/auth/enroll", {"enrollment_code": code, "device_name": name}, note=f"enroll {name}")
    if c == 200:
        SECRETS.extend([js["access_token"], js["refresh_token"]])
    return code, js


def short(js):
    return js if not isinstance(js, dict) else {k: js[k] for k in list(js)[:6]}


def phase_auth():
    code, t = enroll("qa-auth-1")
    http("POST", "/v1/auth/enroll", {"enrollment_code": code, "device_name": "qa-again"}, note="REUSE same code -> expect 401 unauthenticated")
    http("POST", "/v1/auth/enroll", {"enrollment_code": "ML1-AAAAA-BBBBB-CCCCC-DDDDD", "device_name": "x"}, note="unknown code -> same 401")
    http("GET", "/v1/status", token=t["access_token"], note="status with fresh access token")
    # refresh rotation
    c, t2 = http("POST", "/v1/auth/refresh", {"refresh_token": t["refresh_token"]}, note="refresh R1 -> pair 2")
    SECRETS.extend([t2["access_token"], t2["refresh_token"]])
    c, t2b = http("POST", "/v1/auth/refresh", {"refresh_token": t["refresh_token"]}, note="R1 again within 30 s grace -> expect identical pair 2")
    LOG.append({"note": "grace pair identical?", "value": t2b == t2})
    c, t3 = http("POST", "/v1/auth/refresh", {"refresh_token": t2["refresh_token"]}, note="refresh R2 -> pair 3")
    SECRETS.extend([t3["access_token"], t3["refresh_token"]])
    http("GET", "/v1/status", token=t["access_token"], note="old access token A1 after rotation (still valid until expiry or revoked?)")
    http("POST", "/v1/auth/refresh", {"refresh_token": t["refresh_token"]}, note="REUSE R1 (older than previous) -> expect revoke whole device")
    http("GET", "/v1/status", token=t3["access_token"], note="A3 after reuse revocation -> expect 401")
    http("POST", "/v1/auth/refresh", {"refresh_token": t3["refresh_token"]}, note="R3 after reuse revocation -> expect 401")
    # logout
    _, u = enroll("qa-auth-2")
    http("POST", "/v1/auth/logout", token=u["access_token"], note="logout -> expect 204")
    http("GET", "/v1/status", token=u["access_token"], note="access after logout -> expect 401")
    http("POST", "/v1/auth/refresh", {"refresh_token": u["refresh_token"]}, note="refresh after logout -> expect 401")
    # expired session (simulate: push this device's access token expiry into the past)
    _, v = enroll("qa-auth-3")
    db = sqlite3.connect(os.environ["MINUTELENS_DB_PATH"])
    h = hashlib.sha256(v["access_token"].encode()).hexdigest()
    n = db.execute("UPDATE access_tokens SET expires_ms=? WHERE token_hash=?", (int(time.time() * 1000) - 1000, h)).rowcount
    db.commit()
    LOG.append({"note": "QA DB edit: expire access token by sha256 hash", "rows": n})
    http("GET", "/v1/status", token=v["access_token"], note="expired access -> expect 401 session_expired")
    c, v2 = http("POST", "/v1/auth/refresh", {"refresh_token": v["refresh_token"]}, note="refresh after expiry -> new pair")
    if c == 200:
        SECRETS.extend([v2["access_token"], v2["refresh_token"]])
        http("GET", "/v1/status", token=v2["access_token"], note="new access works")
    http("GET", "/v1/status", note="no token -> 401 unauthenticated")
    http("GET", "/v1/status", token="mla_" + "A" * 43, note="garbage token -> 401")
    admin("list")
    # admin revoke
    _, w = enroll("qa-auth-4")
    out, _ = admin("list")
    m = re.findall(r"(\S+)\s+qa-auth-4", out)
    LOG.append({"note": "device id of qa-auth-4 from list", "ids": m})
    json.dump({"secrets_note": "tokens kept in memory only"}, sys.stderr)
    return LOG


def tok():
    _, t = enroll("qa-data-%d" % int(time.time()))
    return t["access_token"]


def phase_data():
    a = tok()
    http("GET", "/v1/status", token=a, note="status")
    http("GET", "/v1/calendar?from=2026-12-21&to=2027-01-04", token=a, note="calendar incl. Christmas + New Year")
    http("GET", "/v1/calendar?from=2026-11-25&to=2026-11-28", token=a, note="calendar Thanksgiving week")
    http("GET", "/v1/calendar?from=2026-03-06&to=2026-03-10", token=a, note="calendar across DST start 2026-03-08")
    http("GET", "/v1/coverage?from=" + urllib.parse.quote(iso(-3600)) + "&to=" + urllib.parse.quote(iso(0)), token=a, note="coverage last hour")
    http("GET", "/v1/news/search?limit=50", token=a, note="news search, no filters")
    http("GET", "/v1/news/search?q=Federal%20Reserve&limit=20", token=a, note="news q=Federal Reserve")
    http("GET", "/v1/news/search?ids=XNAS:AAPL&limit=20", token=a, note="news ids=XNAS:AAPL")
    http("GET", "/v1/news/search?kinds=economic_release&limit=20", token=a, note="news kinds=economic_release")
    http("GET", "/v1/news/search?kinds=filing&limit=20", token=a, note="news kinds=filing")
    http("GET", "/v1/news/search?sources=sec_edgar&limit=5", token=a, note="news sources=sec_edgar")
    http("GET", "/v1/quotes?ids=XNAS:AAPL", token=a, note="quotes with NO price key -> expect 503 provider_not_configured, no sample data")
    http("GET", "/v1/bars?id=XNAS:AAPL&from=2026-12-28T14:30:00Z&to=2026-12-28T15:00:00Z", token=a, note="bars with no key")
    http("GET", "/v1/instruments/search?q=apple&limit=5", token=a, note="instrument search apple")
    http("GET", "/v1/instruments/search?q=AAPL&limit=5", token=a, note="instrument search AAPL")
    http("GET", "/v1/quotes?ids=XNAS:ZZZZZQ", token=a, note="unknown ticker quotes")
    http("GET", "/v1/bars?id=XNYS:AAPL&from=2026-12-28T14:30:00Z&to=2026-12-28T15:00:00Z", token=a, note="wrong MIC for AAPL (XNYS) bars")
    http("GET", "/v1/news/search?ids=XNYS:ALL&limit=10", token=a, note="ambiguous ticker ALL news")
    http("GET", "/v1/news/does-not-exist", token=a, note="unknown story id")
    c, js = http("GET", "/v1/news/search?limit=1", token=a, note="first story for detail")
    if c == 200 and js.get("stories"):
        sid = js["stories"][0]["story_id"]
        http("GET", "/v1/news/" + urllib.parse.quote(sid, safe=""), token=a, note="story detail")
    return LOG


def iso(off):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + off))


def phase_limits():
    a = tok()
    cases = [
        ("/v1/quotes?ids=AAPL", "id without MIC"),
        ("/v1/quotes?ids=xnas:aapl", "lowercase id"),
        ("/v1/quotes?ids=" + ",".join("XNAS:A%02d" % i for i in range(51)).replace("A", "Q"), "51 ids"),
        ("/v1/news/search?q=" + "a" * 201, "q 201 chars"),
        ("/v1/news/search?q=" + "a" * 200 + "&limit=1", "q 200 chars (allowed)"),
        ("/v1/news/search?q=ab%07cd", "q with control char BEL"),
        ("/v1/news/search?limit=0", "news limit 0"),
        ("/v1/news/search?limit=201", "news limit 201"),
        ("/v1/instruments/search?q=a&limit=51", "search limit 51"),
        ("/v1/news/search?from=yesterday", "bad from"),
        ("/v1/news/search?from=2026-10-01T00:00:00Z&to=2026-12-01T00:00:00Z", "news range 61 days"),
        ("/v1/bars?id=XNAS:AAPL&from=2026-12-01T14:30:00Z&to=2026-12-20T15:00:00Z", "bars > 5 trading days"),
        ("/v1/news/search?cursor=forged123", "forged cursor"),
        ("/v1/status?access_token=" + a, "token in query string"),
        ("/v1/bars?id=XNAS:AAPL&from=2026-12-28T14:30:00Z&to=2026-12-28T15:00:00Z&adjustment=split", "adjustment=split on recorded bars"),
    ]
    for p, n in cases:
        http("GET", p, token=a, note=n)
    http("GET", "/v1/stream?ids=XNAS:AAPL", token=a, headers={"Last-Event-ID": "1" * 21}, note="Last-Event-ID 21 digits")
    http("POST", "/v1/auth/enroll", raw=b'{"enrollment_code":"' + b"A" * 17000 + b'","device_name":"x"}', note="17 KB body -> 413")
    http("POST", "/v1/auth/enroll", {"enrollment_code": "x", "device_name": "x" * 65}, note="device_name 65 chars")
    http("POST", "/v1/auth/enroll", {"enrollment_code": "x", "device_name": "ok", "extra": 1}, note="unknown field")
    http("GET", "/docs", note="/docs off")
    http("GET", "/openapi.json", note="openapi off")
    http("GET", "/v1/status", token=a, headers={"Host": "evil.example"}, note="foreign Host header")
    return LOG


def phase_ratelimit():
    a = tok()
    codes = []
    for i in range(135):
        c, js = http("GET", "/v1/calendar?from=2026-12-28&to=2026-12-28", token=a, note=f"burst {i}")
        codes.append(c)
    first429 = codes.index(429) if 429 in codes else None
    # keep only the first 429 and summary in the log
    burst = [e for e in LOG if e.get("note", "").startswith("burst")]
    keep = [e for e in burst if e["status"] == 429][:1]
    for e in burst:
        LOG.remove(e)
    LOG.extend(keep)
    LOG.append({"note": "burst summary", "requests": len(codes), "ok": codes.count(200), "429": codes.count(429), "first_429_index": first429})
    # enrollment brute force: 6 bad codes from one IP within a minute
    for i in range(7):
        http("POST", "/v1/auth/enroll", {"enrollment_code": "ML1-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZ%d" % i, "device_name": "bf"}, note=f"bad enroll {i}")
    return LOG


def phase_outage():
    a = tok()
    http("GET", "/v1/status", token=a, note="status with egress broken")
    http("GET", "/v1/news/search?q=inflation&limit=5", token=a, note="news search (keyword) with egress broken")
    http("GET", "/v1/news/search?limit=5", token=a, note="news search stored")
    http("GET", "/v1/coverage?from=" + urllib.parse.quote(iso(-900)) + "&to=" + urllib.parse.quote(iso(0)), token=a, note="coverage last 15 min")
    http("GET", "/v1/quotes?ids=XNAS:AAPL", token=a, note="quotes")
    return LOG


if __name__ == "__main__":
    res = {"auth": phase_auth, "data": phase_data, "limits": phase_limits, "ratelimit": phase_ratelimit, "outage": phase_outage}[PHASE]()
    print(red(json.dumps(res, indent=1)))

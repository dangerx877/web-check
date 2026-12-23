# WebCheck Pro REST API (`webcheck_pro/api/`) and exports (`webcheck_pro/exports/`)

FastAPI application, versioned under **`/api/v1`**. OpenAPI: `/api/openapi.json`, Swagger UI `/api/docs`,
ReDoc `/api/redoc` (the UI pages load their JS/CSS from cdn.jsdelivr.net; the JSON schema works offline).
Turn the docs off in production with `WCP_API_DOCS_ENABLED=false` (or `api.docs_enabled = false` once the
foundation config declares it).

## Running

```bash
python -m webcheck_pro user add admin --roles admin        # first user (password prompt)
python -m webcheck_pro api                                 # 127.0.0.1:8765, in-process worker
python -m webcheck_pro api --host 0.0.0.0 --port 8443 --tls-cert cert.pem --tls-key key.pem
python -m webcheck_pro api --host 0.0.0.0 --insecure-http  # ONLY behind a TLS reverse proxy
WCP_API_HOST=0.0.0.0 WCP_API_ALLOW_INSECURE_HTTP=true python -m webcheck_pro api   # Docker equivalent
python -m webcheck_pro api --rotate-jwt-secret             # new signing key; old one still verifies
```

* uvicorn is started programmatically with the default asyncio loop and h11 – no uvloop, works on Windows,
  macOS and Linux. `--no-worker` (run `python -m webcheck_pro worker` separately), `--with-scheduler`.
* Binding to a non-loopback address is **refused** unless TLS is configured or `--insecure-http` is given
  (a warning is printed). Behind a proxy also set `WCP_API_BEHIND_TLS=true` (HSTS) and
  `WCP_API_TRUST_PROXY_HEADERS=true` (client IP from `X-Forwarded-For`).
* Embedding: `from webcheck_pro.api import create_app; app = create_app(platform, **options)`.

### Options

`ApiOptions` (`webcheck_pro/api/options.py`): keyword overrides > env `WCP_API_<NAME>` > `[api]` in
config.toml (fields read with `getattr`, so adding them to the foundation `ApiSettings` just works) > default.

| option | default | meaning |
|---|---|---|
| `base_path` | `/api/v1` | prefix |
| `docs_enabled` | true | `/api/docs`, `/api/redoc`, `/api/openapi.json` |
| `access_token_ttl` / `refresh_token_ttl` | 900 / 604800 s | token lifetimes |
| `mfa_challenge_ttl` / `step_up_ttl` | 300 / 300 s | |
| `cors_origins` | `[]` (CORS off) | allow-list; credentials never allowed (Bearer tokens only) |
| `max_body_bytes` | 2 MiB | request body limit (Content-Length and streamed bodies) → 413 |
| `rate_limit_per_ip` / `rate_limit_burst` | 20 r/s / 60 | token bucket per client IP (health/ready exempt) |
| `rate_limit_per_user` / `rate_limit_user_burst` | 30 r/s / 120 | per authenticated user |
| `login_rate_per_minute` | 10 | per IP **and** per username on login endpoints |
| `trust_proxy_headers`, `behind_tls`, `hsts_max_age` | false, false, 1 year | proxy deployment |
| `tls_cert`, `tls_key` | "" | HTTPS in uvicorn; also enables HSTS |
| `metrics_public` | false | `/metrics` without auth (otherwise `metrics:read`) |
| `sse_max_seconds` | 3600 | max duration of one SSE stream |

Rate limiting is **in-memory per process** (N processes ⇒ N× the budget). Brute force protection does not
depend on it: account lockout (`security.max_failed_logins`, `lockout_minutes`) lives in the database.

## Authentication

1. `POST /auth/login {"username","password"}`
   * no MFA → `{"status":"ok","access_token","refresh_token","expires_in",...}`
   * MFA enrolled → `{"status":"mfa_required","challenge_token"}`; then
     `POST /auth/login/mfa {"challenge_token","totp"|"recovery_code"}` (challenge: 5 min, single use).
     `totp`/`recovery_code` may also be sent in the first request.
   * `security.mfa_required=true` and the user has no MFA → tokens with `mfa_enrolment_required: true`
     that only work for `/auth/me`, `/auth/mfa/*`, `/auth/password`, `/auth/logout`.
2. Send `Authorization: Bearer <access_token>`. Access tokens are HS256 JWTs (key: secret
   `api.jwt_secret`, generated on first use, encrypted at rest; rotation keeps `api.jwt_secret_previous`
   for verification). Every request re-checks: user active, password unchanged since issue, session not revoked.
3. `POST /auth/refresh {"refresh_token"}` → new pair. Refresh tokens are opaque (`wcpr_…`), stored as SHA-256,
   **rotated on every use**; presenting an already-used token revokes the whole session family
   (`auth.refresh_reuse` audit entry).
4. `POST /auth/logout {}` (current session) or `{"all_sessions": true}`. Password change/reset, disabling a
   user and admin MFA reset revoke all sessions.
5. **API tokens** (`wcp_…`, platform security): `POST /tokens {"name","scopes":["data:read"],"expires_days"}`
   (interactive session only; scopes ⊆ your permissions; shown once). Use as Bearer.
6. **MFA**: `POST /auth/mfa/enrol` → `secret`, `provisioning_uri`; `GET /auth/mfa/qr.png` (PNG QR);
   `POST /auth/mfa/confirm {"code"}` → 10 recovery codes; `POST /auth/mfa/recovery-codes`,
   `POST /auth/mfa/disable` (password + code); admin `DELETE /users/{u}/mfa` (step-up).
7. **Step-up** for dangerous operations: `POST /auth/step-up {"password","totp"?}` → `step_up_token`
   (5 min, bound to the session) sent as `X-Step-Up-Token`. Required for backup restore/download, user
   deletion and admin MFA reset. API tokens can never step up.

```bash
B=http://127.0.0.1:8765/api/v1
TOKEN=$(curl -s $B/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"…"}' | python -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
curl -s $B/auth/me -H "Authorization: Bearer $TOKEN"
curl -s $B/scans -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"target":"https://example.com","profile":"standard"}'
curl -N $B/jobs/1/events/stream -H "Authorization: Bearer $TOKEN"          # SSE
curl -OJ "$B/scans/1/export?format=pdf" -H "Authorization: Bearer $TOKEN"
curl -s "$B/search?q=acme%20AND%20solar&namespace=crawl&limit=20" -H "Authorization: Bearer $TOKEN"
```

## Conventions

* **Errors**: RFC 7807 `application/problem+json` — `type` (`urn:webcheck-pro:problem:<code>` or
  `about:blank`), `title`, `status`, `detail`, `instance`, `request_id`, plus `errors` (validation),
  `reason` (auth: invalid_credentials, locked (423), disabled, mfa_invalid, token_invalid),
  `permission`, `retry_after`, `position` (query syntax), `problems`.
* **Request IDs**: `X-Request-ID` accepted (`[A-Za-z0-9._-]{1,64}`) or generated; echoed and logged.
* **Pagination**: `limit` (1–500, default 50) + `offset`; responses `{"items","total","limit","offset"}`.
  Sorting `sort=-created_at,id` (whitelisted fields; 400 otherwise); filters per endpoint.
* **ETags**: weak ETags on JSON `GET`s; `If-None-Match` → 304.
* **Security headers**: nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP,
  Permissions-Policy, `Cache-Control: no-store`, CSP (`default-src 'none'; sandbox` for the API, a CDN-allowing
  policy for the docs pages, sandboxed CSP on HTML report downloads), HSTS when TLS/behind TLS.
* **Audit**: every POST/PUT/PATCH/DELETE (also denied ones) → `api.request` entry with actor, IP, request
  id, status, route template; services add their own domain entries (`user.create`, `scan.start`, …).

## Permissions

Built-in roles (platform): admin `*`; analyst scan/crawl/vuln/research/data read+export/jobs/ai; auditor
read + `audit:read` + `metrics:read`; viewer read-only. The API adds `scan:active` (active scans),
`scan:private` (private/loopback targets – SSRF protection) – admin only by default, grant via a custom
role (`PUT /roles/{name}`) – and `metrics:read`.

| endpoints | permission |
|---|---|
| `GET /health`, `GET /ready`, `POST /auth/login`, `/auth/login/mfa`, `/auth/refresh` | public |
| `/auth/me`, `/auth/logout`, `/auth/mfa/*`, `/auth/password`, `/auth/step-up`, `/auth/sessions`, `/tokens` (own) | authenticated |
| `GET /scans…`, `/jobs…`, `/jobs/{id}/events[/stream]`, `/search`, `/notifications`, `/info` | `data:read` |
| `POST /scans`, `DELETE /scans/{id}` (own) | `scan:run` (+`scan:active`, `scan:private`) |
| `GET /scans/{id}/export`, `/exports/*` | `data:export` (+`data:read`) |
| `POST /jobs/{id}/cancel` | `data:read` + creator or `jobs:manage` |
| `POST /jobs/{id}/retry` | `jobs:manage` |
| `/users…`, `/roles…`, `/permissions`, `/tokens?all=true` | `users:manage` (delete / MFA reset: + step-up) |
| `/audit`, `/audit/verify`, `/audit/export` | `audit:read` |
| `/settings`, `/secrets…`, `/notifications/channels…`, `/notifications/rules` | `settings:manage` |
| `/privacy/…` | `privacy:manage` |
| `/backups…` | `backup:manage` (restore / download: + step-up) |
| `/metrics` | `metrics:read` (or `metrics_public`) |
| `/crawler/*`, `/vulnintel/*`, `/research/*`, `/analysis/*`, `/ai/*` | domain read/run permissions (below) |

`tests/api/test_api_rbac.py` walks every route and fails if one lacks an access dependency.

## Endpoints

* **auth** – see above.
* **scans** – `POST /scans {"target","profile":"passive|standard|active","modules"?,"authorized","use_third_party",
  "timeout","request_delay","verify_tls","priority"}` → 202 queued job (kind `scanner.scan`, registered by
  the API if no other package did; runs the existing `core.engine.Scanner`); `GET /scans`, `/scans/{id}`,
  `/scans/{id}/report`, `/scans/{id}/export?format=pdf|xlsx|csv|json|html|md[&bom=true]`, `DELETE /scans/{id}`.
  Results live in the job (subject to the `jobs` retention period).
* **jobs** – `GET /jobs?status=&kind=&created_by=&sort=`, `/jobs/kinds`, `/jobs/{id}`, `POST /jobs/{id}/cancel`,
  `POST /jobs/{id}/retry`, `GET /jobs/{id}/events?after=` (poll), `GET /jobs/{id}/events/stream` (SSE: `id:`
  = event id, `event:` progress|log|status, final `event: end`; honours `Last-Event-ID`; keep-alives).
* **search** – `GET /search?q=&namespace=&filter=field:value` (platform full-text query language).
* **users/roles/tokens** – `GET|POST /users`, `GET|PATCH|DELETE /users/{u}`, `POST /users/{u}/unlock`,
  `POST /users/{u}/password`, `DELETE /users/{u}/mfa`, `GET /roles`, `PUT /roles/{name}`, `GET /permissions`,
  `GET|POST /tokens`, `DELETE /tokens/{id}`.
* **audit** – `GET /audit?actor=&action=auth.*&target_type=&target_id=&since=&until=`, `GET /audit/verify`,
  `GET /audit/export?format=jsonl|csv`.
* **settings/secrets** – `GET /settings`, `PATCH /settings {"changes":{"http.timeout":30}}` (validated,
  saved; `database.*` and `general.plugins_extra` refused; reports `restart_required`), `GET /secrets`
  (names/metadata only), `PUT /secrets/{name} {"value"}`, `DELETE /secrets/{name}`. Values are never returned.
* **privacy** – `GET /privacy/retention`, `PUT /privacy/retention/{type} {"days"}`, `POST /privacy/retention/purge`,
  `GET|POST /privacy/consents`, `POST /privacy/consents/revoke`, `GET|POST /privacy/requests`,
  `GET /privacy/requests/{id}`, `POST /privacy/requests/{id}/execute|reject`.
* **backups** – `GET|POST /backups`, `POST /backups/{name}/verify`, `POST /backups/{name}/restore` (step-up),
  `GET /backups/{name}/download` (step-up). Names must be listed backups (no paths).
* **notifications** – `GET /notifications`, `POST /notifications/read`, `GET /notifications/channels`,
  `POST /notifications/channels/{ch}/test`, `GET|PUT /notifications/rules`.
* **exports** – `POST /exports/table {"rows","columns","format","title","bom"}`, `POST /exports/report
  {"report","format","kind"}`, `GET /exports/jobs/{id}?format=` (any finished job whose result is a report).
* **system** – `/health`, `/ready` (DB + pending migrations; 503 when not ready), `/metrics`, `/info`.

## Domain router plugin contract (phase 3)

`webcheck_pro/api/routers/domains.py`. For each domain (`crawler`, `vulnintel`, `research`, `analysis`, `ai`):

* If the package is loaded and has a module `webcheck_pro.<domain>.api_routes` with
  `get_router(platform) -> fastapi.APIRouter`, it is mounted at `/api/v1/<domain>` (no prefix inside).
  Rules: every route uses one dependency from `webcheck_pro.api.deps` (`require("perm", step_up=False)`,
  `authenticated()`, `public()`); get services via `api_state(request).platform`; raise
  `webcheck_pro.api.errors.ApiError(status, detail, code=…)`; paginate with `Depends(pagination)` and
  return `{"items","total","limit","offset"}`; sync `def` handlers (thread pool); long work → enqueue a job and
  return 202 with the job (clients follow `/jobs/{id}/events/stream`); downloads via
  `webcheck_pro.api.routers._util.download(bytes, name, fmt)`; audit domain actions with `platform.audit.record`.
  A failing `get_router` is logged and the generic router is used instead.
* Otherwise the **generic router**: `GET /<domain>/status`, `GET /<domain>/jobs`, `POST /<domain>/jobs
  {"kind":"<domain>.x","payload":{…}}` (only registered kinds of that domain). Not loaded → 503
  `module-not-installed`.

| domain | read permission | run permission |
|---|---|---|
| crawler | data:read | crawl:run |
| vulnintel | vuln:read | vuln:manage |
| research | research:read | research:run |
| analysis | data:read | research:run |
| ai | ai:use | ai:use |

## OpenAPI compatibility

`tests/api/openapi_snapshot.json` is the committed contract. `webcheck_pro/api/compat.py` reports
breaking changes (removed paths/operations/parameters, newly required parameters/body fields, removed
response fields); the test fails on any. After an intentional change:
`python -m webcheck_pro.api.compat write tests/api/openapi_snapshot.json` (`check` to verify).

## Exports API (`webcheck_pro.exports`)

```python
from webcheck_pro.exports import export_table, export_tables, export_report, iter_table, Column, TableSpec
export_table(rows, ["name", Column("severity", type="severity"), Column("cvss", type="float")],
             "out.xlsx", "xlsx", title="Findings", metadata={"target": "…"})
data = export_report(report_dict, "pdf")                 # dest=None -> bytes; kind auto-detected
export_report(report_dict, "csv", stream, kind="crawl", bom=True)
for chunk in iter_table(generator, cols, "csv"): ...     # HTTP streaming
```

* `dest`: path (atomic write), binary stream, or `None` (bytes). Formats: csv, json, xlsx, pdf (tables);
  reports also html/md (scanner reports, via the existing `webcheck_pro.reports`).
* Column types: auto, str, int, float, bool, datetime, date, url, severity, json.
* CSV: UTF-8 (optional BOM for Excel on Windows), RFC 4180, CRLF, cells starting with `= + - @ TAB CR` get
  a `'` prefix (numbers untouched).
* Excel: write-only streaming, typed cells (UTC datetimes), styled header, autofilter, frozen header,
  widths, severity conditional formatting, metadata sheet, sanitised sheet names; strings are always string
  cells (no formulas), illegal XML characters removed, 32 767-char cap.
* PDF: cover (title/target/date/summary), severity bar chart, contents with page numbers and outline,
  wrapped tables with repeated headers, header/footer "Page X of Y", landscape for wide tables, rows capped
  (`max_pdf_rows`, note added). Unicode: an installed TTF is embedded (DejaVu/Liberation on Linux, Arial/
  Segoe on Windows/macOS, or `WCP_PDF_FONT`/`WCP_PDF_FONT_BOLD`); otherwise Helvetica with NFKD
  transliteration / `?`. All text is XML-escaped before reaching reportlab markup.
* JSON: tables `{"schema":"webcheck-pro/table@1", generator, version, generated_at, title, metadata, columns,
  rows, row_count}`; reports `{"schema":"webcheck-pro/report@1", …, kind, summary, severity_counts, tables,
  report}`.
* Report adapters: `scan`, `crawl`, `vuln`, `research`, `generic` (shape-based: scalar → summary, list of
  objects → table); domains may `register_adapter(kind, fn)`.
* `safe_filename()` (Windows reserved names, separators, controls) and `content_disposition()` (ASCII +
  RFC 5987 UTF-8) for downloads.

## Dependencies

None new: fastapi, uvicorn, PyJWT, pyotp, qrcode, openpyxl, reportlab (all in the allowed list).

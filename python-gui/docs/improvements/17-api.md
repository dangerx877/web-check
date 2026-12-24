# 17 – REST API security audit (OWASP API Top 10 2023 / ASVS)

Scope: `webcheck_pro/api/` (whole package) and `tests/api/`. I audited the code against these references:

- OWASP API Security Top 10 2023: https://github.com/OWASP/API-Security (`editions/2023/en`)
- OWASP ASVS 4.0.3 and 5.0: https://github.com/OWASP/ASVS. Sections used: V2/V3 (4.0.3) and V6/V7/V9 (5.0)
  for authentication, sessions and tokens; V4 and V8 for access control; V5 and V2 for validation; V13 / V4.1
  for API and web service
- RFC 8725 (JWT best current practice), RFC 7518 §3.2 (HMAC key length), RFC 9457 (problem details)
- OWASP Secure Headers Project (https://owasp.org/www-project-secure-headers/), for the CORP header
- FastAPI 0.168 / Starlette 1.11 sources, checked for the deprecations we use

## Findings

| # | OWASP | Severity | Finding | Status |
|---|-------|----------|---------|--------|
| 1 | API1/API5 BOLA/BFLA | **High** | `GET /jobs`, `/jobs/{id}`, `/jobs/{id}/events`, the SSE stream, cancel and `GET /exports/jobs/{id}` only needed `data:read`. A viewer, or an API token scoped to `data:read`, could read `ai.*` results (needs `ai:use`), `research.*` jobs (needs `research:read`), `platform.backup` and `privacy.*` jobs. | **fixed**: new `api/access.py` maps a job kind to its read permission (the same permissions as the domain routers). List queries are filtered in SQL, so `total` leaks nothing. A hidden job returns 404, so its id cannot be enumerated. `/jobs/kinds` is filtered too. |
| 2 | API5 privilege escalation | **High** | Any holder of `users:manage` (for example a custom "user manager" role) could give itself or others `admin`, define a role with `*`, reset an admin's password, disable an admin's MFA, or mint an unscoped API token *for an admin user* (the token is returned to the caller). | **fixed**: a principal can only assign roles, define or redefine roles, mint tokens for, or manage (password, MFA, active, unlock, delete) accounts whose permissions it holds itself. The error code is `privilege-escalation`. Admins (`*`) are not affected. |
| 3 | API2 broken auth | **High** | Refresh-token rotation was read-modify-write. Under PostgreSQL READ COMMITTED, concurrent refreshes with the same token all succeeded and forked the session. The new test reproduced this: several winners on the old code. | **fixed**: compare-and-set `UPDATE … WHERE used_at IS NULL`. A loser is treated as reuse and the family is revoked. |
| 4 | API2 / ASVS V3.3 | **High** | A password change or reset made outside the API (GUI, CLI, `platform.security.set_password`) did not end API sessions. Access tokens were rejected (the `pwc` claim), but `/auth/refresh` issued new tokens carrying the new `pwc`, so a stolen refresh token kept working. | **fixed**: refresh compares `password_changed_at` with the session's `auth_time` (now taken from the security clock) and revokes the family. |
| 5 | API2 / RFC 8725 | Medium | After `--rotate-jwt-secret` the previous key stayed valid with no time limit. After a key compromise, whoever held the old key could keep minting fresh tokens. | **fixed**: the previous key is accepted only for max(token TTLs) + 60 s after the rotation (`updated_at` of the stored secret). Keys supplied through the environment carry no timestamp and keep working. |
| 6 | API8 / RFC 8725 §3.1 | Medium | `jwt_algorithm` accepted any string (`none`, `RS256`), and the TTLs were not validated. | **fixed**: only HS256/384/512 are allowed, the TTLs and `max_body_bytes` must be > 0, and JWTs must now carry `exp, iat, nbf, iss, aud, sub, typ, jti`. Tests cover alg `none`, an algorithm swap, expired, `nbf` in the future and missing `exp`. |
| 7 | API8 / RFC 7518 §3.2 | Medium | `PUT /secrets/api.jwt_secret` accepted a one-character HMAC key. | **fixed**: at least 64 bytes (`weak-secret`, 422). |
| 8 | API4 / API8 | Medium | With `trust_proxy_headers` the client IP was the *left-most* `X-Forwarded-For` entry, which the client controls. Any client could bypass the per-IP and login rate limits and forge the audit IP. | **fixed**: right-most untrusted hop (`trusted_proxy_count`, default 1), in `middleware.forwarded_client`. |
| 9 | API4 resource consumption | Medium | SSE streams: no limit on concurrent streams per user (each stream polls the database), and authorization was checked only at connect. A stream outlived logout, password change, token revocation and role removal for up to `sse_max_seconds` (1 h). | **fixed**: `sse_max_streams_per_user` (default 5, 429 `too-many-streams`). The slot is released however the response ends. The bearer is re-validated every `sse_auth_recheck_seconds` (30); the server sends `event: unauthorized` and closes the stream. `Last-Event-ID` length is bounded. |
| 10 | API1 / people-data policy | Medium | `GET /search` searched every namespace with only `data:read`, so `research_role` documents (named people in organisational roles) were readable without `research:read`. | **fixed**: namespaces are filtered by permission (`research_*` needs research:read, `vulnintel*` needs vuln:read, `ai_*` needs ai:use). At most 50 namespaces per request. |
| 11 | API3 mass assignment | Low | Request models silently ignored unknown fields. Updates are explicit, so nothing could be assigned, but `{"is_admin": true}` returned 200. | **fixed**: `schemas.RequestModel` (`extra="forbid"`) is the base of every request body; unknown fields get 422 problem+json. OpenAPI now shows `additionalProperties: false`. |
| 12 | API9 docs accuracy | Low | OpenAPI documented FastAPI's `HTTPValidationError` for 422, but the API returns RFC 7807 problem+json, and 401/403/413/429 were undocumented. | **fixed**: `Problem` schema; every operation documents 422/429, secured operations add 401/403, bodies add 413, all as `application/problem+json`. The snapshot was regenerated; additions only, the compat check passes. |
| 13 | Accuracy | Low | `GET /scans?target=` filtered in Python *after* paging: `total` was wrong and matches outside the current page were lost. | **fixed**: SQL filter on `payload->>'target'` / `json_extract` with LIKE escaping. `status` filters are validated (`Literal`). |
| 14 | Input validation | Low | Wildcard filters `jobs?kind=` and `audit?action=` passed `%` and `_` through to LIKE. | **fixed**: `_util.like_pattern` escapes them; only `*` is a wildcard. |
| 15 | Security headers | Info | No `Cross-Origin-Resource-Policy` header. | **fixed**: `same-origin` on all responses. |
| 16 | FastAPI/Starlette deprecations | Info | The package uses no deprecated FastAPI APIs (`regex=`, `example=`, `on_event`, ORJSON/UJSONResponse, `root_path`). The tests pass with `-W error::DeprecationWarning -W error::FastAPIDeprecationWarning`. Starlette 1.11's `TestClient` warns `StarletteDeprecationWarning` when only `httpx` (not `httpx2`) is installed. | not done (dependency file): see below |

Checked and found sound (no change): TOTP ±1 step with per-step replay protection (`mfa_last_step`). Recovery
codes stored as SHA-256 (10 base32 characters, about 50 bits, single use; lockout applies). Lockout in the
database. Login rate limit per IP and per username. Argon2 with a dummy hash for unknown users. Refresh reuse
detection revokes the family. Access tokens are re-checked against user, password and session on every
request. Step-up tokens are bound to the session and API tokens can never satisfy step-up. CORS is off by
default, and when configured it uses an explicit list with `allow_credentials=False`. Body size is limited by
Content-Length and while streaming, so chunked bodies are covered. Pagination is capped at 500. Validation
errors never echo input values. 500 responses carry a request id but no stack trace. Security headers
including CSP `sandbox` are set on every response, errors too.

## Changes

- `api/access.py` (new): job-kind visibility and anti-escalation helpers.
- `api/auth.py`: CAS refresh rotation, password-change check on refresh, previous-key grace period, stricter
  required claims, `auth_time` from the security clock.
- `api/options.py`: new options `trusted_proxy_count`, `sse_max_streams_per_user`, `sse_auth_recheck_seconds`;
  validation of `jwt_algorithm`, the TTLs and `max_body_bytes`.
- `api/middleware.py`: `forwarded_client()`, CORP header.
- `api/app.py`: `ApiState.sse_streams`; OpenAPI post-processing for problem responses.
- `api/schemas.py`: `RequestModel` (`extra="forbid"`), `Problem`.
- `api/routers/jobs.py`: kind-based access, validated filters, SSE limits and re-authorization.
- `api/routers/users.py`: escalation checks on create, patch, delete, unlock, password reset, MFA reset, roles
  and tokens.
- `api/routers/admin.py`: job export access, search namespace filtering, JWT secret length, escaped audit
  filter.
- `api/routers/scans.py`: SQL target filter, status validation.
- `api/routers/_util.py`: `like_pattern()`.
- `tests/api/openapi_snapshot.json`: regenerated (additive).

## Tests

`tests/api/test_api_security_audit.py`: 25 tests, most of them run on SQLite and on PostgreSQL. 30 of the
parametrised cases fail on the previous code and pass now; I checked this by running them against the
original package. The whole `tests/api` suite passes: 149 passed, SQLite and PostgreSQL. bandit reports
nothing.

## Dependency request

- **`httpx2`** (test / dev extra): Starlette ≥ 1.x prefers it for `TestClient` and emits
  `StarletteDeprecationWarning` when it falls back to `httpx`. It is BSD-3-Clause, pure Python, and works on
  Python 3.11–3.15 on all platforms. Version 2.13.1 is already installed here. Only the tests need it; the
  runtime keeps `httpx`. Add it to the dev/test requirements (I did not edit `pyproject.toml` or the
  requirements files).

## Suggested shared-doc updates (docs/API.md)

- Options table: add `trusted_proxy_count` (1: number of reverse proxies appending to X-Forwarded-For),
  `sse_max_streams_per_user` (5) and `sse_auth_recheck_seconds` (30). Note that `jwt_algorithm` must be
  HS256/HS384/HS512.
- Job visibility: `/jobs` shows only jobs of kinds the caller can read (`ai.*` needs ai:use, `research.*`
  needs research:read, `vulnintel.*` needs vuln:read, `platform.backup` needs backup:manage, `privacy.*`
  needs privacy:manage).
- `users:manage` cannot grant more than the caller holds (error `privilege-escalation`).
- `--rotate-jwt-secret`: the previous key now stays valid only for the longest token lifetime plus 60 s.
- Request bodies reject unknown fields (422).
- SSE: a new `unauthorized` event; 429 `too-many-streams`.

## Issues outside my area

- `webcheck_pro/platform/security.py` `authenticate()`: the `locked` reason is returned *before* the
  password is checked, so `/auth/login` answers 423 for a locked account with any password. That reveals the
  account exists and is locked (minor enumeration). Suggestion: check the password first, or return the same
  401 unless the password was correct.
- `webcheck_pro/platform/security.py` `confirm_mfa()`: failed enrolment codes do not count towards lockout.
  The API rate limit is 30 req/s per user, so the 6-digit code can be brute-forced during enrolment by the
  session holder. Low impact, because that holder is enrolling their own secret.
- Domain generic router (`api/routers/domains.py` enqueues arbitrary `payload` for `crawler.*`): the
  private-address / `scan:private` check that `/scans` applies is not applied there. The crawler handler must
  enforce the SSRF/scope guard itself; I did not verify that in `webcheck_pro/crawler`.

## Follow-ups

- The MFA challenge one-time check (`cache.get` then `cache.set`) is not atomic. Two parallel `/auth/login/mfa`
  requests with different valid codes could both succeed. TOTP replay protection makes this
  hard to exploit; an atomic "insert if absent" in the platform cache would close it.
- Per-process rate limiter (documented). For multi-process deployments, a shared limiter (DB or Redis) would
  make the per-IP limits exact.

# WebCheck Pro 3 – Platform foundation API (`webcheck_pro/platform/`)

This is the reference for phase-2 packages (crawler, vulnintel, research, analysis, ai, api, exports).
Everything here is implemented and tested on **SQLite and PostgreSQL** (`tests/platform/`). Read
`docs/PLATFORM_PLAN.md` first – it is binding.

```
platform/
  paths.py          per-user dirs (platformdirs, WCP_HOME), ensure_dir, write_private_file
  config.py         typed settings from config.toml + env overrides, validation, save()
  db.py             Database (engine/sessions), Base, mixins, UTCDateTime, JSONType, utcnow
  migrations.py     domain-scoped migration registry + idempotent step helpers
  search.py         full-text index: boolean query parser/AST, FTS5 + PostgreSQL backends
  jobs.py           DB job queue, JobRegistry, JobContext, errors
  worker.py         in-process thread-pool worker / standalone worker loop
  scheduler.py      CronExpr, persistent schedules, leader election
  cache.py          DB-backed TTL cache (used by http.py)
  crypto.py         key ring (AES-256-GCM), EncryptedText/EncryptedJSON, SecretStore, rotation
  audit.py          append-only hash-chained audit log
  security.py       users, roles/permissions (RBAC), argon2id, TOTP MFA, API tokens, lockout
  http.py           outbound HTTP client (rate limit, retry, cache, size cap, SSRF guard)
  connectors.py     Connector base class, registry, approval gating
  privacy.py        retention, consent, data-subject requests, redaction, Provenance
  notifications.py  desktop / e-mail / webhook notifications with rules
  backup.py         backup/restore (SQLite online backup, pg_dump, portable logical export)
  services.py       Platform facade + plugin loading
  cli.py            `python -m webcheck_pro <command>`; cli_registry.py: domain command hook
```

## 1. The `Platform` facade

```python
from webcheck_pro.platform import Platform

platform = Platform.open()      # Config.load() + env, DB, load_plugins(), migrate(), on_ready hooks
...
platform.close()                # stops background worker/scheduler, closes HTTP clients, disposes engine
```

| attribute | type | purpose |
|---|---|---|
| `config` | `Config` | settings (`platform.config.http.timeout`, …) |
| `paths` | `AppPaths` | `config_dir`, `data_dir`, `cache_dir`, `log_dir`, `key_file`, `backup_dir` |
| `db` | `Database` | `session_scope()`, `connect()`, `engine`, `is_sqlite`, `is_postgres` |
| `migrations` | `MigrationRegistry` | `register(domain, version, upgrade, description, requires=…)` |
| `search` | `SearchIndex` | `index()`, `index_many()`, `delete()`, `search()`, `add_expander()` |
| `jobs` | `JobQueue` | `handler()`, `enqueue()`, `get()`, `list()`, `cancel()`, `retry()`, `events_since()`, `wait()` |
| `scheduler` | `Scheduler` | `ensure()`, `add()`, `list()`, `set_enabled()`, `run_now()`, `tick()` |
| `cache` | `Cache` | `get/set/get_entry/get_or_set/delete/clear` |
| `keys` | `KeyManager` | master key ring (`rotate()`, `retire()`) |
| `secrets` | `SecretStore` | `get/set/has/delete/list` encrypted credentials |
| `audit` | `AuditLog` | `record()`, `verify_chain()`, `query()`, `export()` |
| `security` | `SecurityService` | users, roles, `authenticate()`, `authenticate_token()`, MFA, tokens |
| `http` | `HttpClientFactory` | `client(name, rate=…, cache_ttl=…)` |
| `connectors` | `ConnectorRegistry` | `register()`, `get()`, `status()`, `approve()` |
| `privacy` | `PrivacyService` | retention, consent, data-subject requests |
| `notifications` | `NotificationService` | `notify()`, `on_desktop()`, `test_send()` |
| `backup` | `BackupManager` | `create()`, `verify()`, `restore()`, `prune()` |
| `cli` | `CommandRegistry` | `register_command(name, configure, handler, help=…)` |
| `plugins` / `plugin_errors` | dict | loaded plugin modules / import-or-register tracebacks |

Other methods: `load_plugins(names=None)`, `migrate()`, `on_ready(fn)`, `start_background(worker=True,
scheduler=None)` (GUI: in-process worker + scheduler), `stop_background()`, context manager support.

### Tests

```python
def test_something(tmp_path):
    p = Platform.for_testing(tmp_path, transport=httpx.MockTransport(handler))   # SQLite in tmp_path
    try: ...
    finally: p.close()
```

`Platform.for_testing(tmp_path, *, transport=None, database_url=None, database_schema="",
load_plugins=False, resolver=None, migrate=True, **overrides)` – fast argon2/scrypt parameters, HTTP
rate limits effectively off, no real DNS when a transport is given (pass `resolver=lambda host: [...]`
to test the SSRF guard), config overrides as `http__timeout=5`. Run DB tests on both backends with the
fixtures in `tests/platform/conftest.py` (`backend`, `make_platform`, `platform`, `sqlite_platform`);
copy that pattern into `tests/<package>/conftest.py` (the PostgreSQL helper is `tests/platform/pf_pg.py`,
URL from `WCP_TEST_PG_URL`, a fresh schema per test). Note: test directories have no `__init__.py`,
so give test files unique basenames (e.g. `test_crawl_*.py`).

## 2. Plugin contract

Each package `webcheck_pro/<pkg>/__init__.py` exposes `register(platform)`; it is called once per
`Platform` (before migrations). Do all registration there – never touch the database in `register`
(tables may not exist yet); use `platform.on_ready(fn)` for anything needing the schema.

```python
# webcheck_pro/crawler/__init__.py
def register(platform):
    from .models import CrawlSite, CrawlPage
    from webcheck_pro.platform.migrations import create_tables, add_column
    platform.migrations.register("crawler", 1, [create_tables(CrawlSite, CrawlPage)], "initial")
    platform.security.register_permission("crawl:schedule", "Schedule crawls", roles=["analyst"])
    platform.jobs.registry.register("crawler.crawl", crawl_job, max_attempts=2)
    platform.connectors.register(CompanyWebsiteConnector)
    platform.privacy.register_retention_handler("crawl_pages", purge_pages, "crawled page snapshots")
    platform.privacy.register_erasure_handler("crawl_pages", erase_pages)
    platform.cli.register_command("crawl", configure_crawl_parser, run_crawl_cmd, help="Queue a crawl")
    platform.on_ready(lambda p: p.scheduler.ensure("crawler.recrawl", "crawler.recrawl_due",
                                                   cron="41 3 * * *"))
```

Known packages are imported automatically (`webcheck_pro.crawler`, `.vulnintel`, `.research`,
`.analysis`, `.ai`, `.api`, `.exports`); more via `general.plugins_extra` or the `webcheck_pro.plugins`
entry-point group; `general.disabled_plugins` skips some. A missing package is ignored; an exception
during import/`register` is logged and stored in `platform.plugin_errors` (the app keeps working).

## 3. Models and database

```python
from sqlalchemy import String, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column
from webcheck_pro.platform.db import Base, IdMixin, TimestampMixin, JSONType, UTCDateTime, utcnow
from webcheck_pro.platform.privacy import ProvenanceMixin

class CrawlPage(IdMixin, TimestampMixin, ProvenanceMixin, Base):
    __tablename__ = "crawl_pages"                 # ALWAYS prefix with your domain
    __table_args__ = (Index("ix_crawl_pages_site_url", "site_id", "url", unique=True),)
    site_id: Mapped[int] = mapped_column(ForeignKey("crawl_sites.id", ondelete="CASCADE"))
    url: Mapped[str] = mapped_column(String(2048))
    meta: Mapped[dict] = mapped_column(JSONType, default=dict)    # JSON / JSONB
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
```

* `Base` – shared `DeclarativeBase` with a naming convention; `dict`/`list` annotations map to
  `JSONType`, `datetime` to `UTCDateTime` (always timezone-aware UTC). Use `utcnow()`, never naive times.
* Mixins: `IdMixin` (BIGINT/INTEGER autoincrement PK), `UuidMixin` (32-char hex string PK),
  `TimestampMixin` (`created_at`, `updated_at`), `ProvenanceMixin` (`source`, `source_url`,
  `retrieved_at`, `method`, `reliability`, `verification`).
* Sessions: `with platform.db.session_scope() as s:` commits/rolls back. On SQLite write transactions
  start with `BEGIN IMMEDIATE` (no "database is locked" on read-then-write); use
  `session_scope(readonly=True)` for pure reads (objects stay usable after the block – they are
  expunged, not expired). `platform.db.connect(readonly=False)` gives a Core connection in a transaction.
* `platform.db.advisory_lock(session, lock_key("name"))` serialises a critical section across
  processes (PostgreSQL advisory lock; no-op on SQLite where the write lock already serialises).
* Keep the process-wide encryption key ring in mind: one `Platform` per process (tests open them
  sequentially).

## 4. Migrations (`migrations.py`)

Integer versions per domain, applied in order; platform first, then other domains alphabetically,
honouring `requires=[("platform", 1), ("vulnintel", 2)]`. Each migration runs in its own transaction
and is recorded in `schema_migrations(domain, version, checksum, description, applied_at)`.

```python
from webcheck_pro.platform.migrations import create_tables, add_column, create_index, sql

reg = platform.migrations
reg.register("vulnintel", 1, [create_tables(Cve, Cwe, KevEntry)], "initial schema")
reg.register("vulnintel", 2, [add_column("vuln_cves", "epss", "DOUBLE PRECISION", sqlite="REAL"),
                              create_index("ix_vuln_cves_epss", "vuln_cves", ["epss"])], "EPSS score")
reg.register("vulnintel", 3, [sql(sqlite="CREATE VIEW …", postgresql="CREATE OR REPLACE VIEW …")], "view")
reg.register("vulnintel", 4, backfill_fn, "backfill")     # fn(ctx: MigrationContext)
```

* Steps are idempotent: `create_tables` creates tables in their **current** model shape (checkfirst),
  later `add_column` notices the column already exists → fresh installs and upgrades converge. When you
  add a column to a model, also register a new version with `add_column(...)`.
* `MigrationContext`: `.connection`, `.dialect` (`"sqlite"`/`"postgresql"`), `.execute(sql, params)`,
  `.has_table()`, `.has_column()`, `.has_index()`, `.inspector()`.
* Never edit an applied migration: its checksum (step fingerprints: table names, SQL text, column DDL,
  function qualname) is verified and `MigrationChecksumError` is raised. Add a new version instead.
* `migrate(engine)`, `current_versions(engine)`, `pending(engine)`, `verify(engine)` exist on the
  registry; module-level `register_migration()` writes to `GLOBAL_REGISTRY` (merged on `migrate()`),
  but prefer `platform.migrations.register` in `register(platform)`.

## 5. Full-text search (`search.py`)

```python
platform.search.index("crawl", page_url, title=title, body=text,
                      fields={"host": "acme.example", "lang": "en", "tags": ["about", "team"]}, lang="en")
platform.search.index_many([Document(ns, id, title, body, fields, lang), ...])   # batch
platform.search.delete("crawl", page_url); platform.search.delete_namespace("crawl")
res = platform.search.search('acme AND (energy OR solar) -"press release" host:acme.example',
                             namespaces=["crawl"], filters={"lang": ["en", "de"]}, limit=20, offset=0)
res.total; res.items[0].score / .snippet / .snippet_html / .title_html / .fields / .updated_at
```

Query language → AST (`parse_query`): `AND`/`OR`/`NOT` (upper case; adjacent terms AND), `-term`,
`"phrase"`, `prefix*`, `term~N` (`Fuzzy`), `title:`/`body:` column restriction, any other `field:value`
= case-insensitive match on `fields` (list fields match any element; `field:val*` prefix),
`field:(a OR b)`. Errors raise `QueryParseError` (with `.position`); max 2000 chars / 200 terms.

AST classes (frozen dataclasses): `Term(text, field=None, prefix=False)`, `Phrase(text, field)`,
`Fuzzy(text, distance, field)`, `And(children)`, `Or(children)`, `Not(child)`, `MatchAll()`; helpers
`transform(node, fn)` (bottom-up rewrite), `iter_leaves(node)`, `to_query_string(node)`.
**Expansion hook** (analysis package): `platform.search.add_expander(fn)` with `fn(ast) -> ast`, e.g.
rewrite `Fuzzy` leaves into `Or(Term(...), Term(...))`; you can also pass an AST to `search()`.

Snippets are HTML-escaped with `<mark>` around matches (safe to display). Backends differ in
linguistics: SQLite uses `unicode61 remove_diacritics` (no stemming); PostgreSQL indexes `simple` +
language config (stemming, e.g. "fox" finds "foxes") but does not fold accents. Body text is capped at
`search.max_body_chars`.

## 6. Jobs, workers, scheduler

```python
from webcheck_pro.platform.jobs import JobContext, PermanentJobError, RetryJob, JobCancelled

@platform.jobs.handler("vulnintel.sync_nvd", max_attempts=5, description="Sync NVD CVEs")
def sync_nvd(ctx: JobContext, payload: dict) -> dict:
    for i, page in enumerate(pages):
        ctx.check_cancelled()                 # raises JobCancelled -> job "cancelled"
        ctx.progress(i / len(pages), f"page {i}")   # throttled DB writes; job_events row
        ctx.log("fetched page", level="info", count=len(page))
    if bad_input: raise PermanentJobError("…")       # fail now, no retries
    if rate_limited: raise RetryJob("429", delay=60)   # retry after 60 s
    return {"cves": n}                         # stored as JSON in jobs.result

jid = platform.jobs.enqueue("vulnintel.sync_nvd", {"since": "2024-01-01"}, priority=5,
                            created_by=principal.username, dedupe_key="nvd-sync", delay=None)
job = platform.jobs.get(jid)          # .status queued|running|succeeded|failed|cancelled, .progress, .result, .error
events = platform.jobs.events_since(jid, last_id)   # poll for real-time progress (id, ts, kind, level, message, progress, data)
platform.jobs.cancel(jid, actor="alice"); platform.jobs.retry(jid); platform.jobs.wait(jid, timeout=30)
```

`JobContext`: `job_id`, `kind`, `payload`, `attempt`, `max_attempts`, `created_by`, `worker_id`,
`platform`, `progress(fraction, message=None, force=False)`, `log(message, level="info", **data)`,
`is_cancelled()`, `check_cancelled()`. Other exceptions retry with exponential backoff
(`workers.retry_backoff_base * 2**(attempt-1)`, capped) until `max_attempts`, then `failed` (traceback
in the job events). Stale running jobs (no heartbeat for `workers.stale_after`) are re-queued.

Workers: `Worker(platform, concurrency=4, kinds=None).start()` / `.stop()` (GUI uses
`platform.start_background()`), `run_until_idle(timeout)` (tests/CLI), `process_one()`; standalone:
`python -m webcheck_pro worker --concurrency 8 [--kinds a,b] [--with-scheduler]`. Workers claim only
kinds they have handlers for, so start workers with the plugins loaded (the CLI does).

Scheduler: `platform.scheduler.ensure(name, kind, payload=None, cron="17 */6 * * *" | interval=3600,
timezone="UTC", missed="run_once"|"skip"|"run_all", priority=0, max_attempts=None, description="")` –
creates once, never overwrites user edits; `add()` creates or replaces. One leader per cluster
(`scheduler_leader` lease). `CronExpr.parse(expr).next_after(dt, tz)` supports lists, ranges, steps,
names, `@hourly/@daily/@weekly/@monthly/@yearly`, Vixie day-of-month/day-of-week OR semantics;
time zones via `zoneinfo` (Windows needs the `tzdata` package for non-UTC zones). Prefer cron minutes
other than :00 to spread load.

Built-in jobs: `privacy.retention_purge` (schedule `platform.retention`, daily), `platform.cache_purge`
(6-hourly), `platform.backup` (schedule `platform.backup` when `backups.schedule` is set).

## 7. Outbound HTTP (`http.py`) – mandatory for connectors

```python
client = platform.http.client("nvd", rate=0.6, cache_ttl=3600, headers={"Accept": "application/json"})
resp = client.get(url, params={"cveId": cve}, headers={"apiKey": key}, timeout=30, deadline=120)
resp.status, resp.headers, resp.content, resp.text, resp.json(), resp.from_cache, resp.raise_for_status()
data = client.get_json(url, params=...)        # raises HttpStatusError on non-2xx
```

`client(name, *, rate=None, burst=None, allow_private=None, allow_hosts=(), cache_ttl=None, headers=None,
max_bytes=None, verify=None)`; `request(method, url, *, params, headers, json, data, content, timeout,
deadline, max_bytes, cache_ttl, retries, follow_redirects=True)`; `get/head/post/get_json`.
Behaviour: per-host token bucket (`rate` > `http.host_rates[host]` > `http.per_host_rate`; shared across
clients, the stricter rate wins), retries on 429/502/503/504 + transport errors (5xx/transport only for
idempotent methods) honouring `Retry-After` up to `http.max_retry_after`, overall deadline, decoded-size
cap (`ResponseTooLarge`, gzip-bomb safe), manual redirects (credentials stripped on cross-host hops,
non-http schemes refused), SSRF guard on every hop (`ScopeError` for loopback/private/link-local/
reserved targets unless `allow_private`/`allow_hosts`/`http.allow_private_hosts`), GET cache with
ETag/Last-Modified revalidation (`resp.revalidated`). Errors: `HttpError` ⊃ `ScopeError`,
`ResponseTooLarge`, `DeadlineExceeded`, `TransportError`, `HttpStatusError(.status, .response)`.
Non-2xx responses are returned, not raised (call `raise_for_status()`).

Test with `httpx.MockTransport` via `Platform.for_testing(tmp_path, transport=…)` or
`HttpClientFactory(settings, transport=…, resolver=…, clock=…, sleep=…)` for fake time.

## 8. Connectors (`connectors.py`)

```python
from webcheck_pro.platform.connectors import Connector, CredentialField

class CompaniesHouse(Connector):
    name = "companies_house"; label = "UK Companies House"; category = "business"
    homepage = "https://find-and-update.company-information.service.gov.uk/"
    docs_url = "https://developer.company-information.service.gov.uk/"
    credential_fields = [CredentialField("api_key", "API key", secret=True, required=True,
                                         help="Free key from the developer hub")]
    terms_note = "Free API key required; 600 requests / 5 minutes."
    rate_limit = 2.0; data_types = ["company", "officer"]; personal_data = True; cache_ttl = 86400

    def search(self, q):
        self.ensure_ready()                     # ConnectorNotReady if disabled / not approved / not configured
        return self.http().get_json(URL, params={"q": q}, headers=...).get("items", [])

platform.connectors.register(CompaniesHouse)
st = platform.connectors.get("companies_house").status()   # ConnectorStatus(state=READY|NOT_CONFIGURED|NOT_APPROVED|DISABLED, message, missing)
```

Credentials: `connector.credential("api_key")` reads secret `connector.<name>.<field>`;
`set_credential(field, value, actor=…)`. `connector.options` = `[connectors.<name>]` from config.toml.
Override `missing_configuration()` for required options and `test_connection()` for a live check.
`describe()` gives a dict for UIs. Approval: approved if listed in `privacy.approved_sources`, or –
non-personal connectors only – when `privacy.auto_approve_non_personal` (default true).
`personal_data = True` connectors always need `platform.connectors.approve(name, actor=…)`.
**Never** return fabricated data when not ready – raise / report the status.

## 9. Secrets & encryption (`crypto.py`)

* `platform.secrets.set(name, value, description="", actor=…)`, `get(name, default=None)`, `has()`,
  `delete()`, `list()` (metadata only). Env override `WCP_SECRET_<NAME>` (non-alphanumerics → `_`,
  upper case). Values never appear in logs/audit.
* Encrypted columns: `mapped_column(EncryptedText("purpose"))`, `EncryptedJSON("purpose")` – AES-256-GCM
  with the purpose as associated data (not searchable; keep identifiers you query on in plain columns,
  or store a keyed hash next to them).
* Key ring in `<config_dir>/master.key`; with `WCP_MASTER_PASSPHRASE` the file is scrypt-encrypted.
  Rotation: `platform.keys.rotate()` → `reencrypt_all(platform.db)` → optionally `platform.keys.retire(old)`.
  Back up the key file: encrypted data is unreadable without it.

## 10. Audit (`audit.py`)

`platform.audit.record(actor, action, target_type="", target_id="", details=None, session=None)` – log
every state-changing action (`"crawl.start"`, `"vuln.rule.update"`, …). Pass `session=` to make it atomic
with your change. Secret-looking keys in `details` (password, token, api_key, secret…) are redacted.
`verify_chain(expected_head=None)` → `ChainVerification(ok, checked, head_id, head_hash, problems,
first_bad_id)`; `head()`; `query(actor=, action="crawl.*", target_type=, target_id=, since=, until=,
limit=, offset=)`; `export(path, "jsonl"|"csv")`; `AuditLog.verify_export(path)`. UPDATE/DELETE on
`audit_log` are rejected by DB triggers.

## 11. Security (`security.py`)

* Permissions: `PERMISSIONS` (scan:run, crawl:run, vuln:read, vuln:manage, research:run, research:read,
  data:read, data:export, data:delete, jobs:manage, ai:use, users:manage, settings:manage, audit:read,
  privacy:manage, backup:manage). Roles: admin (`*`), analyst, auditor, viewer. Add yours with
  `register_permission("crawl:schedule", "…", roles=["analyst"])` (roles are synced on ready).
* `authenticate(username, password, totp=None, recovery_code=None, source="")` → `Principal`; raises
  `AuthenticationError(.reason)` with reasons `invalid_credentials`, `locked`, `disabled`,
  `mfa_required`, `mfa_invalid`. Lockout after `security.max_failed_logins` for `lockout_minutes`.
* `Principal(username, user_id, roles, permissions, via, needs_mfa_enrolment, token_id)`: `.has(perm)`,
  `.require(perm)` (→ `PermissionDenied`). `Principal.system()`, `security.local_principal()` (desktop
  single-user mode, `general.local_mode`).
* Users: `create_user(username, password, roles, display_name=, email=, actor=)`, `bootstrap_admin()`,
  `has_users()`, `get_user()`, `list_users()`, `set_roles()`, `set_active()`, `set_password()`,
  `unlock()`, `delete_user()` (last-admin protected), `create_role()`, `list_roles()`.
* MFA: `begin_mfa_enrolment(user)` → `MfaEnrolment(secret, provisioning_uri)`; `confirm_mfa(user, code)`
  → 10 one-time recovery codes; `disable_mfa()`, `regenerate_recovery_codes()`. TOTP ±1 step, replay
  protected; secrets encrypted at rest.
* API tokens: `create_token(user, name, scopes=[...], expires_days=None)` → `(token, ApiToken)` (plaintext
  shown once, stored as SHA-256); `authenticate_token(token)` → `Principal` (scopes ∩ user permissions);
  `revoke_token(id)`, `list_tokens(user=None)`.
* Passwords: argon2id (`hash_password`, `verify_password`, `check_password_policy`).

## 12. Privacy (`privacy.py`)

* Retention: `register_retention_handler(data_type, fn(platform, cutoff) -> int, description)`; days in
  `privacy.retention_days[data_type]` (0/missing = keep forever); `purge_expired(data_types=None)`.
* Data-subject requests: `register_erasure_handler(data_type, fn(session, request) -> int)`,
  `register_correction_handler(...)`, `register_access_handler(data_type, fn(session, request) -> list[dict])`;
  workflow `submit_request(kind, subject, identifiers={}, details="", requested_by="")` →
  `execute_request(id, actor=)` (each handler in its own transaction; status completed/partial) or
  `reject_request(id, reason)`; `list_requests(status)`, `get_request(id)`.
* Consent: `record_consent(subject, purpose, source=, evidence=, expires_at=)`, `revoke_consent()`,
  `has_consent(subject, purpose, source=None, at=None)`, `list_consents()`.
* Redaction (for logs/exports, never for collection): `detect_sensitive(text, kinds=None)` →
  `[SensitiveMatch(kind, start, end, value)]`, `redact(text, kinds=None)`; kinds: email, credit_card
  (Luhn), iban (mod 97), us_ssn, uk_nino, phone.
* `Provenance(source, url, retrieved_at, method, reliability 0..1, license, note)` with
  `to_dict()/from_dict()`; `VerificationStatus.VERIFIED|UNCONFIRMED|DISPUTED|RETRACTED`. Store facts with
  `ProvenanceMixin` and keep verified facts separate from unconfirmed ones.

## 13. Notifications (`notifications.py`)

`platform.notifications.notify(title, message, severity="info|low|medium|high|critical",
category="vuln.kev", data={}, url="", channels=None)` → `DispatchResult(id, deliveries)`. Rules in
`notifications.rules` (`{category glob, min_severity, channels: ["desktop","email","webhook:soc","webhook:*"]}`;
default: desktop for all, email + webhooks for ≥ high). External channels are rate-limited
(`rate_limit_per_hour`) and de-duplicated (10 min). Webhook formats `json`/`slack`/`teams`; optional HMAC
`X-WCP-Signature: sha256=…` with `secret_name`. SMTP password secret: `notifications.smtp_password`.
GUI: `on_desktop(callback(Notification))`. `test_send(channel)`, `list()`, `mark_read()`.

## 14. Backups (`backup.py`)

`create(dest_dir=None, method="auto|sqlite|pg_dump|logical", encrypt=None, passphrase=None,
include_config=None, include_key=False, label="")` → `BackupInfo(path, created_at, size, encrypted,
method, manifest)`; `verify(path, passphrase=None)` → `VerifyResult(ok, problems, manifest)`;
`restore(path, passphrase=None, restore_config=False)` (stop workers first; runs migrations after
restore, so older backups upgrade); `list()`, `prune(keep=None)`. Logical backups restore across
dialects (SQLite ↔ PostgreSQL) provided the same master key is available.

## 15. Configuration (`config.py`)

`Config.load(path=None, paths=None, env=None)`; sections `general, database, http, crawler, workers,
scheduler, search, cache, ai, api, security, privacy, notifications, backups` + `[connectors.<name>]`.
`cfg.get("http.timeout")`, `cfg.set("http.timeout", "30")` (string coercion), `cfg.validate()`
(`ConfigError.problems`), `cfg.save()` (env overrides are not persisted). Env: `WCP__SECTION__KEY`,
aliases `WCP_DATABASE_URL`, `WCP_LOG_LEVEL`, `WCP_API_HOST`, `WCP_API_PORT`, `WCP_HTTP_PROXY`,
`WCP_HTTP_CONTACT`, `WCP_WORKER_CONCURRENCY`, `WCP_BACKUP_DIR`; `WCP_HOME` relocates all directories;
`WCP_MASTER_PASSPHRASE`; `WCP_SECRET_<NAME>`. Crawler defaults live in `config.crawler`, AI in
`config.ai`, API in `config.api` (JWT signing key: store it as secret `api.jwt_secret`).

## 16. CLI

`python -m webcheck_pro` opens the GUI; `--cli …` and `webcheck_cli.py` run the classic scanner;
`python -m webcheck_pro scan …` is the same scanner CLI. Platform commands: `init`, `migrate [--status]`,
`worker`, `scheduler`, `user add|list|passwd|mfa-enrol|mfa-disable|role|enable|disable|unlock|delete|roles`,
`token create|list|revoke`, `backup [create]|list|verify|prune`, `restore`, `audit verify|export|list`,
`config show|get|set|path`, `secrets set|list|delete`, `jobs list|show|cancel|retry|enqueue|kinds`,
`schedules list|add|enable|disable|run|remove`, `connectors list|show|approve|revoke|enable|disable|test|set-credential`,
`privacy purge|retention|requests|request|execute|reject`, `plugins`, `version`. Global options before
the command: `--home`, `--config`, `--database-url`, `-v`. Secrets/passwords only via prompt,
`--password-env VAR` / `--value-env VAR` or `--*-stdin`.

Domain commands:

```python
from webcheck_pro.platform.cli_registry import cli_actor
def configure(parser): parser.add_argument("seed"); parser.add_argument("--depth", type=int, default=2)
def run(platform, args) -> int:
    print(platform.jobs.enqueue("crawler.crawl", {"seed": args.seed}, created_by=cli_actor())); return 0
platform.cli.register_command("crawl", configure, run, help="Queue a crawl")
```

## 17. Cross-platform rules (recap)

Use `platform.paths`/`ensure_dir`/`write_private_file` (best-effort owner-only permissions; no-op on
Windows), `encoding="utf-8"` for text, no POSIX-only modules, no shell commands (`subprocess` with
argument lists only, as `backup.py` does for `pg_dump`), spawn-safe entry points.

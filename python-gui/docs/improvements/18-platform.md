# 18 – Platform services (jobs, scheduler, audit, crypto, backup, privacy, RBAC, database)

Scope: `webcheck_pro/platform/` and `tests/platform/`. New tests: `tests/platform/test_pf_improvements.py`.
They live in `tests/platform/` rather than `tests/improve/` because they need that directory's
SQLite + PostgreSQL fixtures (`make_platform`, `backend`).

## Designs and references studied
| Area | Reference |
|---|---|
| Job queue | Oban (`lib/oban/worker.ex` backoff, Lifeline orphan rescue, unique jobs) https://github.com/oban-bg/oban ; procrastinate (stalled jobs, graceful shutdown) https://github.com/procrastinate-org/procrastinate ; pgqueuer (heartbeats, dedupe keys) https://github.com/janbjorge/pgqueuer ; AWS "Exponential backoff and jitter" |
| Cron / DST | cronie / Vixie cron DST rules (jobs with `*` in the minute or hour field keep running; fixed-time jobs run once) https://github.com/cronie-crond/cronie |
| Audit log | Certificate Transparency signed tree heads, RFC 6962; Crosby & Wallach, "Efficient data structures for tamper-evident logging" |
| Key derivation | OWASP Password Storage Cheat Sheet (argon2id ≥ 19 MiB/t=2/p=1; scrypt N ≥ 2^17, r=8, p=1) https://github.com/OWASP/CheatSheetSeries ; RFC 9106; RFC 7914 |
| SQLite / PostgreSQL | SQLite WAL docs (synchronous=NORMAL, `journal_size_limit`), SQLAlchemy pooling docs (`pool_pre_ping`, `pool_recycle`), libpq `connect_timeout` |
| Authentication | OWASP Authentication Cheat Sheet (generic error messages, account lockout) |

No code or data was copied from these projects.

## Findings
| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High | `enqueue(dedupe_key=…)` checks and then inserts. Under PostgreSQL READ COMMITTED, two concurrent producers could both insert the same job | **Fixed**: per-key `pg_advisory_xact_lock`. Test runs 8 threads at once |
| 2 | High | A worker whose job was taken over after a stall kept running it. `heartbeat()` only reported cancellations, so the job ran twice | **Fixed**: `heartbeat()` also returns jobs no longer locked by this worker (or deleted). The worker then sets their cancel flag |
| 3 | High | Graceful `Worker.stop()` stopped heartbeats before running jobs finished. A drain longer than `stale_after` looked like a dead worker, and the jobs were re-run elsewhere | **Fixed**: heartbeats continue until the pool has drained. Jobs that were claimed but never started are released (new `JobQueue.release`, which does not use up an attempt) |
| 4 | Medium | Stale recovery re-queued at once. A poison job that crashes its worker process was picked up by every worker in turn | **Fixed**: recovered jobs wait the normal retry backoff and keep an error message |
| 5 | Low | `fail`/`mark_cancelled`/`set_progress`/`recover_stale` added events even when the guarded update matched no row, so a worker that had lost its lock wrote misleading history | **Fixed** |
| 6 | Medium | Cron on the night DST ends: `*/N` jobs skipped the whole repeated hour (one hour with no monitoring every autumn) | **Fixed**: cronie semantics. Wildcard jobs also fire in the repeated hour; fixed-time jobs fire once. Tested for New York, Berlin and Lord Howe (30-minute shift), and fire times strictly increase across a year |
| 7 | Medium | The audit hash chain uses no secret. Anyone who can write to the DB can drop the triggers and recompute every hash, and `verify_chain` still passes | **Improved**: HMAC anchors in `data_dir/audit_anchors.jsonl` (key derived with HKDF from the master key ring), `verify_anchors()`, incremental `verify_chain(since=…)`, a daily `platform.audit-anchor` schedule that never anchors a chain that fails verification, and a critical notification on failure |
| 8 | Low | `verify_chain` took ≈2.5 s per 200k rows through the ORM, and its problem list had no size limit | **Improved**: column rows and 10k batches (≈1.7 s per 200k, measured). Problem list capped at 1000 |
| 9 | Medium | scrypt default N=2^15 is below the OWASP minimum (2^17). The cost parameter read from the key file or a backup header had no limit (a crafted file could exhaust memory) | **Fixed**: default 2^17, accepted range 2^10..2^20, salt ≥ 16 bytes. Key files with a weaker cost are re-wrapped on unlock and never downgraded. Argon2id (64 MiB, t=3, p=4) already exceeds OWASP; unchanged |
| 10 | Medium | `KeyManager.retire()` could remove a key that still encrypts data, making that data permanently unreadable | **Fixed**: `retire(kid, db)` refuses while values use it. New `keys_in_use()` |
| 11 | High | The logical backup read each table at a different time (PostgreSQL READ COMMITTED). On SQLite it held a write lock for the whole export | **Fixed**: one `REPEATABLE READ READ ONLY` snapshot on PostgreSQL; a deferred read transaction on SQLite (WAL, writers not blocked). Tested on both |
| 12 | High | Restoring an old backup brought back data that had been erased after the backup was taken | **Fixed**: restore replays completed erasure requests from the replaced DB. It is idempotent; tested with the sqlite and logical methods |
| 13 | Medium | Scheduled backups were never verified. Backups had no age retention, so archives kept erased data indefinitely | **Fixed**: the `platform.backup` job verifies the archive (and notifies on failure). New `privacy.retention_days.backups` purger `prune_older_than()`, which always keeps the newest archive |
| 14 | Low | `verify()` extracted archive members before comparing their size (decompression bomb) | **Fixed**: the member size must match the manifest before extraction |
| 15 | High | Consent and request audit entries stored the data subject's identifier in the immutable audit log, so it could never be erased | **Fixed**: entries carry consent/request ids plus a keyed pseudonym `subject_ref` (HMAC) |
| 16 | Medium | An erasure with no registered handlers was reported "completed". A `partial` request could not be retried | **Fixed**: such requests are `partial`, and partial requests can be executed again |
| 17 | Medium | The overlap check in `detect_sensitive` was quadratic in the number of matches (a 5 MB input would take minutes) | **Fixed**: bisect over sorted spans. 120k matches take ≈0.6 s. Growth test added |
| 18 | Medium | `create_role` accepted unknown permissions (typos) and any role name (only the API validated them) | **Fixed** in the service, so CLI, GUI and API behave the same. Added `permission_matrix()` and a test that every permission checked in the code base is registered |
| 19 | Medium | "Last admin" protection was racy on PostgreSQL: two concurrent demotions could leave no admin | **Fixed**: advisory lock. Concurrency test |
| 20 | Medium | `authenticate()` answered "locked" before checking the password, which revealed that the account exists (reported by the API agent) | **Fixed**: the password is checked first. A wrong password on a locked account gets the generic `invalid_credentials`; only the correct password learns about the lock (the API's 423 contract is kept) |
| 21 | Medium | Failed MFA enrolment codes in `confirm_mfa()` did not count towards lockout (reported by the API agent) | **Fixed**: failures are committed to the lockout counter and audited; locked accounts are refused |
| 24 | Medium | `DeadlineExceeded`, `HttpStatusError` and non-http redirect errors used the raw URL, so `api_token`/`api_key` query values reached exceptions and logs. httpx transport messages and `user:pass@` userinfo were not masked either (reported by the research agent) | **Fixed**: `_safe_url` everywhere a URL goes into an error or log message. It now also masks userinfo and `session`/`credential` parameters, and `_redact_urls` cleans URLs inside third-party exception text |
| 25 | Medium | `parse_retry_after` treated HTTP-dates with a `-0000` zone as local time, so the wait was off by the machine's UTC offset (reported by the crawler agent) | **Fixed**: naive results are UTC (RFC 9110 §5.6.7). Test runs under `TZ=America/Los_Angeles` |
| 22 | Low | PostgreSQL pool: no `pool_recycle`, no `connect_timeout` (libpq waits forever by default), no `application_name`. The schema name was interpolated into SQL without validation. The SQLite WAL could grow without limit | **Fixed**: recycle 1800 s, connect_timeout 10 s, `application_name=webcheck-pro` (unless the URL sets them), schema name checked by regex, `journal_size_limit` 64 MiB |
| 23 | Low | The `jobs` retention purger computed its cutoff from wall-clock time instead of the `now` it was given | **Fixed**: `purge(before=…)` |

## Changes
Files: `jobs.py`, `worker.py`, `scheduler.py`, `audit.py`, `crypto.py`, `config.py`, `backup.py`,
`privacy.py`, `security.py`, `db.py`, `services.py`, `http.py`. One small edit to the existing
`tests/platform/test_pf_jobs.py`, needed because recovered jobs now wait the backoff.

## Tests
`tests/platform/test_pf_improvements.py`: 58 tests, run on SQLite and PostgreSQL 16. Result:
`tests/platform` gives 226 passed, 3 skipped (the pg_dump version-match test and one PostgreSQL-only
check that is skipped on the SQLite run). Also passing: `tests/api` (104), `tests/test_security.py`,
`tests/test_hardening.py`, `tests/vulnintel/test_vi_service.py`, `tests/research/test_research_service.py`,
`tests/ai`, `tests/analysis` service tests, `tests/crawler/test_crawl_integration.py`,
`tests/gui/test_gui3_auth_settings.py`, `tests/installer/test_inst_doctor.py`. bandit: clean.
Collection: 1131/1140 collected.

## Follow-ups (not done)
- Backoff jitter stays at +10%. "Full jitter" would spread retries better, but existing tests pin the current bounds.
- Clock skew: lease, heartbeat and `run_after` comparisons use each node's own clock. Using the database's `now()` would remove the skew.
- Anchors are written to a local file on each node. Shipping them to an external system (syslog/S3/RFC 3161 timestamping) would give stronger independence.
- Erasure coverage of the platform's own stores (search index, job payloads) depends on domain handlers. A built-in search-index erasure handler would help.
- Retiring the oldest key changes `subject_ref` pseudonyms.
- Password policy still requires character classes (configurable). NIST SP 800-63B recommends length plus a breached-password check instead.
- Spring-forward: a fixed time inside the gap fires one gap-length later (02:30 → 03:30); cronie fires right after the change.

## Suggested shared-doc updates
- ARCHITECTURE/INSTALL: mention `audit_anchors.jsonl` (keep it with, or ship it beside, the master key backups), the new `platform.audit-anchor` schedule, `privacy.retention_days.backups`, and that scrypt now defaults to N=2^17 (≈128 MiB, ≈0.25 s per unlock).
- CLI docs could add `audit anchor` / `audit verify --anchors` subcommands (not implemented here).

## Dependencies
None added.

## Issues outside my area
None found that were not already reported (the two security items above came from the API agent and are fixed here).

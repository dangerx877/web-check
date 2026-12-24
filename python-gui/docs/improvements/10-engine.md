# 10 – Scanner engine core

Area: `core/` (engine, target, context, module, models, new `psl.py`, `sarif.py`, `data/`), `modules/_util.py`,
`modules/security/_common.py`, `cli.py`.

## Tools studied
- nuclei engine (https://github.com/projectdiscovery/nuclei, MIT): per-host rate limit, retries, global
  timeouts, SARIF/JSON export, `-severity`-style CI gating.
- projectdiscovery httpx / fastdialer (https://github.com/projectdiscovery/fastdialer, MIT): resolve once,
  dial the resolved IP, deny private ranges at dial time.
- OWASP ZAP (https://github.com/zaproxy/zaproxy, Apache-2.0): scanner threads, per-rule timeouts, SARIF report
  layout (web locations, risk → level), shared request cache.
- WHATWG URL Standard IPv4 parser (https://url.spec.whatwg.org/#concept-ipv4-parser) and Encoding Standard
  (https://encoding.spec.whatwg.org/), UTS #46 / UTS #39 (IDNA and confusables), RFC 9110 redirects.
- SARIF 2.1.0 (OASIS) + GitHub code-scanning SARIF subset; schema from microsoft/sarif-sdk (MIT).
- Public Suffix List (https://publicsuffix.org/, MPL-2.0) and its official test vectors (CC0).

## Findings
| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High | DNS-rebinding TOCTOU: the scope check resolved the host, then httpx resolved it again to connect. | Fixed: `_GuardedBackend` (httpcore network backend) dials only addresses resolved once per scan and applies the policy to the exact IP; mixed public/private answers never dial the private ones. |
| 2 | High | Numeric IPv4 spellings (`2130706433`, `0x7f.1`, `0177.0.0.1`, `127.1`) were treated as hostnames in `Target.parse`. | Fixed: WHATWG canonicalisation (`canonical_ipv4`), invalid "ends in a number" hosts rejected. |
| 3 | Medium | `ip_is_non_public` missed NAT64 (`64:ff9b::/96`) and IPv4-compatible `::a.b.c.d`; `Target.is_private` missed mapped/CGNAT. | Fixed. |
| 4 | High | Manual redirects forwarded module-set `Authorization`/`Cookie` headers to other origins. | Fixed (stripped across origins); 303 (and 301/302 after POST) now switch to GET. |
| 5 | Medium | IDNA2003 codec: `faß.de` became `fass.de` (another domain). | Fixed: IDNA2008/UTS-46 via `idna` (already a dependency of httpx), codec fallback. |
| 6 | Medium | No homograph warning for IDN targets. | Added `Target.homograph_warning` (mixed script / whole-script Latin look-alikes), shown by the CLI; `Target.unicode_host`. |
| 7 | High | `Target.apex` used a two-label guess (`alice.github.io` → `github.io`). | Fixed: bundled unmodified PSL, exception/wildcard/default rules, PRIVATE section honoured (`apex`), ICANN-only `icann_apex`, `public_suffix`. Passes all official test vectors. |
| 8 | High | Engine: `module_timeout` counted queue time; a hung module kept its pool slot so the next module could time out without running; pool threads are non-daemon, so a hung module blocked process exit. | Fixed: own scheduler with daemon threads, timeout from actual start, timed-out module's ctx calls cancelled (per-module token). |
| 9 | Medium | No global scan timeout, no request budget, retries, proxy option. | Added `scan_timeout`, `max_requests` (target host), `retries` with exponential backoff + jitter and Retry-After (idempotent methods only, default 0), `proxy`, `trust_env`. |
| 10 | Medium | Politeness delay was global (third-party API calls slowed the target and vice versa). | Per-host delay. |
| 11 | Medium | Charset: header or UTF-8 only; legacy pages garbled; arbitrary codec names (`unicode_escape`, `zlib`) accepted. | WHATWG order: BOM > header > `<meta>` prescan > UTF-8 > windows-1252; non-text and unsafe codecs refused. `Response.encoding`, `Response.truncated`. |
| 12 | Medium | `memo` cached `ScanCancelled`, so a cancelled module could poison shared values (main page). | Fixed. |
| 13 | Medium | `ctx.dns` conflated NXDOMAIN and NODATA and cached timeouts/SERVFAIL forever. | `ctx.dns_lookup()` → `DnsAnswer(records, status)`; transient failures not cached. `ctx.dns()` return type unchanged. |
| 14 | Medium | Severity not normalised (string severities from modules broke scoring), no stable finding id, duplicate findings within a module. | `Severity.coerce` (names, synonyms, CVSS), `Finding.__post_init__`, `Finding.fingerprint` (also in `to_dict`), total sort order, per-module dedup. Score was already order independent; now proven by test. |
| 15 | Medium | No SARIF output; exit codes undocumented; no "incomplete scan" code. | `core/sarif.py` (valid against the SARIF 2.1.0 schema), `--format sarif` / `*.sarif`, `-o -`, atomic report writes, `--fail-on info`, `--fail-on-error` (exit 3), exit codes in `--help`. |
| 16 | Low | httpx raises `RemoteProtocolError` for an unparsable `Location` (e.g. `0177.0.0.1`) even without following. | Converted to `BlockedRequest`, never retried. |
| 17 | Low | `fetch_json` ignored Retry-After, retried scope refusals, decoded JSON with the HTML charset logic. | Fixed; `parse_json_body`, `retry_after` helpers. |
| 18 | Low | `_common.origin_of` raised on malformed URLs (bad port / IPv6) from hostile pages. | Returns `''`; `same_origin` false. |
| 19 | Low | A failing `on_result` callback aborted the scan. | Logged, scan continues. |

## Tests added
`tests/improve/test_engine_scope.py` (target parsing, numeric IPs, IDN, homographs, pinning/rebinding,
connect-time guard, budget, retries, redirects, per-host delay, proxy, encodings), `test_engine_core.py`
(scheduler, timeouts, cancellation, severities, fingerprints, deterministic score, SARIF schema validation,
CLI formats/exit codes/options, helpers), `test_engine_psl.py` (official PSL vectors + private section),
`test_engine_dns.py`. Fixtures in `tests/improve/engine/` (SARIF schema MIT, PSL vectors CC0; see README).
Results: 219 new tests pass; existing core/hardening/cli/security/recon/reports/gui/api/deploy suites pass;
bandit clean; full collection OK.

## Bundled data
`webcheck_pro/core/data/public_suffix_list.txt` – unmodified PSL (MPL-2.0), renamed to `.txt` so the existing
package-data globs include it; source/date/hash in `core/data/README.md`.

## Notes / limits
- With a proxy (explicit or from the environment) the proxy resolves names; only the scope pre-check applies
  (no pinning). `ctx.pinning_active` reports which case applies.
- Pinning uses httpx/httpcore private attributes (`_transport`, `_mounts`, `_pool._network_backend`); if they
  change, `pinning_active` becomes False and the pre-check remains. Tested on httpx 0.29 / httpcore 1.0.9.
- Threads a module starts itself do not inherit its cancel token.

## Follow-ups (not done)
- Module dependencies (`requires=`) in the scheduler; modules currently share work via `ctx.memo`.
- Opt modules into `ctx.cached_get` (robots.txt, security.txt, sitemap) – module owners.
- Modules that need registrar data should use `Target.icann_apex` (WHOIS/RDAP) and `apex` for DMARC/cookies.
- Use `ctx.dns_lookup` in email/takeover modules to distinguish NXDOMAIN from NODATA.
- SARIF `webRequest`/`webResponse` objects; cross-module finding dedup in the score.
- PSL refresh automation.

## Suggested shared-doc updates
ARCHITECTURE.md core section: mention `ctx.dns_lookup`, `ctx.cached_get`, `ctx.module_scope`, new ScanConfig
fields (`max_requests`, `retries`, `retry_backoff`, `max_retry_after`, `proxy`, `trust_env`, `scan_timeout`),
`Response.encoding/truncated`, `Finding.fingerprint`, `Severity.coerce`, `Target.apex` (PSL),
`icann_apex`, `public_suffix`, `homograph_warning`, `core/sarif.py`. README CLI section: SARIF, exit codes, new flags.

## Issues outside my area
- None confirmed beyond the follow-ups above. Modules that assumed `Target.apex` = last two labels
  (subdomains, email_security, whois_rdap) now get the PSL answer; for private-suffix hosts
  (`alice.github.io`) WHOIS/RDAP lookups should switch to `icann_apex`.

## Dependencies
None added. `idna` is used opportunistically (already installed as an httpx dependency; falls back if missing).
`jsonschema` is used only in tests via `importorskip`.

# 07 – Exposed files and information disclosure

Area owner: agent 07-exposure. Files: `webcheck_pro/modules/security/{sensitive_files,directory_listing,
info_disclosure,http_methods,open_redirect}.py`, `webcheck_pro/modules/recon/crawl_files.py`.
Tests: `tests/improve/test_exposure.py` (84 tests). One small edit to `tests/test_security.py` is explained
below.

## Tools and specifications studied

| Source | Licence | What we compared |
|---|---|---|
| ProjectDiscovery nuclei-templates, `http/exposures/` and `http/misconfiguration/` (git-config, ds-store-file, svn-wc-db, laravel-log-file, springboot-env, symfony-profiler, put-method-enabled, open-redirect-generic): https://github.com/projectdiscovery/nuclei-templates | MIT | paths, matchers, negative matchers for HTML, open-redirect payload spellings, the PUT check |
| OWASP ZAP passive and active rules (Application Error Disclosure 90022, Suspicious Comments 10027, Private IP Disclosure 2, X-Debug-Token Information Leak 10056, Directory Browsing 0/10033, Source Code Disclosure): https://github.com/zaproxy/zap-extensions | Apache-2.0 | error signatures, comment severity, private IP rule, debug token, listing signatures |
| gitleaks rules, `config/gitleaks.toml`: https://github.com/gitleaks/gitleaks | MIT | token formats (Slack webhook, SendGrid, GitLab, npm, PyPI, Shopify, OpenAI, Anthropic) |
| RFC 9116 (security.txt): https://www.rfc-editor.org/rfc/rfc9116 | IETF | required fields, Expires format and cardinality, https URIs, Canonical, signature, Content-Type |
| RFC 9110 §13.1.1 (If-Match) | IETF | design of the non-writing PUT probe |
| WHATWG URL Standard: https://url.spec.whatwg.org/ | CC-BY 4.0 | how browsers normalise `Location` values (`\` read as `/`, tab/CR/LF removed) |
| Source Map v3 spec: https://sourcemaps.info/spec.html | – | source map signature, `sourceMappingURL`/`SourceMap` header |

No rule files were copied. The signatures are our own, stricter rewrites that use bounded quantifiers. The
code records where each idea came from.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High (FP) | A soft-404 page that echoes the requested path could match text signatures. Example: `/swagger-ui.html` with the bare `swagger-ui` signature. | **Fixed.** The requested path, in raw, URL-encoded and HTML-escaped forms (plus the file name), is removed from the body before matching. The Swagger UI signature now needs `swagger-ui-bundle.js`/`.css`, `SwaggerUIBundle` or `id="swagger-ui"`. |
| 2 | High (FP) | Calibration used only two random paths (`/x.txt` and `/x/`). Routers that return 200 only for `*.php`, `*.bak` and so on, or only under `/actuator/`, slipped through. | **Fixed.** Calibration now uses up to 18 random paths: a generic file, a directory, a dot-file, every probed sub-directory with at least 2 probes, and every probed extension. A hit is dropped when its signature also matches a calibration body (a catch-all serving the same content everywhere). |
| 3 | Medium (FN) | The length-only soft-404 rule (±16 bytes or 5%) dropped real tiny files. Example: a 21-byte `.git/HEAD` was dropped next to a 15-byte "Page not found" 200. | **Fixed.** The length rule now applies only to weak HTML signatures (phpinfo, admin login and similar). Strong signatures (magic bytes, file structure) are dropped only when the body is nearly identical to a calibration body. |
| 4 | Medium (FP) | `sig_sql` matched any page containing "INSERT INTO". `sig_php_cfg` accepted any `define(`, for example AMD JavaScript. | **Fixed.** SQL needs a dump banner, or a statement at the start of a line and no HTML. The PHP config check needs `<?php` or `define('DB_…`. |
| 5 | Medium (gap) | Missing paths: `.env.*` variants, vim swap files, Rails `database.yml`, `WEB-INF/web.xml`, `.htaccess`, CVS, Thumbs.db, `.rar`/`.7z` backups, Symfony profiler, Laravel Telescope, Go pprof, Werkzeug console, Rails info, nginx stub_status. | **Improved.** About 20 probes added (92 in total), each with a content signature. |
| 6 | Medium (gap) | No detection of exposed JavaScript source maps. | **Fixed.** The module follows `SourceMap`/`X-SourceMap` headers and `//# sourceMappingURL=`, otherwise tries `<script>.map` (same origin, up to 5 scripts), and checks for v3 JSON. Severity is MEDIUM when `sourcesContent` is embedded, otherwise LOW. |
| 7 | Medium (FP) | Stack-trace patterns fired on ordinary pages, for example articles that quote Java traces or `ORA-00942`. | **Fixed.** Each pattern is now marked strong (framework debug page) or weak. On the 2xx main page only strong ones count. All of them count for the error-provoking probes. |
| 8 | Low (gap) | Error signatures missing for Werkzeug debugger, Spring Whitelabel, Go panic, ASP/VBScript, ColdFusion, Ignition, more SQL drivers, and named ASP.NET apps (`Server Error in '/shop' Application`). | **Improved.** |
| 9 | Low (gap) | No X-Debug-Token (Symfony profiler) or private IP disclosure checks (ZAP 10056, 2). | **Added.** X-Debug-Token is MEDIUM. Private IPs are LOW, validated with `ipaddress`, rejected inside version strings, and skipped when the target itself is private. |
| 10 | Low (noise) | A comment containing only "TODO/FIXME/debug" was rated LOW, like one mentioning a password. | **Fixed.** Credential words give LOW, developer notes alone give INFO (as ZAP does). |
| 11 | Medium (safety) | The TRACE probe ran in every SAFE scan. The open-redirect module sent external-URL payloads in the standard profile. The brief wants both active-only. | **Fixed.** TRACE, PUT and the open-redirect canary probes run only when `authorized` is set and the profile is `active`. Without that, the modules report what they found passively (OPTIONS methods, candidate parameters) and say why nothing was probed. Both modules stay `Intrusiveness.SAFE`, so the passive part still runs in the standard profile. |
| 12 | Medium (gap) | PUT was never verified, only "advertised". | **Added, guarded.** One `PUT` per scan to a random path, with an empty body and `If-Match: "wcp-nonexistent-…"`. A compliant server must answer 412 without writing (RFC 9110). 2xx → HIGH (the evidence names the path, in case a non-compliant server created an empty file). 412 → MEDIUM ("PUT handled for anonymous clients", nothing stored). 401/403/405/501 → no finding. Nothing is read back or deleted. Unlike nuclei, no file is uploaded on purpose. |
| 13 | Low (FP) | TRACE counted as "enabled" whenever the marker appeared anywhere in the body. | **Fixed.** The marker must come back as an `X-WCP-Trace:` header line. |
| 14 | Medium (FN) | The open-redirect check missed backslash payloads (`/\host`), Refresh headers and meta refresh. Its `Location` comparison was not browser-like. | **Fixed.** Three payloads (absolute, `//`, `/\`), browser-like resolution of `Location` (WHATWG), Refresh header and `<meta refresh>`. The canary is still `example.org` (RFC 2606) and redirects are never followed. |
| 15 | Low (gap) | Open-redirect candidates came only from a fixed list of parameter names. | **Improved.** Parameters whose value is a URL or an absolute path are also candidates. POST forms are skipped. More names were added; `page`, `ref` and similar were left out on purpose (pagination noise). |
| 16 | Medium (FP) | A directory listing was detected from the title alone. | **Fixed.** A listing must also link to at least one same-site entry. |
| 17 | Medium (gap) | A listing that exposes backups or keys was rated the same as an images folder. | **Improved.** Entries are extracted and names are classified (dumps, archives, keys, `.env`, swap or backup suffixes). Any sensitive entry → HIGH, with the names in the evidence. The files themselves are not fetched. Jetty, Caddy and Node listing signatures were added. |
| 18 | Medium (gap) | security.txt was only checked for Contact and expiry. | **Fixed (RFC 9116).** Violations (MUST-level): missing Contact or Expires; Expires repeated or not an RFC 3339 date-time; non-URI values (with a "use mailto:" hint); `http://` web URIs; Preferred-Languages repeated; not served over HTTPS (skipped for plain-http targets); not text/plain; charset other than utf-8. Warnings (SHOULD-level): Expires more than a year ahead; retrieval URL not in Canonical; legacy `/security.txt` location. OpenPGP cleartext signatures are unwrapped (dash-escaping, armour headers) and reported as `signed` (not verified: that needs the key). Violations raise one LOW finding. Warnings are data only. |
| 19 | Low (FP) | Interesting robots.txt entries were matched as substrings ("/latest/" hit `test`, "/capital/" hit `api`, "/golden/" hit `old`). | **Fixed.** Paths are matched on whole words, plus a few prefixes (`wp-admin`, `cgi-bin`, `server-status`). |
| 20 | Low (gap/FP) | Any `<?xml` body counted as a sitemap (RSS, XML error pages). `sitemap.xml.gz` was not read. | **Fixed.** A sitemap needs `<urlset`/`<sitemapindex`. Gzip sitemaps are decompressed with a bounded `zlib` (5 MB cap, safe against decompression bombs). |

Not done:

- `.DS_Store` file-name extraction (parsing the Bud1 B-tree). It is a useful follow-up but needs a careful
  bounded parser.
- Downloading `.git/index` to list files. It would fetch more of the repository than detection needs.
- GraphQL introspection. It needs POST bodies, which the project rules forbid.

## Tests added (`tests/improve/test_exposure.py`)

- sensitive_files:
  - the reflected path cannot satisfy a signature;
  - a tiny genuine file survives next to a short soft-404;
  - a catch-all serving the same content is suppressed;
  - calibration covers extensions and directories;
  - 19 positive and negative signature cases;
  - two local servers: a per-extension soft-404 router (no findings), and a catch-all where the real
    `.git/HEAD` is still reported.
- info_disclosure:
  - weak versus strong error patterns, plus 6 new error signatures;
  - private IPs, positive and negative;
  - source map reference and validation;
  - 5 new token formats, with masking checked;
  - a local server with a source map, X-Debug-Token and an INFO-level comment.
- http_methods:
  - standard profile, and active without authorisation, send OPTIONS only (checked in the server log);
  - the PUT probe carries `If-Match` and `Content-Length: 0`;
  - 412 → MEDIUM, 201 → HIGH; PUT and TRACE classification.
- open_redirect:
  - browser-like resolution, positives and negatives;
  - Refresh and meta parsing, URL-valued candidates;
  - backslash-only and meta-refresh vulnerable servers;
  - a safe server gives no findings; in the standard profile no probe is sent.
- directory_listing: entry extraction, sensitive names, IIS absolute links, article false positive, and a
  local server that yields a HIGH listing.
- crawl_files: a valid file, 7 parametrised violations, a signed file with warnings, findings during a scan,
  robots whole-word matching, and a gzip sitemap with strict detection.
- Growth-based ReDoS tests: 34 hostile units × (17 new parsers and every sensitive-file probe), 4× input
  growth must stay below 8× time.

The edit to `tests/test_security.py::test_directory_listing_signatures` is needed because a bare
`<title>Index of /files</title>` with no entries is no longer a listing. The fixtures now include an entry
link, and the bare title is asserted as negative.

Results (run from `python-gui/`):
`pytest tests/improve/test_exposure.py tests/test_security.py tests/test_hardening.py tests/test_recon.py
tests/api/test_api_scan.py -m "not live and not benchmark"` → **200 passed**. `bandit -ll -ii` on all six
files: no issues.

## Behaviour changes users will notice

- Standard profile: TRACE is no longer sent and open-redirect payloads are no longer sent. Both need an
  authorised active scan. Their `data` records `active_checks` and a `note`.
- Sensitive files now sends about 110 requests (92 probes plus up to 18 calibration requests) instead of about
  74, still 6 at a time and through `ctx.request`.
- New data keys: `sensitive_files.calibration`; `info_disclosure.{debug_headers, private_ips, source_maps}`;
  `http_methods.{active_checks, put, note}`; `open_redirect.active_checks`;
  `directory_listing.listings[].{entries, sensitive_entries}`; `crawl_files.security_txt.{violations, warnings,
  canonical_matches, signed, signature_verified, unknown_fields, requested_url, …}`;
  `crawl_files.sitemap.compressed`.

## Suggested shared-doc updates

- README.md line 63, the "Standard" profile row: replace "GET/OPTIONS/TRACE probes (…, methods, redirects, …)"
  with "GET/OPTIONS probes"; mention that TRACE, the guarded PUT check and open-redirect canary probes run only
  in an authorised **Active** scan.
- docs/ARCHITECTURE.md module rule 3 says "SAFE = … GET/HEAD/OPTIONS/TRACE" and "Never send destructive methods
  (PUT/DELETE/POST with payloads)". Suggested wording: "SAFE = GET/HEAD/OPTIONS. TRACE and the single guarded
  PUT probe of `http_methods` (empty body, impossible `If-Match`, so a compliant server cannot store anything)
  run only for authorised ACTIVE scans. Never send DELETE or POST/PUT with payloads." **Please review this
  rule change.** The coordinator's brief asked for a PUT check, but the current ARCHITECTURE text forbids PUT.
  If the owner prefers the strict rule, remove `_put_probe()` from `http_methods.py` (the tests in
  `test_exposure.py` that mention PUT then need deleting).
- docs/RESEARCH.md line 14: "TRACE probe (active only); PUT verified with a non-writing conditional request".

## Dependencies

None.

## Issues outside my area

None found that needed action. Note: `webcheck_pro/modules/_util.py:is_soft404_text` treats any `html` content
type as a soft-404. That is correct for robots.txt and security.txt, so I left it as it is.

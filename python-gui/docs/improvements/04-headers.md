# 04 – HTTP security headers, cookies, CORS, mixed content / SRI

Scope: `webcheck_pro/modules/security/security_headers.py`, `cookies.py`, `cors.py`, `mixed_content_sri.py`,
plus two new helper files: `_headers_util.py` and `_csp_bypass_data.py`.

## Tools studied
- **MDN HTTP Observatory** (https://github.com/mdn/mdn-http-observatory, algorithm v6, MPL-2.0): I read its
  test, scoring and grading rules (`src/analyzer/tests/*.js`, `src/grader/charts.js`) and re-implemented them.
  No code was copied, because MPL-2.0 is not on the list of allowed licences.
- **Google CSP Evaluator** (https://github.com/google/csp-evaluator, Apache-2.0): its checks (missing
  object-src/base-uri, allowlist bypasses, nonce length, deprecated directives). The JSONP and AngularJS
  bypass URL lists were copied as data, with attribution, into `_csp_bypass_data.py` (commit ad530f3).
- **OWASP Secure Headers Project**, **PortSwigger CORS research** and **Corsy** (probe ideas only).
- Specifications: CSP3, the HTML standard (X-Frame-Options), Fetch (nosniff, CORS),
  RFC 6797 (HSTS), RFC 6265bis (cookies), Mixed Content Level 2 and SRI.

## Findings and changes
| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High (FP) | When a site sent several CSP policies (several headers, comma-separated policies or `<meta>`), they were merged with "first directive wins". Browsers enforce every policy, so a site could be reported as unsafe when it was safe. | fixed: each policy is evaluated on its own, and a property counts as unsafe only if every policy allows it |
| 2 | Medium (FP) | One malformed directive name made the whole CSP "invalid" (-25). Browsers ignore only that directive. | fixed: the directive is ignored and reported as an issue; a repeated directive is reported (the first one wins) |
| 3 | Medium (FP) | Duplicate header lines were combined by httpx (`DENY, DENY` and `nosniff, nosniff`) and then graded invalid. | fixed: X-Frame-Options follows the HTML standard (conflicting values block framing); X-Content-Type-Options uses the first value (Fetch); HSTS uses the first header line (RFC 6797 §8.1) |
| 4 | Medium (FP) | A cookie being deleted (`Max-Age=0`, or `Expires` in the past, e.g. on logout) was flagged as a session cookie without HttpOnly or Secure. | fixed: deleted cookies are skipped in findings and in the score |
| 5 | Medium (FP) | `Secure=true` and `HttpOnly=1` were not recognised as flags. | fixed |
| 6 | Medium (FN) | The HSTS regex accepted `max-age=…, includeSubDomains`, which Chromium rejects, and `x-max-age=`. | fixed: strict RFC parse (duplicate directive, non-numeric value or a comma means invalid); preload eligibility is noted |
| 7 | Medium (FN) | The redirection check used a substring host match (`example.com` was treated as the same host as `example.com.evil`) and did not detect a first hop that stays on http. | fixed: added `redirection-not-to-https-on-initial-redirection` (-10) and an exact host comparison |
| 8 | Low (FP) | SRI was required for scripts from the site's own subdomains. | fixed: same registrable domain (eTLD+1), as Observatory does; common shared-hosting suffixes (github.io and others) count as public suffixes |
| 9 | Low (FN) | `integrity="sha384-abc"` (which browsers ignore) counted as SRI. A cross-origin script with integrity but no `crossorigin` attribute (the browser blocks it) was not reported. | fixed |
| 10 | Low | Mixed content: `<track>` counted as passive, loopback `http://` URLs were reported, and `upgrade-insecure-requests` was ignored. | fixed (Mixed Content Level 2 classification) |
| 11 | Medium | CORS probe labels for prefix and suffix matching were swapped. Bypass probes ran without authorisation. There were no unescaped-dot or any-subdomain probes. Multi-value or case-mismatched ACAO headers were counted as reflected. Wildcard with credentials was LOW even though browsers refuse that combination. | fixed: bypass probes run only on authorised `active` scans and are skipped once an arbitrary origin is already reflected; added a finding for a missing `Vary: Origin` |
| 12 | Info | Observatory parity: XFO DENY/SAMEORIGIN now +5; `no-referrer-when-downgrade` now unsafe; added the tests `csp-…-insecure-scheme`, `csp-not-implemented-but-reporting-enabled`, `cookies-anticsrf-without-samesite-flag` and COOP/COEP/CORP (+10 / -5); removed the 145 score cap. | improved |
| 13 | Improvement | CSP Evaluator checks: script hosts known to allow a JSONP/Angular bypass (MEDIUM), short nonces, deprecated directives. Permissions-Policy syntax check (Feature-Policy syntax makes browsers ignore the whole header). INFO finding for `X-XSS-Protection: 1`. `<meta name=referrer>` overrides the Referrer-Policy header. | added |
| 14 | Low | Cookies: prefixes are now matched case-insensitively; added checks for a mismatched Domain, a Domain equal to the host (still shared with subdomains), Partitioned without Secure, size over 4096 bytes, and Secure or prefixed cookies set from http. | added |

Deliberate divergences from Observatory (we follow what browsers do; each is documented in the module docstring):
- A repeated CSP directive is not graded invalid.
- A broad `frame-ancestors` (`*`, `https:`) is not counted as clickjacking protection: result `x-frame-options-implemented-via-csp-but-permissive`, 0.
- `ALLOW-FROM` scores 0 but does not pass, because current browsers ignore it.

## Tests
- `tests/improve/test_headers_pure.py`: 47 pure-function tests.
- `tests/improve/test_headers_modules.py`: a local test server covering duplicate and malformed headers, cookie deletion, CORS gating (standard vs authorised active), CSP bypass, mixed content and SRI, plus a linear-time check of the new parsers on 200k-character inputs.
- `tests/test_security.py`: three assertions updated for the intended behaviour changes (malformed directive, XFO +5, ALLOW-FROM).
- Results: the two new files plus `test_security.py` and `test_hardening.py`: 129 passed. The API, core, export and platform-config tests: 102 passed. bandit: clean. ruff: clean on the files changed.

## Follow-ups (not done)
- Set-Cookie headers on redirect hops: the context keeps only the final response's headers.
- `srcset`, `<link rel=icon>` and `<input type=image>` in the mixed-content scan: these need extra extraction in `_common.page_resources`, which is not my file.
- HSTS preload-list lookup (needs third-party data).
- CSP: `script-src-elem`/`-attr` granularity; Trusted Types advice.
- CORS: a preflight (OPTIONS) probe, and Safari special-character origin bypasses.
- A full Public Suffix List would replace the heuristic registrable-domain logic (that needs a dependency, e.g. `tldextract`; not added).

## Suggested shared-doc updates
README / ARCHITECTURE: security_headers now also grades COOP/COEP/CORP and checks Permissions-Policy and CSP bypass hosts; CORS bypass probes need an authorised active scan.

## Issues outside my area
- `_common.page_resources` (`webcheck_pro/modules/security/_common.py`) ignores `srcset`, `<link rel=icon|manifest>`, `<input type=image>` and `video poster`. The mixed-content scan therefore misses those resources.
- `_common.cors_probe` memoises by origin only. That is fine today, but it would return a cached response if a module ever probed a different URL with the same origin.

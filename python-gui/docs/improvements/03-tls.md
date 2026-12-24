# 03 – TLS and certificates

Files: `webcheck_pro/modules/security/tls_config.py`, new `webcheck_pro/modules/security/_tls_hello.py`,
`webcheck_pro/modules/recon/ssl_certificate.py`, `webcheck_pro/modules/recon/hsts_preload.py`.

## Tools and sources studied
- testssl.sh (https://github.com/testssl/testssl.sh, GPLv2): "sockets" mode (hand-written ClientHello), cipher-class
  grouping and severities (NULL/EXPORT/aNULL worst, RC4/DES broken, 3DES medium, CBC low), chain/expiry checks.
  Only the approach was used; no code or data copied.
- sslyze (https://github.com/nabla-c0d3/sslyze, AGPL): per-version cipher enumeration, served-chain order check,
  trust stores (Mozilla/Apple/Microsoft), must-staple / SCT reporting. Approach only.
- TLSRef "Server Side TLS" guidelines 6.0 (continuation of Mozilla's ssl-config guidelines, MPL-2.0),
  https://data.tlsref.org/guidelines/6.0.json and https://github.com/tlsref/configurator. "old" profile is gone;
  intermediate = TLS 1.2+1.3, ECDHE + AEAD only. Rules re-implemented, data file not copied (MPL is not on the
  allowed list).
- chromium/hstspreload (https://github.com/chromium/hstspreload, BSD-3-Clause): header parser and preload rules
  (`header.go`, `redirects.go`, `domain.go`); hstspreload.org status values (`database/domainstate.go`). Issue codes
  are reused as identifiers; logic re-implemented.
- IANA TLS cipher-suite registry (RFC 5246, 4492, 5288, 5289, 7905, 6655). The 95 code→name entries were
  cross-checked against an independent table (scapy's `suites.py`, used only for verification).
- RFC 6797 (HSTS), RFC 6125 (name matching), RFC 7633 (must-staple), RFC 8996, RFC 7465, RFC 5246 §7.4.2.

## Findings
| # | Sev | Finding | Status |
|---|-----|---------|--------|
| 1 | High | With OpenSSL 3 the stdlib cannot offer SSLv3, RC4, DES, 3DES or EXPORT; distros with crypto policies also block TLS 1.0/1.1. These were always "not testable" = silent false negatives. | **Fixed**: raw ClientHello probe (`_tls_hello.py`, as testssl.sh sockets mode). Accepted only if the ServerHello selects exactly the requested version and an offered suite, so no false positives. The handshake is never completed. |
| 2 | High (FP) | Every certificate untrusted on Pythons with an empty/outdated OS store (python.org macOS builds, minimal containers): HIGH "not trusted" for every site. | **Fixed**: OS store first, then retry with the certifi Mozilla bundle (comes with httpx) for issuer-not-found errors (2/19/20/21). The trust store used is recorded. |
| 3 | Med (FP) | Expiry warnings at fixed 30/14 days flagged Let's Encrypt 6-day and 45/90-day certificates during their normal life. | **Fixed**: thresholds are min(30, lifetime/3) and min(14, lifetime/6). |
| 4 | Med (FP) | Cert-trust, weak-key and weak-signature findings came from both tls_config and ssl_certificate (counted twice). | **Fixed**: tls_config keeps them as data only; ssl_certificate owns the findings. |
| 5 | Med | IP targets: tls_config turned hostname checks off, so IP-SAN mismatches were missed. | **Fixed**: `server_hostname` is always passed (Python verifies IP SANs and never sends an IP as SNI). |
| 6 | Med | Missing intermediate reported as a generic HIGH "untrusted". | **Improved**: served chain of only the leaf + issuer-not-found → MEDIUM "Incomplete chain" (needs Python 3.13+ `get_unverified_chain`; older versions keep the generic finding with a hint). |
| 7 | Med (FP) | hsts_preload judged eligibility from the main page (often `www.`), not from `https://apex/` with redirects not followed. | **Fixed**: checks the apex response itself (a redirect must carry the header) and the first hop of `http://apex/`. |
| 8 | Med | `parse_hsts` crashed on Unicode digits (`max-age=²`: `isdigit()` then `int()` raises), accepted repeated directives (browsers ignore such headers), and ignored multiple headers. | **Fixed**: ASCII digits only, length-bounded; a repeated directive makes the header invalid (LOW finding); only the first header is used. Issue codes match hstspreload. |
| 9 | Low | Status API: `include_subdomains` is not in the JSON (`json:"-"`) and was always null; `pending-automated-removal` etc. were unknown. | **Fixed**: field dropped; all 7 status values known; findings for preloaded/pending domains that no longer meet the rules (INFO for preloaded, skipped when `bulk` is false) and for scheduled removal. |
| 10 | Low | "No forward secrecy" was raised when the FS probe was not testable. | **Fixed**: three states (true/false/None); the finding needs a definite refusal. |
| 11 | Low | Only the first resolved address was tried (dual-stack hosts without working IPv6 failed). | **Fixed**: `pick_address` tries each address in turn (IPv4/IPv6). |
| 12 | Low | `ECDHE:DHE` FS probe also matched anonymous suites. | **Fixed**: explicit FS suite list. |
| 13 | Info | No profile grading. | **Added**: TLSRef 6.0 level (modern/intermediate/outside + reasons; tells you when a result is inconclusive). INFO finding for static-RSA/CBC/DHE suites on TLS 1.2. |
| 14 | Info | Weak cipher classes all graded MEDIUM. | **Improved**: NULL/EXPORT/anon → HIGH, RC4/DES → MEDIUM, 3DES → LOW (like testssl.sh). |
| 15 | – | Missing data | **Added**: hostname coverage per RFC 6125 (wildcards, IDN, CN-only note), SAN list in mismatch evidence, served chain + order check (INFO), must-staple flag, EC < 256 and DSA key findings, certificate lifetime. |

Not done (follow-ups):
- OCSP stapling / SCTs delivered via TLS extension: the stdlib `ssl` cannot see them (`ocsp_stapling` stays `null`).
  It would need either a raw handshake parser past ServerHello (CertificateStatus is encrypted in TLS 1.3) or a new
  dependency. Embedded SCT count stays in the data; there is no CT-policy finding (it would raise false positives for private CAs).
- DH group size (Logjam) and the curves the server offers: needs ServerKeyExchange parsing; a possible next step for `_tls_hello`.
- Full per-suite enumeration and server cipher-order preference (sslyze-style); TLS 1.3 suite enumeration.
- AIA fetching to complete chains; Apple/Microsoft trust stores.
- Certificates with a lifetime above 398 days or the 2026 200-day CA/B limit (needs a check that the root is public, to avoid flagging enterprise CAs).

## Scope of the deliberately insecure code
SSLv3/TLS 1.0/1.1 and broken suites are offered only by `_tls_hello.probe`: one ClientHello, read the first
record, close. `tls_config.make_ctx` raises when asked for anything below TLS 1.2. `ssl_certificate` keeps
`minimum_version = TLSv1_2`.

## Tests added
- `tests/improve/test_tls_config_probe.py` (17 + 1 IPv6 test, skipped without ::1): ClientHello wire format, SNI,
  RFC 7685 padding; parser fuzzing; never accepting a suite that was not offered; a lower-version answer is not
  support; local servers covering TLS 1.3-only (modern), intermediate, legacy TLS 1.0 + NULL + aNULL (detected
  without local OpenSSL support), static-RSA-only (no FS), CBC (INFO); address fallback.
- `tests/improve/test_tls_certificate.py`: RFC 6125/IDN matching, expiry thresholds scaled to lifetime, key rules,
  chain order, a live local PKI (root → intermediate → leaf) for the certifi fallback, the untrusted case,
  leaf-only → incomplete chain, must-staple.
- `tests/improve/test_tls_hsts.py`: parser issue codes (repeats, quotes, Unicode digits, empty, multiple headers,
  bounded input), the apex/redirect rules, and stubbed module runs (subdomain-target false positive, pending,
  manual preload entry).
- Changed existing tests for the intended behaviour changes: `tests/test_security.py::test_tls_config_against_local_tls_server`
  (SSLv3 is now testable → False; the trust finding moved to ssl_certificate) and two expiry assertions in
  `tests/test_recon.py` (a fresh 11-day certificate is no longer flagged; the weak-cert test sets a 1-year lifetime).

Results: 168 passed, 1 skipped (new tests + test_recon + test_security + test_hardening); bandit clean; the whole
suite collects (1142 tests).

## Dependencies
None added. `certifi` is already installed as a dependency of httpx; it is imported optionally.

## Suggested shared-doc updates
- ARCHITECTURE/README module table: tls_config now probes legacy protocols and ciphers with its own ClientHello
  (no local OpenSSL dependency) and reports a TLSRef 6.0 profile level. ssl_certificate falls back to the Mozilla
  bundle and owns all certificate findings.

## Issues outside my area
- `modules/security/security_headers.py:156` `analyze_hsts` uses a regex that accepts repeated directives and
  multiple headers (e.g. `max-age=31536000; max-age=0` passes), and treats `max-age` without `includeSubDomains` the
  same as with it. It could reuse `hsts_preload.parse_hsts` to report "header invalid".
- `core/target.py` `apex` is a two-level heuristic (no Public Suffix List). For `foo.github.io` the HSTS preload
  lookup uses `github.io`.
- Modules cannot see which other modules run in the scan (engine does not expose `selected` on the context), so
  shared findings cannot be de-duplicated automatically.

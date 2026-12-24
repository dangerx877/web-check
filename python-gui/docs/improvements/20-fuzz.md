# 20 – Fuzz / robustness testing, installer, legacy v1 tool

## Tools and approaches studied
- Google OSS-Fuzz / Atheris approach (coverage-guided fuzzing of parsers): https://github.com/google/atheris.
  Not added as a dependency; the ideas (seeded mutation of valid samples, crash collection with minimal
  reproducers, pinning reproducers as regression tests) are done here with the stdlib `random` (fixed seed).
- Hypothesis (property-based testing): https://github.com/HypothesisWorks/hypothesis. Not installed, so not used.
- OWASP CSV injection guidance: https://owasp.org/www-community/attacks/CSV_Injection.
- PortSwigger URL-parser SSRF bypass cheat sheet (IP encodings, userinfo/backslash/fragment tricks):
  https://portswigger.net/web-security/ssrf/url-validation-bypass-cheat-sheet.
- RFC 7208 §4.5 (SPF record selection), RFC 7489 §6.4 (DMARC `v=` tag), RFC 8461 §3.1 (MTA-STS), RFC 6797 §6.1
  (HSTS directives are case-insensitive).
- ReDoS research (polynomial backtracking with adjacent quantifiers): https://github.com/google/re2/wiki/WhyRE2.

## Part 1: fuzz tests (new, `tests/fuzz/`)
| File | Covers |
| --- | --- |
| `fuzz_helpers.py` | seeded generators, text/byte mutators, hostile-string corpus (XSS, ANSI/OSC, bidi, NUL, lone surrogates, formula prefixes, non-ASCII digits, NFKC expanders), crash collector keeping the shortest reproducer, growth-based linear-time check, tracemalloc peak |
| `test_fuzz_parsers.py` | robots.txt (crawler + recon), sitemaps (incl. gzip bomb, DTD anywhere, deep nesting), security.txt, HTML (3 parsers, JSON-LD nesting), Set-Cookie / CSP / HSTS / methods / banners / tech + WAF fingerprints, SPF/DMARC/MTA-STS/MX/SOA/DNSKEY, X.509 (mutated DER), SBOM (CycloneDX JSON/XML, SPDX JSON/tag), purl / CPE / CVSS, NVD / OSV / CVE5 / GHSA / KEV / EPSS / CWE XML |
| `test_fuzz_scope_urls.py` | `ip_is_non_public` on 40+ encodings + random-v4 property (v4 = mapped = 6to4), `ScanContext.check_scope` and `platform.http` scope guards against 31 encoded loopback/metadata URLs (hex/octal/decimal/short IPv4, IPv6-mapped, full-width dots, userinfo/backslash/fragment tricks, DNS names resolving to 127.0.0.1 via a fake resolver), API private-target detection, URL canonicalisation properties (idempotent, no credentials/fragment/controls, length cap), CrawlScope, `compile_safe_regex` |
| `test_fuzz_exports.py` | CSV/XLSX/JSON/PDF export of hostile rows: no formula cells, no control chars, valid files; safe filenames / Content-Disposition |
| `test_fuzz_legacy.py` | regression tests for the legacy-tool fixes below, DNS wire-format parser fuzz |

No live network: a fake `getaddrinfo` (numeric forms only via `AI_NUMERICHOST`) and local servers. Whole
directory runs in ~14 s. nmap XML: there is no nmap XML importer in the code base; `test_nmap_xml_parser_absent`
pins that so fuzz coverage is added if one appears.

## Issues outside my area (not fixed; each pinned by a `xfail(strict=True)` test)
| # | Sev | Where | Reproducer | Suggested fix |
| --- | --- | --- | --- | --- |
| O1 | **High** | `crawler/urls.py` `compile_safe_regex` (`_analyse`) | accepts `.*.*.*x`, `\d*\d*\d*x`, `a*b?a*b?a*x`; `re.search` on 800 chars takes ~15 s (O(n^4)), hours at MAX_URL_LENGTH; crawl include/exclude patterns come from the GUI/API | refuse more than one unbounded quantifier per pattern (or per sequence whose classes overlap), or run filters with `google-re2`; test `test_compile_safe_regex_polynomial_regression` |
| O2 | Medium | `modules/security/email_security.py:22` `txt_join` | `txt_join('"\\' * 21000)` ~6 s, 4x input ~16x time (regex `"((?:[^"\\]|\\.)*)"` restarts at every quote); TXT answers are attacker-controlled | write a small linear tokenizer (like `dns_records.unquote_txt`) or cap the input to 4 KB; `test_txt_join_quadratic_regression` |
| O3 | Medium | `vulnintel/sbom.py` `_cdx_json` / `_spdx_pkg` / `_component` | `{"bomFormat":"CycloneDX","components":[{"name":"a","licenses":["MIT"]}]}` → AttributeError (also `hashes:["x"]`, `supplier:"Acme"`, `name:5`, `metadata.component:"app"`, SPDX `externalRefs:["x"]`, `checksums:[1]`, `name:["a"]`) → unhandled 500 on import | `isinstance` checks on every nested value (skip non-dicts, `str()` scalars), or wrap the walk and re-raise as `SbomError`; `test_sbom_type_confusion_regressions` |
| O4 | Medium | `vulnintel/sbom.py:74` | `b'{"bomFormat":"CycloneDX","x":' + b"["*200000 ...` → RecursionError | catch `RecursionError` in `detect_format`/`parse_sbom` → `SbomError`; `test_sbom_deep_json_regression` |
| O5 | Medium | `vulnintel/sbom.py:130` `_cdx_xml` | truncated CycloneDX XML → `xml.etree.ElementTree.ParseError` (not `SbomError`) | `except ET.ParseError as e: raise SbomError(...)`; `test_sbom_malformed_xml_regression` |
| O6 | Medium | `vulnintel/parsers/feeds.py` (all parsers) + `vulnintel/sources.py:650,673` | `parse_osv({"id":"GHSA-x","affected":["x"]})` → AttributeError; the bulk OSV loop only catches `(ValueError, FeedFormatError)`, so one bad record aborts the whole ecosystem import (same for NVD/CVE5/GHSA/KEV type confusion) | type-check nested values in the parsers, and catch `(TypeError, AttributeError)` per record in `sources.py` with a counter; `test_feed_parsers_type_confusion`, `test_osv_type_confusion_regressions` |
| O7 | Low-Med | `crawler/sitemaps.py` `parse_sitemap` | `<?xml version="1.0" encoding="x-bogus"?><urlset/>` → LookupError, although documented "never raises" | add `LookupError` (and `ValueError`) to the `except ET.ParseError` clause; `test_sitemap_unknown_encoding_regression` |
| O8 | Low-Med | `modules/_util.py:342` `parse_x509` | cert with an unknown curve OID → `cryptography.exceptions.UnsupportedAlgorithm` from `cert.public_key()`; the SSL module loses the whole report | wrap `public_key()` and report `key_type="unsupported (<oid>)"`; `test_parse_x509_unknown_key_regression` |
| O9 | Low | `modules/recon/hsts_preload.py:22`, `modules/recon/dns_records.py:32,46` | `parse_hsts("max-age=²")`, `parse_mx(["² mx."])`, `parse_soa("ns. h. ² 1 2 3 4")` → ValueError (`str.isdigit()` is true for ², ① but `int()` rejects them) | use `v.isascii() and v.isdigit()` or `re.fullmatch(r"[0-9]+", v)`; `test_hsts_non_ascii_digit_regression`, `test_dns_non_ascii_digit_regression` |
| O10 | Low | `crawler/robots.py:124` `can_fetch` | `can_fetch("ua", "http://[::1/x")` → ValueError from `urlsplit` | `try/except ValueError: return False`; `test_robots_can_fetch_malformed_url_regression` |
| O11 | Low | `crawler/urls.py:108` `canonicalize` | `canonicalize("https://[2001:db8:x:1]/", base="https://e/")` → plain ValueError (urljoin outside the try); `try_canonicalize` copes | move `urljoin` inside the `try`; `test_canonicalize_with_base_malformed_regression` |
| O12 | Low | `core/context.py:88` `ip_is_non_public` | `64:ff9b::7f00:1` (NAT64), `::ffff:0:7f00:1` (SIIT), `::7f00:1` (IPv4-compatible) → classified public | also unwrap 64:ff9b::/96 and ::ffff:0:0/96, and treat ::/96 as non-public; `test_ip_is_non_public_embedded_ipv4_regression` |
| O13 | Info | `platform/http.py:244`, `core/context.py:223`, `api/routers/scans.py:35` | the scope check resolves the name, then httpx resolves it again (DNS-rebinding TOCTOU); an unresolvable name passes the check | pin the checked IP for the connection (custom transport / `httpcore` network backend) |

Verified OK (tests added, no bug): every encoded-loopback URL in the list is blocked by both scope guards
(urllib and httpx agree on userinfo/backslash/fragment parsing; full-width dots are normalised by IDNA in
both); DTDs are refused anywhere in sitemaps/SBOM XML; gzip bombs bounded; HTML parsers linear; CSV/XLSX
export never writes formulas; filenames safe on Windows.

## Part 2: legacy v1 tool (`osint_checks.py`) – fixed
| # | Sev | Finding | Status |
| --- | --- | --- | --- |
| L1 | Medium | SPF/DMARC/BIMI/MTA-STS matched by loose prefix: `v=spf10`, `v=DMARC10` counted | fixed: `is_spf_record` (exact `v=spf1` + space/end, RFC 7208 §4.5), `has_version_tag` (first tag exactly `v=<ver>`) |
| L2 | Medium | redirects followed into private / loopback / metadata space from a public target (SSRF) | fixed: `check_redirect_target` (http/https only; refuses non-public hops unless the target itself is private), max 8 redirects |
| L3 | Medium | `check_page`: `<title[^>]*>(.*?)</title>`, `<meta[^>]+...`, `<a[^>]+href` and the e-mail regex were quadratic on hostile pages (2 MB body) | fixed: linear `parse_page` (bounded tag/attribute regexes, single end-tag search), scan capped at 1 MB |
| L4 | Medium | people-data policy: `check_page` harvested every e-mail address on the page | fixed: only role mailboxes (security@, info@, ...) of the site's own domain (`role_mailboxes_on_page`) |
| L5 | Low-Med | bogus `charset=` in Content-Type → LookupError crashed every HTTP check; responses never closed | fixed: `decode_body` falls back to UTF-8; response closed |
| L6 | Low-Med | SSL dates parsed with `strptime("%b")` – fails under a non-English LC_TIME (Windows/Qt/Tk set the locale) | fixed: `ssl.cert_time_to_seconds` |
| L7 | Low | `Target.parse` accepted ftp:// etc., kept `user:pass@` in the URL, broke IPv6 hosts in robots/sitemap URLs | fixed: http/https only, credentials dropped, `Target.origin` with brackets |
| L8 | Low | DNS: SERVFAIL/REFUSED reported as "no records"; TID from `random`; non-ASCII names sent raw, labels > 63 bytes corrupt the packet; IPv6 resolvers ignored; on Windows queries always went to 1.1.1.1/8.8.8.8 | fixed: rcode≠0 tries next server, `secrets` TID, `encode_qname` (IDNA, length checks), AF_INET6 servers, Windows resolvers from the registry (`winreg`, no subprocess) before public fallbacks |
| L9 | Low | WHOIS read unbounded (hostile server could stream forever) | fixed: 512 KB and 3×timeout cap |
| L10 | Low | internal-link test `endswith(domain)` (evilexample.com counted internal); social regex `x\.com` matched dropbox.com, netflix.com | fixed: `host_in_domain`, host-based social list |
| L11 | Low | HSTS `max-age` matched case-sensitively and not when quoted | fixed: `hsts_max_age` |
| L12 | Low | Wayback response that is not a JSON object → AttributeError | fixed |

`web_check_gui.py`, `webcheck_cli.py`, `setup_gui.py`: reviewed, no changes needed (the port-scan check is already
opt-in with an authorization prompt; JSON/TXT export use UTF-8 explicitly).

## Not done (time) – follow-ups
- Installer (`installer/`) review for Windows behaviour was not completed; existing installer tests pass
  unchanged (`tests/installer`, non-slow). Recommended next: fuzz `installer/manifest.py` loading of a
  corrupted manifest and `uninstall.py` path containment (no deletion outside the install root via `..`/symlinks/junctions).
- Fuzz tests for `whois_rdap.parse_rdap/parse_whois`, `subdomains.parse_crtsh`, `ai/jsonutil.parse_json_object`.
- Legacy `_dns_tcp` still trusts the 2-byte length read with a single `recv(2)` (errors are caught; could loop).

## Tests
`QT_QPA_PLATFORM=offscreen python3 -m pytest tests/fuzz tests/test_hardening.py tests/installer -m "not live and not benchmark and not slow"`
→ 406 passed, 1 skipped, 36 xfailed (all strict, one per bug above). Full suite collects (1388 tests).
bandit: no new findings (B323 on the deliberate unverified re-connect is marked `nosec` with the reason).

## Dependencies
None added. `hypothesis` would make the property tests shrink automatically; optional, not required.

## Suggested shared-doc updates
- README "legacy tool" note: the v1 page check now reports only role mailboxes, and redirects into private
  address space are refused.
- docs/WINDOWS_COMPAT.md W8 can be closed (resolv.conf read with encoding; Windows resolvers read from the registry).
- CI: add `tests/fuzz` to the default test job (fast, ~14 s).

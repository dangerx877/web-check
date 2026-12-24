# 09 – Domain intelligence, history and page analysis

Scope: `modules/recon/whois_rdap.py`, `wayback.py`, `redirects.py`, `http_info.py`, `page_content.py`. New
files: `_rdap_bootstrap.py`, `data/rdap_dns.json`, `favicon.py`.

## Tools and specs studied
- RDAP: RFC 9082 (queries), RFC 9083 (responses), RFC 9224 (bootstrap), RFC 9537 (redaction), RFC 8056
  (EPP to RDAP status mapping), ICANN gTLD RDAP response profile (registrar `related` link, abuse role entity).
- EPP status codes: RFC 5731 s2.3, RFC 3915 (redemption grace period), ICANN guide
  https://www.icann.org/resources/pages/epp-status-codes-2014-06-16-en
- IANA bootstrap file https://data.iana.org/rdap/dns.json. It cannot be reached from the sandbox, so I took it
  from two independent GitHub mirrors (reg233/whois-domain-lookup, lordbasex/LordOS). Their entries matched,
  apart from two TLDs added to the newer copy. The bundled copy is publication 2026-12-02 and 594 services.
  Licence: IANA and the IETF dedicate the protocol registries, this bootstrap file included, to the public domain
  under CC0 1.0 (https://www.iana.org/help/licensing-terms, joint statement of 10 November 2021). Bundling it is
  allowed and needs no attribution. Before a release, run the `--update` command below so the file comes
  straight from IANA rather than from the mirrors.
- Wayback CDX server docs: https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server
  (collapse, filter, `fastLatest`, `limit=-N`, resume key). I also compared with how waybackurls and gau use it.
- Shodan/FOFA favicon hash: MurmurHash3 x86_32 of `base64.encodebytes(icon)`. MurmurHash3 is public domain
  (aappleby/smhasher). I checked the values against the `mmh3` package, which I installed only in the scratch
  area.
- W3C Server-Timing, RFC 7838 Alt-Svc, schema.org JSON-LD and microdata, and the Google noindex docs.

## Findings and status
| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High (policy) | WHOIS/RDAP output included the registrant's `fn` (a person's name), and the raw WHOIS text (5,000 characters) contained registrant, admin and tech names, e-mails, phone numbers and addresses | fixed: only the organisation and the abuse role are kept, and raw WHOIS is filtered to registration lines only (`redact_whois`) |
| 2 | High (policy) | page_content collected every e-mail address and every phone number in the page text | fixed: e-mails are role mailboxes only (others are counted, not listed); phones come only from `tel:` links and the organisation's own JSON-LD |
| 3 | Medium | All RDAP queries went to the rdap.org redirector only | improved: IANA bootstrap is used (longest suffix match, https preferred), with a refresh path (live once per process when the copy is older than 120 days, stored in the user cache, plus a maintainer `--update` command). rdap.org is now the fallback. A 404 from the authoritative registry no longer falls through to rdap.org |
| 4 | Medium | Thin-registry referrals to the registrar's RDAP server were not followed | fixed: followed once, through the scope guard, and merged (abuse contact, registrar expiry) |
| 5 | Medium | WHOIS status `client transfer prohibited` (with spaces) was cut down to `client` | fixed: EPP and RDAP statuses are normalised, and each one gets a meaning and who set it |
| 6 | Medium | Missed: hold, pending delete/redemption, pending transfer, and "expired but in the auto-renew grace period" | fixed: new findings with fitting severities |
| 7 | Low (false positive) | "Transfer lock not enabled" was reported for ccTLDs whose registries have no EPP locks | fixed: on a ccTLD it is reported only when other EPP locks are present |
| 8 | Info | RFC 9537 redactions were ignored | added `redacted_fields` and `registrant_redacted` |
| 9 | Medium | Redirect loops and too-long chains raised an error and the chain was lost | fixed: redirects are followed hop by hop, with loop and too-many detection |
| 10 | Medium | Not detected: HTTPS→HTTP downgrades, cross-site hops, temporary HTTP→HTTPS redirects, and meta-refresh or JS redirects (a meta refresh caused a misleading "No HTTP to HTTPS redirect" with no context) | fixed: new findings and data |
| 11 | Low | Wayback used `limit=-1` without `fastLatest` (slow) and read the resume-key separator as a capture | fixed; added the first successful capture and captures per year |
| 12 | Medium (policy/secret) | Archived URLs were printed with passwords, tokens and e-mail addresses in their query strings | fixed: those values are masked. New LOW finding "Secrets in archived URLs" (CWE-598) |
| 13 | Low | `http_version` always reads HTTP/1.1 (the client has no h2), so it says nothing about the server | improved: HTTP/2 is detected through a TLS ALPN probe (no HTTP is sent), HTTP/3 through Alt-Svc. Also added compression, caching/CDN headers, Server-Timing and a truncated-body flag |
| 14 | Low | page_content ignored `<base href>`, JSON-LD, microdata, hreflang, feeds, the manifest and robots noindex, and picked `mask-icon` as the favicon | fixed; added an INFO finding when the main page is noindex |
| 15 | Info | No favicon fingerprint for pivoting | added the `favicon` module (SAFE level, same-site icons only; HTML soft-404s are rejected by checking magic bytes). It records mmh3, MD5, SHA-256 and Shodan/FOFA queries |

## Tests
- New: `tests/improve/test_domain_rdap.py` (19 tests) and `tests/improve/test_domain_history_pages.py`
  (around 30 tests). A fake HTTP router (`tests/improve/domain/fakectx.py`) replaces the network. The tests
  cover ReDoS/linearity, hostile JSON, people-data leakage and scope-guard blocking of referrals.
- Changed existing tests, only as far as the new behaviour required: `tests/test_recon.py` (phone and e-mail
  policy) and `tests/test_hardening.py` (the removed `_PHONE_RE`).
- Results: my tests plus `tests/test_recon.py`, `test_hardening.py`, `test_cli.py`, `test_gui.py` and
  `deploy/test_deploy_packaging.py` all pass. bandit is clean. The full suite collects (1,123 tests).

## Dependencies
None added. `mmh3` is not needed because MurmurHash3 is implemented in pure Python.

## Follow-ups (not done)
- Bootstrap snapshots for IP and ASN RDAP (`ipv4.json`, `ipv6.json`, `asn.json`). IP lookups still go
  through rdap.org.
- Comparing the RDAP nameservers with the live NS records (they belong to the DNS module).
- Wayback: subdomains found through `matchType=domain`, and content-digest change detection.
- A favicon hash lookup table of known products (OWASP's favicon database is CC-BY-SA, which is not on the
  allowed licence list).
- Measuring br/zstd compression (the client advertises only gzip and deflate, by design).

## Suggested shared-doc updates
- README module list: add `favicon` (SAFE).
- ARCHITECTURE: page_content lists role mailboxes only and takes phone numbers only from tel: links and org
  JSON-LD. whois_rdap uses the IANA bootstrap.

## Issues outside my area
- `core/target.py` `Target.apex` (lines 76-83) is a two-label heuristic with no Public Suffix List. For example,
  `foo.github.io` gives `github.io` and `a.b.com.au` works only if `com` is in `_TWO_LEVEL`. This affects
  whois_rdap, redirects and every "same site" check.
- `core/context.py` `Response` has no compressed size or TTFB. That would let http_info report the
  compression ratio and the time to first byte.

# 01 – DNS reconnaissance (`dns_records`, `dns_security`)

## Tools studied
- Zonemaster test-case specifications: https://github.com/zonemaster/zonemaster/tree/master/docs/public/specifications/tests
  (ZONE01-06, DNSSEC01-05/07-09/11/14, DELEGATION01/02/04, CONSISTENCY01/04/05, NAMESERVER01/03). Only the
  thresholds and test ideas are reused. No code was copied.
- dnsx (https://github.com/projectdiscovery/dnsx): retries, wildcard filtering with random labels, record coverage.
- dnsrecon (https://github.com/darkoperator/dnsrecon): AXFR per nameserver, wildcard checks, DNSSEC presence.
- DNSViz (https://dnsviz.net/): DS→DNSKEY→RRSIG chain analysis, bogus vs. insecure.
- Mozilla Observatory / MDN (CAA, subdomain takeover guidance). SpiderFoot DNS modules (record coverage only).
- RFCs 8659 (CAA), 7505 (null MX), 2181 §10.3, 5321 §5.1, 8624 (DNSSEC algorithms), 9276 (NSEC3), 2182, 5358.

## Findings
| # | Severity | Finding | Status |
|---|----------|---------|--------|
| 1 | High | AXFR was attempted at the SAFE level (standard profile) with no authorisation | **fixed**: it now runs only with the `active` profile **and** `authorized=True`. The data shows `zone_transfer_status` |
| 2 | Medium (FP) | "DNSKEY without DS" was reported as MEDIUM "misconfigured". This is an unvalidated "island of security", not a breakage | **fixed**: now LOW "DNSSEC signed but not delegated" |
| 3 | High (FN) | DNSSEC only checked whether records existed. Bogus zones (DS mismatch, expired/invalid RRSIG) were reported as "signed". With a validating resolver they caused an opaque SERVFAIL | **fixed**: the module fetches the data with CD+DO and validates it locally with dnspython: DS↔DNSKEY digest match, RRSIG(DNSKEY) by a DS-matched key, RRSIG(SOA), validity windows, deprecated algorithms/digests, RSA key size, NSEC3 iterations. Status values: unsigned / insecure / secure / bogus / indeterminate (the resolver strips RRSIGs, so no false "bogus") |
| 4 | Medium (FP) | `caa_candidates` cut the list at 6 names, so for deep hosts the apex was dropped and "No CAA record" was reported wrongly | **fixed**: the apex is always included |
| 5 | Low | `unquote_txt` turned `\DDD` escapes into digits (e.g. `caf\195\169` became "caf195169") | **fixed**: escapes are decoded as bytes, then as UTF-8 |
| 6 | Medium | NS/SOA/DNSSEC/AXFR used the suffix heuristic `Target.apex`, which is wrong for delegated sub-zones | **fixed**: the real zone cut comes from an SOA walk (`find_zone`), with apex as the fallback |
| 7 | — (gap) | No nameserver health checks | **added**: direct RD=0 queries to each NS (first IPv4 and first IPv6 address). Checks: lame delegation, not responding, SOA serial mismatch, NS-set mismatch, parent delegation vs. zone NS, fewer than 2 NS or a single IP, open recursion. If no server in an address family answers, this is treated as a scanner connectivity problem and gives no finding |
| 8 | — (gap) | No checks for dangling records | **added**: a CNAME chain ending in NXDOMAIN (MEDIUM), NS hosts that are NXDOMAIN (MEDIUM, hijack risk), MX problems (NXDOMAIN, CNAME, IP literal, null MX mixed with other MX; LOW) |
| 9 | — (gap) | CAA correctness | **added**: parsing; unknown critical tag (MEDIUM, blocks all issuance); malformed issue/issuewild/iodef values; issuewild set without issue; data on allowed CAs |
| 10 | — (gap) | Wildcard DNS, HTTPS record, SOA timers, IDN display, IPv6 flag | **added** (wildcard: INFO finding; SOA timers: data only, because big providers deliberately use other values) |
| 11 | Low | AXFR results: every failure was labelled "refused", and the whole zone was loaded into memory | **fixed**: results are refused / timeout / error; the transfer is streamed and capped at 20,000 records; both IPv4 and IPv6 endpoints are tried |
| 12 | Low | `_ad_flag` ignored the resolver port | **fixed** |
| 13 | Low | Resolver timeouts were not retried | **improved**: `lookup()` retries once on timeout/SERVFAIL and keeps NXDOMAIN, NODATA and failure apart |

## Changes
- `webcheck_pro/modules/recon/_dns_common.py` (new; the underscore keeps it out of the module registry): lookup, raw query,
  resolver_query (CD/DO), find_zone, to_unicode (IDNA2008-safe punycode decode), random_label.
- `dns_records.py`: the changes above. The existing data keys are kept. New keys: `zone`, `host_unicode`, `ipv6`, `HTTPS`, `null_mx`,
  `mx_problems`, `soa_checks`, `caa_parsed`, `caa_summary`, `wildcard`.
- `dns_security.py`: label changed to "DNSSEC & Nameservers". New data: `zone`, `dnssec.{status,ds,signatures,nsec3,errors,warnings}`,
  `nameserver_checks`, `zone_transfer_status`. Removed: nothing (`resolver_ad_flag` and `ds_count` are kept).

## Tests added
- `tests/improve/test_dns_units.py` (12 tests): CAA, TXT escapes, SOA ranges, MX, IDN, DNSSEC analysis with signatures
  generated on the fly (secure / insecure / bogus / indeterminate / expiring / NSEC3), nameserver analysis, regex growth test.
- `tests/improve/test_dns_server_scan.py` (14 tests) with `tests/improve/dns_fakeserver.py`, a local UDP+TCP DNS server with
  resolver and authoritative modes. Full scans of a signed zone, a DS mismatch, expired signatures, an island of security,
  a SHA-1 DS, a dangling CNAME, a wildcard, lame/open-recursive/serial-mismatched NS, unreachable NS (no FP), and AXFR gating.
- Results: the tests above plus `tests/test_recon.py` and `tests/test_hardening.py` give 97 passed. Bandit is clean. Collection: 1101/1110.

## Follow-ups (not done)
- Per-type TTL anomaly checks. The recursive resolver returns TTLs that count down, so the module would have to ask the authoritative servers for TTLs.
- CDS/CDNSKEY validation (DNSSEC15-18), DNSKEY algorithm completeness (DNSSEC12/13), and validation of the parent DS chain up to the root.
- EDNS compliance (NAMESERVER02), QNAME case tests, and checks for NS names that point at a CNAME (DELEGATION05).
- SVCB/HTTPS parameter analysis (ECH, alpn), and DS lookup against parent servers directly rather than through the resolver.

## Issues outside my area
- `core/target.py:38` uses Python's `idna` codec, which implements IDNA2003. For example, `faß.de` becomes `fass.de`
  instead of `xn--fa-hia.de` (IDNA2008), so the scanner scans a different domain. A fix needs the `idna` package (IDNA2008/UTS46)
  or a warning on deviation characters (ß, ς, ZWJ/ZWNJ).
- `core/target.py:76` `apex` uses a small hard-coded suffix set, which gives the wrong apex for, e.g., `*.pvt.k12.ma.us` and
  `*.blogspot.com`. My modules work around this with an SOA walk. Other modules (subdomains, email) still use `apex`.
- `core/context.py:336` `ctx.dns()` merges NXDOMAIN and NODATA into `[]` and caches failures without retrying. This affects the takeover checks in other modules.

## Suggested shared-doc updates
- ARCHITECTURE/README module table: rename `dns_security` to "DNSSEC & Nameservers". Note that AXFR needs the active profile and authorisation.

## Dependencies
None added.

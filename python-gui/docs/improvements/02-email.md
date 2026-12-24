# 02 – E-mail security (`email_security`)

Files owned: `webcheck_pro/modules/security/email_security.py` (module), new
`webcheck_pro/modules/security/_email_parsers.py` (pure parsers/validators),
new `webcheck_pro/modules/security/_smtp_probe.py` (bounded STARTTLS probe).
Tests: `tests/improve/test_email_security.py` (31 tests).

## Tools and specifications studied

| Source | What was compared |
|---|---|
| checkdmarc – https://github.com/domainaware/checkdmarc (Apache-2.0): `spf.py`, `dmarc.py`, `mta_sts.py`, `smtp_tls_reporting.py`, `bimi.py`, `smtp.py` | SPF lookup / void-lookup accounting (duplicate includes counted again, MX > 10 → permerror), DMARC tag validation and the `_report._dmarc` authorisation check, MTA-STS policy rules (no redirects, `text/plain`, max_age bound), TLS-RPT syntax. Behaviour only; **no code copied**. |
| RFC 7208 (SPF) | §4.5 one record, §4.6.4 10 DNS-querying terms + 2 void lookups, §5.2 include of a domain without SPF → permerror, §5.5 ptr deprecated, §6.1 redirect ignored when `all` present. |
| RFC 7489 / RFC 9989 (DMARC, DMARCbis) | p/sp/np/pct/t/adkim/aspf/rua/ruf; §6.6.3 invalid p with valid rua → p=none, multiple records → no DMARC; §7.1 external destination verification. |
| RFC 6376, RFC 8301, RFC 8463 (DKIM) | key record tags, revoked key (`p=`), RSA ≥ 1024 bits (2048 recommended), Ed25519. |
| RFC 8461 (MTA-STS), RFC 8460 (TLS-RPT) | TXT `v=STSv1; id=`, policy fields, `*.` MX pattern matching (one label), mode semantics. |
| RFC 7505 (null MX), RFC 5321 §5.1 | `0 .`, MX must be a host name. |
| RFC 6698 / RFC 7672 (DANE for SMTP) | TLSA syntax, usages 0/1 unusable for SMTP, DANE-EE matching against the leaf certificate. |
| M3AAWG Email Authentication Recommended Best Practices (2020) | Severity rationale for lookup-limit and SPF flattening advice. |
| BIMI Group implementation guide | DMARC enforcement prerequisite, VMC/CMC `a=` requirement. |

## Findings (before this change) and status

| # | Severity | Issue | Status |
|---|---|---|---|
| 1 | High (accuracy) | Diamond includes (two includes that both include the same domain) were reported as a **"loop"** and counted **once**; receivers count them twice → false loop error and undercounted lookups. | **Fixed**: loops are detected only against ancestors; repeated includes reuse a cached result but are counted every time (as checkdmarc / receivers do). |
| 2 | High (FP) | A DNS timeout/SERVFAIL on any lookup aborted the module; partial failures could not be distinguished from missing records. | **Fixed**: every lookup goes through a wrapper; failures go to `data.lookup_errors` and never produce "No SPF/DMARC record". |
| 3 | Medium (FP) | `v=spf1` prefix match accepted `v=spf10…`, DMARC matched any `v=dmarc1…` prefix. | **Fixed**: exact version matching (`v=spf1` + space/end, `v=DMARC1` + `;`/end). |
| 4 | Medium | `txt_join` did not decode dnspython escapes (`\\`, `\DDD`), corrupting non-ASCII and backslash content. | **Fixed**. |
| 5 | Medium (FN) | `redirect=` records were judged by their own (absent) `all`; the effective policy of the redirect target was ignored (e.g. `redirect=_spf.google.com` reported as spoofable). | **Fixed**: effective `all` follows redirect; no "neutral" finding for redirect records. |
| 6 | Medium (FN) | SPF syntax errors (unknown mechanisms, bad ip4/ip6, duplicate redirect, `include` without domain, CIDR out of range) were silently accepted although they cause permerror. | **Fixed**: new "SPF evaluation ends in a permanent error" (MEDIUM) listing all causes, including includes/redirects to domains without SPF, MX > 10 and loops. |
| 7 | Medium (FN) | Void lookups were counted only for includes without SPF; `a`/`mx`/`exists` targets were never queried. | **Fixed**: void lookups per RFC 7208 §4.6.4 for include/a/mx/exists (macros skipped), finding at > 2 (LOW). |
| 8 | Medium (grading) | > 10 lookups was LOW although it makes SPF fail for all mail. | **Raised to MEDIUM**. |
| 9 | Medium (FN) | `+all` defeats DMARC (forged mail passes aligned SPF), but the verdict said "protected" if DMARC was p=reject. Overly broad `ip4`/`ip6` ranges not detected. | **Fixed**: verdict "spoofable" for `+all`; new "SPF authorises very large IP ranges" (HIGH ≤ /8 IPv4 or ≤ /16 IPv6, MEDIUM < /16 or < /32). |
| 10 | Medium | Multiple DMARC records: the first was used; receivers apply no DMARC. | **Fixed**: MEDIUM finding, record ignored for the verdict. |
| 11 | Medium (FN) | DMARC tags not validated: `rua=addr@x` without `mailto:` (reports never sent), invalid pct/adkim/aspf/t, p missing with valid rua. | **Fixed** (LOW "syntax errors"; RFC 6.6.3 handling). |
| 12 | Low | DMARCbis `t=y` (test mode) and `np=none` not considered. | **Fixed** (LOW each; `t=y` counts as not enforced). |
| 13 | Low | External rua/ruf destinations never verified (`<domain>._report._dmarc.<dest>`). | **Fixed** (INFO; at most 5 destinations). |
| 14 | Medium (FP) | Any TXT at `<sel>._domainkey` (e.g. a wildcard TXT/SPF record) counted as a DKIM key; revoked keys (`p=`) counted as active. Key size never checked. | **Fixed**: real DKIM parsing; revoked/malformed keys reported; RSA < 1024 bits MEDIUM, 1024 INFO; Ed25519 supported. Selector list expanded from 8 to 26 documented provider selectors (no brute force), queried in parallel. |
| 15 | Low | MTA-STS policy not validated (version/mode/max_age/mx, `text/plain`, TXT id, multiple TXT); MX hosts never compared with the policy. | **Fixed**: "MTA-STS policy invalid" (LOW), "MX hosts not covered by the MTA-STS policy" (MEDIUM in enforce: mail loss; LOW in testing), testing/none mode INFO. |
| 16 | Info | No null-MX awareness (RFC 7505): parked domains got noise. | **Fixed**: null MX recognised (MTA-STS/DANE/STARTTLS skipped); invalid null MX mixed with other MX (LOW); MX pointing to IP literal (LOW); MX host without A/AAAA (LOW). |
| 17 | Info | TLS-RPT / BIMI only listed, never validated. | **Fixed**: syntax checks; BIMI flagged (INFO) when DMARC is not enforced or the record is invalid. |
| 18 | Info | No DANE. | **Added**: TLSA at `_25._tcp.<mx>` (up to 5 MX), syntax check (MEDIUM when malformed: DANE senders defer mail), usage 0/1 INFO. DNSSEC is **not validated** (noted in data). |
| 19 | Info | No STARTTLS check. | **Added**, only when `authorized=True` **and** the profile is `active`; MX IPs pass `ctx.check_scope` and a non-public-address check; EHLO/STARTTLS/QUIT only, bounded replies, 8 s timeouts, max 3 MX hosts. Reports: no STARTTLS (MEDIUM), TLS < 1.2 (LOW), invalid certificate (MEDIUM with MTA-STS enforce, else INFO), TLSA mismatch with the served certificate (MEDIUM). |
| 20 | Grading | "No SPF" was MEDIUM even when an enforced DMARC policy blocks forgery; "neutral SPF" likewise. | **Graded**: LOW when DMARC is enforced at 100 %. |
| 21 | – | Missing MTA-STS and DANE for a domain that receives mail. | **Added** as INFO (needs an on-path attacker). |

Not done:
- RFC 8020 `_domainkey` NXDOMAIN shortcut (needs NXDOMAIN vs NODATA, which `ctx.dns` does not expose).
- DNSSEC validation for DANE (needs AD-bit / validating resolver support in `ctx.dns`).
- SPF macro expansion (static analysis cannot know the sender IP; counts are reported as a minimum).
- BIMI SVG / VMC download and validation (would fetch third-party content for a cosmetic feature).
- Checking `_dmarc.<host>` for subdomain targets (the organisational domain is checked; a note is added).

## Data changes (backwards compatible)
Kept keys: `domain, mx, spf, spf_parsed, spf_lookups, spf_void_lookups, spf_errors, dmarc, dmarc_tags,
dkim_selectors_found, dkim_note, mta_sts, tls_rpt, bimi, spoofable`. New: `mx_hosts, null_mx,
spf_effective_all, spf_warnings, spf_tree, dmarc_policy, dmarc_external_destinations, dkim_keys,
dkim_selectors_checked, dkim_dangling_cnames, bimi_parsed, dane, dane_note, starttls, starttls_note,
lookup_errors, note`. The `spoofable` verdict for "SPF -all, no enforced DMARC" changed from
"partially protected (…)" to "weak (…)", and `+all` is now always "spoofable (…)".
`count_spf_lookups` additionally returns `permerrors`, `all` (effective) and `macros`.

## Tests added (`tests/improve/test_email_security.py`)
Parser tests (TXT escapes, exact versions, SPF syntax errors/warnings, diamond includes, void lookups,
redirect effective `all`, MX > 10, macros and lookup cap, DMARC tags, DKIM key sizes/revocation/wildcards,
MX/null MX, MTA-STS policy + patterns, TLS-RPT, BIMI, TLSA, DANE-EE matching with a generated certificate);
module tests with a fake resolver and fake HTTP (well-configured domain → nothing above INFO, DNS failure
→ no "missing record" FP, weak domain → each finding and its severity, `+all` and duplicate records,
null-MX parked domain, redirect, external rua, MTA-STS unreachable/passive profile, STARTTLS gating on
authorisation+profile, scope refusal of private/documentation IPs); a local SMTP server (self-signed vs
trusted certificate, no STARTTLS, reply flood, closed port); growth-based linear-time tests for all parsers.

Results: `tests/improve/test_email_security.py tests/test_security.py tests/test_hardening.py` → 108 passed.
bandit (`-ll -ii`) clean; ruff clean on the changed files.

## Dependencies
None added (uses dnspython, cryptography and the stdlib, already required).

## Suggested shared-doc updates
- README / ARCHITECTURE module table: "Email Security" now covers SPF (lookup + void limits), DMARC
  (incl. RFC 9989 `t`/`np`, report authorisation), DKIM key strength (26 common selectors), null MX,
  MTA-STS (policy validation + MX coverage), TLS-RPT, BIMI, DANE/TLSA, and — only in authorised active
  scans — STARTTLS on port 25 of up to three MX hosts.

## Issues outside my area
- `osint_checks.py:250-253` `check_email_security` (standalone script): prefix checks
  (`startswith("v=spf1")`, `startswith("v=sts")`) accept e.g. `v=spf10…`; it only lists records and does
  none of the validation above. Its own `registrable_domain` heuristic (line 56) is separate from
  `Target.apex`, so the two tools can pick different organisational domains.
- `webcheck_pro/core/target.py:76` `Target.apex` is a two-label heuristic (`_TWO_LEVEL`); domains like
  `example.github.io` or `foo.com.au`-style suffixes not in the set give the wrong organisational
  domain, which affects which `_dmarc` record is checked. A PSL-based helper would fix it.
- `ctx.dns` collapses NXDOMAIN and NODATA into `[]` and drops the AD flag; exposing both would enable
  the RFC 8020 DKIM shortcut and DNSSEC-aware DANE reporting.

## Follow-ups
- Expose DNSSEC status from `ctx.dns` and report DANE as effective / not effective.
- Optional organisational-domain lookup via the Public Suffix List (would need a dependency or a vendored
  list; not added here).

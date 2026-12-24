# 05 – Subdomain discovery and takeover

Owned files: `webcheck_pro/modules/recon/subdomains.py`, `webcheck_pro/modules/security/subdomain_takeover.py`,
new `webcheck_pro/modules/security/_takeover_fingerprints.py` (data).

## Tools studied

| Tool | What was compared | Licence |
|---|---|---|
| [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) `pkg/subscraping/sources/*` | which passive sources need no key (`NoKey` / `OptionalKey`), their endpoints and response formats, how crt.sh `name_value` is split | MIT |
| [owasp-amass/amass](https://github.com/owasp-amass/amass) (passive mode) | scope handling and wildcard-aware resolution (from its documentation) | Apache-2.0 |
| [projectdiscovery/dnsx](https://github.com/projectdiscovery/dnsx) | wildcard filtering with random labels per parent domain | MIT |
| [EdOverflow/can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) `fingerprints.json` (76 services) | the vulnerable / edge case / not vulnerable status per service, fingerprints, CNAMEs, NXDOMAIN conditions | **CC BY 4.0** (checked `LICENSE`): data reused with attribution |
| [projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) `http/takeovers/` (73 templates), `dns/azure-takeover-detection.yaml`, `dns/elasticbeanstalk-takeover.yaml`, `dns/detect-dangling-cname.yaml` | stricter matchers (words joined with AND, HTTP status, negative words, headers), the Elastic Beanstalk region rule, the Azure suffix list, the S3 account-regional-namespace exclusion | MIT |
| [Microsoft Learn: prevent dangling DNS](https://learn.microsoft.com/azure/security/fundamentals/subdomain-takeover) | Azure resource suffixes | documentation (facts only) |

Where the data came from is recorded in the docstring of `_takeover_fingerprints.py`.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High (false positive) | Zendesk ("Help Center Closed") and Unbounce were reported as **HIGH** takeovers, but can-i-take-over-xyz lists both as *Not vulnerable*. The Unbounce fingerprint `The requested URL was not found on this server.` is Apache's default 404 text, so it matched far too often. | fixed: 23 not-vulnerable providers are recognised and never give a takeover finding. An NXDOMAIN target is reported only as a LOW stale record. |
| 2 | High (false positive) | CNAME matching used bare substrings for `.s3.` and `s3-website`, so names like `cdn.s3.mycorp.com` were taken as AWS S3. | fixed: matching is now on DNS-label suffixes only. S3 has its own endpoint parser, and account-regional-namespace buckets (`-<12 digits>-…-an`) are excluded as in nuclei. |
| 3 | Medium (false positive) | Every Elastic Beanstalk NXDOMAIN was reported as HIGH. Only region-qualified names (`x.<region>.elasticbeanstalk.com`) can be re-registered (nuclei). | fixed: names without a region are reported as a MEDIUM dangling record. |
| 4 | Medium (accuracy) | The HTTP fingerprint was one substring check with no status or header conditions. S3 `NoSuchBucket` alone matched, and so did Surge.sh "project not found" with any status. | fixed: every condition must hold: `body_any`, `body_all`, `body_none` (negative), `body_exact`, `http_status`, `content_type`, `location_any` (taken from the nuclei matchers). |
| 5 | Medium (accuracy) | The status per service was not kept: GitHub Pages, Heroku, Shopify and Tumblr ("edge case" upstream) were reported as HIGH. | fixed: vulnerable → HIGH, edge case → MEDIUM with "(edge case, verify manually)". The status is shown in the finding and in the data. |
| 6 | Medium (gap) | CNAME targets whose own registrable domain no longer exists (anyone can register it) were not told apart from an ordinary dangling CNAME. | improved: the registrable domain gets an SOA query; NXDOMAIN → HIGH "CNAME points to an unregistered domain". |
| 7 | Medium (gap) | Fingerprints were out of date: Pantheon's text changed, and the list lacked Azure suffixes (`web.core.windows.net`, `azurefd.net`, …), Discourse, Agile CRM, Help Scout, Helprace, JetBrains, Ngrok, Readme, Read the Docs, Strikingly, SurveySparrow, Uberflip, UptimeRobot, Worksites, Netlify, Vercel, Webflow, Wix, Tilda, Intercom and others. | improved: 39 vulnerable or edge-case services (40 entries) and 23 not-vulnerable services. |
| 8 | Medium (scope) | A scan of `alice.github.io` used apex `github.io` and asked crt.sh for every GitHub Pages site. Those names were then resolved and HTTP-probed by the takeover module, which is out of scope. | fixed: `scope_domain()` keeps the scope at the customer site on 37 shared-hosting suffixes. Both modules use it. |
| 9 | Medium (accuracy) | No wildcard DNS filtering: under `*.example.com` every CT name counted as "live". | fixed: wildcard probing with two random labels per parent zone (up to 15 zones, cached). Names that only return the wildcard answer get `wildcard: true`, are not counted in `live_count`, and are listed in `wildcard_zones`. |
| 10 | Low (UX / noise) | A wildcard or shared dangling target produced one finding per host (up to 150). | fixed: findings are grouped by (kind, service, CNAME target, severity) as "… (+N more)" with every chain in the evidence. |
| 11 | Low (politeness) | The number of HTTP fingerprint probes had no limit. | fixed: at most 40 probes (`MAX_HTTP_PROBES`). Not-vulnerable providers are never probed. Probes still need the SAFE level, go through `ctx.request` (scope/SSRF guard) and do not follow redirects. |
| 12 | Low (coverage) | Passive sources were only crt.sh, Certspotter (fallback) and HackerTarget, run one after another. | improved: added the key-less AnubisDB and subdomain.center (endpoints as in subfinder). Sources run in parallel, one request per provider. Each name records which sources returned it. |
| 13 | Low (parsing) | Values containing CRLF, IDN (Unicode) names and non-list JSON error bodies were not handled. | fixed: values are split on any whitespace, names converted with IDNA to punycode, non-list responses raise a clean per-source error, malformed Certspotter rows are skipped, the crt.sh query uses `deduplicate=Y`, and the domain is URL-encoded. |
| 14 | Low (coverage) | AAAA-only hosts were shown as unresolved. | fixed: AAAA is queried when there is no A or CNAME. |
| 15 | Info | No optional brute force. | added: a small documented wordlist (`WORDLIST`, 64 common service labels, filtered for wildcards). It runs **only** when `authorized=True` and the profile allows ACTIVE checks. |

Not done:
- A-record fingerprints (SmartJobBoard `52.16.160.97`, Worksites `69.164.223.206`) and released cloud IPs (elastic-IP takeover): they need IP-ownership data, and a match on a bare IP is weak evidence.
- NS-delegation takeover (lame delegation to DigitalOcean / Route 53 / Azure DNS zones that no longer exist): it needs authoritative queries to each delegated name server and better SERVFAIL handling. Good next step.
- Services without a CNAME I could verify (Campaign Monitor, Canny, Cargo, Short.io, SmugMug, GetResponse, Frontify, …) were left out rather than guessed.
- Certspotter pagination and keyed sources (SecurityTrails, VirusTotal, …): left out because they need API keys.
- HudsonRock (a key-less source in subfinder) was rejected on purpose: it is infostealer-log data and conflicts with the people-data policy.

## Changes

- `subdomains.py`: `scope_domain`, `SHARED_SUFFIXES`, `WORDLIST`, `parse_name_list`, `merge_sources`, `is_wildcard_answer`, `wildcard_for`; parallel sources; provenance; wildcard marking; AAAA fallback. New output keys are `scope`, `wordlist_used`, `wildcard_zones`, and per-name `sources`, `wildcard`, `aaaa`. Existing keys are unchanged.
- `subdomain_takeover.py`: new detection model (see the module docstring); `match_fingerprints`, `http_matches`, `is_s3_hostname`, `eb_has_region`, `registrable_domain`, `group_verdicts`. `classify()` stays backward compatible: it still accepts a plain body string and gains a `registrable_nx` parameter. Row data adds `service_status`, `verdict`, `http_status` and `target_domain_nxdomain`.
- `_takeover_fingerprints.py`: fingerprint data with source and licence attribution.
- `tests/test_security.py::test_subdomain_fingerprints`: one assertion changed. GitHub Pages is now MEDIUM (edge case), not HIGH.

## Tests

- `tests/improve/test_subdomains_recon.py` (24 tests): CT parsing (wildcards, CRLF, e-mail SANs, out-of-scope names, row caps), IDN, the AnubisDB and subdomain.center parsers, provenance, scope on shared hosting, wildcard marking, AAAA, all sources plus the Certspotter fallback (fake context, no network), wordlist gating by authorisation and level, wildcard filtering of wordlist hits, module output, and linear time on hostile input.
- `tests/improve/test_subdomains_takeover.py` (34 tests): fingerprint table consistency, provider recognition, the substring false matches that are now blocked, the EB region rule, not-vulnerable providers, S3 needing both strings and a 404, edge-case severity, header and negative conditions, NXDOMAIN rules, unregistered domains, grouping, HTTP probes only at SAFE level, the probe limit, the scope filter, and IP skip.
- Run: `pytest tests/test_security.py tests/test_recon.py tests/test_hardening.py tests/improve/test_subdomains_*.py` → 160 passed. `bandit -ll -ii` reports nothing. All 1142 tests still collect.

## Dependencies

None added. A Public Suffix List library (for example `tldextract`) would make `Target.apex` and `scope_domain` exact. I did not add one; the small built-in suffix list covers the common shared-hosting platforms.

## Suggested shared-doc updates

- README module table: the subdomain sources are now crt.sh, Certspotter (fallback), HackerTarget, AnubisDB and subdomain.center. The takeover check uses can-i-take-over-xyz statuses (CC BY 4.0) and nuclei matchers (MIT).
- `docs/RESEARCH.md`: replace the old fingerprint table with a pointer to `_takeover_fingerprints.py`.
- Third-party notices / credits: add the "can-i-take-over-xyz, EdOverflow and contributors, CC BY 4.0" attribution.

## Issues outside my area

- `webcheck_pro/core/target.py` `Target.apex` (line 76) is a two-level heuristic with no Public Suffix List. For example, `alice.github.io` has apex `github.io`, and suffixes like `example.pvt.k12.ma.us` are wrong. Other modules that use `apex` for third-party lookups (WHOIS, email security, HSTS preload) are affected in the same way. Reproduce with `Target.parse("https://alice.github.io").apex` → `'github.io'`.

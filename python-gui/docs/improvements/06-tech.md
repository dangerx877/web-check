# 06 – Technology fingerprinting (tech_stack, js_libraries, waf_cdn, waf_probe)

## Tools studied
- retire.js, https://github.com/RetireJS/retire.js (Apache-2.0): `repository/jsrepository.json` and
  `node/lib/retire.js` (extractor types, `§§version§§` placeholder, `isAtOrAbove`/`toComparableParts`
  version order, `excludes`, hash detection, bundler-hash filtering).
- webappanalyzer, https://github.com/enthec/webappanalyzer (GPL-3.0): studied the rule *format* only
  (headers/cookies/meta/html/scriptSrc/implies/excludes, `\;confidence:N`). **No rules or data were copied.**
- wafw00f, https://github.com/EnableSecurity/wafw00f (BSD-3-Clause): used for signature *ideas*
  (vendor cookies and headers, block pages); all regexes were written for this project.
- Provider IP-range lists (Cloudflare, Fastly, AWS ip-ranges.json): only AWS is reachable from this sandbox;
  not implemented (see follow-ups).

## Findings
| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High | js_libraries used a hand-written table of 16 libraries and ~60 CVEs; outdated (e.g. moment 2.29.4 and lodash 4.17.21 are affected by newer advisories) and no coverage of axios, DataTables, select2, CKEditor, … | **Fixed**: bundled retire.js `jsrepository.json` (78 components, 836 advisories, unmodified, Apache-2.0, `data/retirejs/LICENSE` + `NOTICE` with SHA-256) matched offline by new `_retire.py` |
| 2 | Medium | File-content detection only looked at banners in the first 4 KB; minified bundles without banner were missed | **Fixed**: full retire.js `filecontent`, `filecontentreplace` and SHA-1 `hashes` matching (600 KB cap) |
| 3 | High (DoS) | retire.js regexes are written for JS and contain unbounded wildcards (`[\s\S]*`, `.*`, `(.*\n)*`, leading `[\s]+`) – quadratic/polynomial on hostile script bodies in Python | **Fixed**: patterns rewritten at load (top-level gaps split into sequential searches with a failure cache; inner wildcards bounded; leading-whitespace anchored; literal-prefix anchoring, 64 starts max; 2 s budget). Worst case measured 0.62 s on 600 KB adversarial inputs; growth test added |
| 4 | Medium | tech_stack: `Server: Apache-Coyote/1.1` (Tomcat) also reported Apache httpd | Fixed |
| 5 | Medium | tech_stack: WordPress version taken from any `/wp-…?ver=` script, i.e. jQuery's or a plugin's version | Fixed (only `wp-emoji-release.min.js?ver=`; meta generator preferred) |
| 6 | Medium | tech_stack: Werkzeug version reported as *Flask* version (wrong CVE matching downstream) | Fixed: Werkzeug signature with version; Flask implied, confidence 50, no version |
| 7 | Low | `X-AspNetMvc-Version` reported as ASP.NET version | Fixed: separate "ASP.NET MVC" |
| 8 | Medium | URL-ish rules (`/wp-content/`, `cdn.shopify.com`, `Drupal.settings`, `_paq.push` …) matched visible page text | Fixed: new `urls` (resource URLs) and `js` (inline scripts) rule types |
| 9 | Medium | No confidence: generic indicators (`_x_session` cookie, `X-Runtime`, `XSRF-TOKEN`, `frontend` cookie, `csrftoken`) reported as certain | Improved: `\;confidence:N` patterns, summed per technology (cap 100), implied technologies inherit the lower confidence, `min_confidence` filter, `implied` flag |
| 10 | Low | Version choice was "first match wins" | Fixed: header/meta > script/url > markup, then most specific |
| 11 | Low | No `excludes` (AngularJS + Angular both reported on Angular 2+ pages) | Fixed |
| 12 | – | Coverage | Improved: ~45 new self-written signatures (Craft CMS, Umbraco, Discourse, Astro, SvelteKit, Remix, Jetty, Traefik, Fly.io, Render, WP Engine, Kinsta, Pantheon, Acquia, Clarity, OneTrust, Polyfill.io, PHP-on-Ubuntu/Debian hints, …) |
| 13 | Medium | waf_cdn: plain Varnish (`Via: 1.1 varnish`) reported as Fastly | Fixed (Fastly needs Fastly-specific headers / POP-style `X-Served-By`) |
| 14 | Medium | waf_cdn: `x-amzn-requestid` (API Gateway) or ALB cookie listed as a **WAF** | Fixed: split into AWS WAF / AWS ELB / AWS API Gateway |
| 15 | Low | waf_cdn coverage | Improved: DataDome, PerimeterX/HUMAN, Huawei Cloud WAF, Qrator, ArvanCloud, CDN77, CloudFront `Server` |
| 16 | Medium | waf_probe: block-page signature matched even when the normal page contains it (site mentioning "ModSecurity") | Fixed: signature must not be on the baseline page |
| 17 | Medium | waf_probe probed `target.url`, which may only be a redirect in front of the app | Fixed: probes the final main-page URL |
| 18 | Low | waf_probe said "No WAF detected" although CDN/WAF headers were present; baseline challenge pages were ignored | Fixed: separate INFO finding when hints exist; baseline block page (403/429… + signature) counts as WAF |
| 19 | Info | Passive mode never sends attack-like payloads | Confirmed: waf_probe is SAFE; waf_cdn (PASSIVE) is headers/cookies only |

## Changes
- `webcheck_pro/modules/security/_retire.py` (new): retire.js matcher, version order, `stats()`,
  developer updater `python -m webcheck_pro.modules.security._retire --update`.
- `webcheck_pro/modules/security/data/retirejs/{jsrepository.json,LICENSE,NOTICE}` (new).
- `js_libraries.py`: curated table now detection + EOL only; vulnerabilities from retire.js; data adds
  `component`, `npm`, `detection`, `max_severity`, per-vuln `severity/cwe/ghsa/info`. retire.js
  `critical` is capped at HIGH (client-side exposure), the original value stays in data. `max_cvss` is now
  always `None` (retire.js has no CVSS; the old hand-entered scores were dropped).
- `tech_stack.py`: rules/engine as above; new keyword arguments `urls`, `inline_js`, `min_confidence`;
  new fields `confidence`, `implied`. Legacy callers without `urls` get src/href values from markup.
- `waf_cdn.py`, `waf_probe.py`: as above.
- Existing tests edited (behaviour change from newer data): `tests/test_security.py` jQuery 1.8.3 now
  checks CVE-2020-11023 (retire.js places CVE-2020-11022 at >= 1.12.0) and moment's "clean" version is 2.31.0.

## Tests added
`tests/improve/test_tech_fingerprinting.py` (22 tests): bundled data + licence, retire.js version order,
ranges/excludes, pattern splitting, uri/filename/content detection, hostile-input growth test, assessment,
curated+retire merge, a local test server serving a banner-less minified jQuery bundle, tech_stack FP
regressions, confidence, excludes, OS hints, waf_cdn and waf_probe FP regressions.
Results: improve + test_recon + test_security + test_hardening: 124 passed; tests/vulnintel 135 passed;
packaging test 25 passed; bandit clean; full suite collects (1097 tests).

## Follow-ups (not done)
- CDN detection from DNS CNAMEs (`*.cloudfront.net`, `*.edgekey.net`, `*.fastly.net`, …) and from
  published IP ranges (needs cloudflare.com / api.fastly.com / gstatic.com, blocked here; fetch at run time
  with cache, only when `use_third_party`).
- Fetch cross-origin CDN scripts for content/hash matching (politeness/third-party decision).
- retire.js `func` extractors need a JS engine (not done); one lodash pattern is skipped (variable-width
  look-behind).
- A scheduled refresh of the retire.js snapshot (CI job) and showing database date in the GUI.

## Suggested shared-doc updates
- README / ARCHITECTURE: mention `data/retirejs` (Apache-2.0) in third-party notices; tech_stack results now
  carry `confidence` and `implied`.

## Issues outside my area
- `tests/vulnintel` and `tests/deploy` both have a `conftest.py` imported as top-level module `conftest`;
  running `pytest tests/vulnintel tests/deploy/test_deploy_packaging.py` in one invocation fails collection
  (`ImportError: cannot import name 'fixture_bytes' from 'conftest'`). Each runs fine alone; the full
  `pytest tests` collection works.
- `webcheck_pro/vulnintel/normalize.py` `PRODUCT_ALIASES` lacks retire.js component names that
  js_libraries may now emit as `key` for non-curated libraries (e.g. `axios`, `jquery.datatables`,
  `select2`, `ckeditor`); `import_scan_report` will keep them without CPE/purl. The `npm` field in
  js_libraries data could be used to build the purl.

# 11 – Web crawler (`webcheck_pro/crawler/`)

## Tools and specifications studied

| Source | What I compared |
|---|---|
| RFC 9309, Robots Exclusion Protocol – https://www.rfc-editor.org/rfc/rfc9309 | grouping, longest match, Allow/Disallow ties, `*` / `$`, percent-encoding table (§2.2.2), 500 KiB limit, 4xx / 5xx handling |
| Google robots.txt reference parser – https://github.com/google/robotstxt (Apache-2.0) | product-token extraction from user-agent lines, accepted misspellings, missing colon, which lines end a user-agent list |
| Scrapy – https://docs.scrapy.org/en/latest/topics/autothrottle.html, https://github.com/scrapy/protego (BSD-3) | AutoThrottle (delay follows latency; error responses never lower it), Retry-After handling, Protego matching semantics |
| w3lib `canonicalize_url` – https://github.com/scrapy/w3lib (BSD-3) | query sorting, keeping `+` / `%2B` separate, fragment removal |
| Heritrix 3 – https://github.com/internetarchive/heritrix3 (Apache-2.0) | `StripSessionIDs` / `StripSessionCFIDs` canonicalisation rules, `TooManyPathSegmentsDecideRule` (20), `PathologicalPathDecideRule` (repeated segments) |
| GNU wget | robots.txt handling and meta-refresh following (behaviour only) |
| sitemaps.org protocol 0.9 and Google sitemap extensions (image, video, `xhtml:link` hreflang), and Google's support for RSS 2.0 / Atom 1.0 feeds as sitemaps | entry parsing, extension namespaces, 50,000 URL / 50 MB limits |
| WHATWG Encoding Standard (label → encoding table), HTML "encoding sniffing", MIME Sniffing | charset detection order, `iso-8859-1` → windows-1252, sniffing HTML when Content-Type is missing |
| WHATWG URL Standard; UTS #46 | backslash as `/` in http(s), IDNA 2008 non-transitional (`faß.de` → `xn--fa-hia.de`) |
| projectdiscovery katana – https://github.com/projectdiscovery/katana | extracting JS endpoints (not adopted, see follow-ups) |

I re-implemented behaviour only. No code or data was copied. The session-id names and trap defaults
come from Heritrix (Apache-2.0); the source is noted in the code.

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 0 | **High (security, SSRF)** | The engine automatically allow-listed every seed host that resolves to a private, loopback or link-local address (`_private_seed_hosts`). Any caller who could create a crawl (API domain router, profiles, CLI) could therefore make the server fetch internal services such as `http://127.0.0.1:…/` or intranet hosts. Redirects, links, robots.txt and sitemap entries pointing to private addresses were already refused: the platform client checks every hop and only the exact seed host was allow-listed. | Fixed: private seeds are only allow-listed with the new `allow_private_seeds=True`, which `validate()` only accepts together with `authorized_owner=True`, and which is recorded in the `crawl.start` audit entry. Without both, the SSRF guard refuses them (`scope_blocked`, zero requests). The CLI has a new `--allow-private` flag. Tests: `tests/crawler/test_crawler_improvements_ssrf.py` (loopback seed refused; redirects, links, meta refresh, robots and sitemap entries to `127.0.0.1`, `[::1]`, `10/8`, `169.254.169.254`, `localhost` and intranet names never requested, with or without the opt-in; an opted-in private seed cannot redirect to another private host) |
| 1 | High (correctness) | `canonicalize()` decoded and re-encoded query strings with `parse_qsl`/`urlencode`. `q=a%2Bb` (a literal plus) became `q=a+b` (a space), so the crawler requested a **different resource**. `a=` and `a` were also merged into one. | Fixed: the raw query is split on `&`/`=` without decoding, and only the percent-encoding is normalised |
| 2 | High (correctness) | Sitemap parser read any element whose local name is `loc`. In image or video sitemaps, `<image:loc>` replaced the page URL. In entries where `<image:image>` came after `<loc>`, the image URL was crawled and stored as the page. | Fixed: only direct children of `<url>`/`<sitemap>` in the sitemap namespace (or no namespace / the old Google namespaces) are read |
| 3 | Medium (politeness) | robots.txt `User-agent: WebCheckPro/3.0` (a versioned UA line) never matched our product token, so we fell back to `*`. | Fixed: user-agent values are reduced to their product token, as in Google's parser |
| 4 | Medium (politeness) | Percent-encoded unreserved characters in patterns (`/%7Euser`, `/foo/bar/%62%61%7A`) did not match canonical paths (RFC 9309 §2.2.2 table). | Fixed: patterns and paths are normalised the same way |
| 5 | Medium (DoS) | The wildcard matcher was O(len(pattern)·len(path)) with backtracking. A hostile robots.txt (5,000 rules like `/*a*a*a…b`) could cost about 10¹⁰ steps per URL. | Fixed: patterns are split at `*` and the literal pieces found with greedy leftmost `str.find` (exact for this pattern language). Tested on hostile input |
| 6 | Medium (politeness) | A robots.txt larger than 2 MiB became "disallow all". RFC 9309 says to parse at least the first 500 KiB. | Improved: the crawler retries with `Range: bytes=0-524287` (500 KiB) and parses a 206 response. If the server ignores Range, it keeps the conservative full disallow |
| 7 | Medium (politeness) | No adaptive throttling. A slow or overloaded server was hit at the configured rate, and 429/503 responses did not slow later requests. | Fixed: AutoThrottle-style latency tracking in `HostPacer`, plus `backoff()` on 429/503 that honours `Retry-After` (capped at `max_crawl_delay`) and doubles the host interval. Config `auto_throttle` (default on). Stats `backoffs_per_host` and `throttle_per_host` |
| 8 | Medium (accuracy) | HTTP 429 was classed as `http_4xx`, which counted as a **broken link** with severity "high" in the SEO issues. Non-standard codes ≥ 600 (for example 999) were classed as `http_5xx`. | Fixed: new `rate_limited` category (not in `BROKEN`, reported as an info-level `rate_limited` issue). ≥ 600 → `error` |
| 9 | Medium (accuracy) | Charset handling: `iso-8859-1`/`ascii` labels were decoded as real Latin-1, which garbles curly quotes (browsers use windows-1252). The BOM did not take precedence over the header, `gb2312`/`shift_jis`/`euc-kr` were not mapped to their WHATWG supersets, and pages without a declared charset that were not UTF-8 got U+FFFD replacement characters. | Fixed: `detect_encoding()` follows WHATWG order (BOM > HTTP > meta prescan > XML declaration > valid UTF-8 > windows-1252) and uses the WHATWG label table |
| 10 | Medium (coverage) | Responses without a Content-Type were never parsed, so their links were lost. | Fixed: WHATWG-style HTML sniffing when the type is missing or unknown |
| 11 | Medium (traps) | No crawl-trap protection beyond `max_depth`/`max_pages`. Endless calendars, relative-link loops (`/a/b/a/b/…`) and facet permutations used up the page budget. | Fixed: `trap_reason()` (more than 20 path segments, a segment repeated more than twice, more than 25 query parameters) and a per-URL-template budget `max_urls_per_template` (default 1000; digits folded, query values ignored). Skips are reported in `trap_skipped` and `trap_samples`. All limits are configurable, and 0 turns a check off |
| 12 | Low (canonicalisation) | Session ids (`;jsessionid=`, `PHPSESSID`, `ASPSESSIONID…`, `CFID`/`CFTOKEN`, 32-character `sid`) were not stripped, so each visit created duplicate URLs. | Fixed (applies when `strip_tracking_params` is on) |
| 13 | Low (canonicalisation) | Backslashes were only fixed in absolute `http:\\` URLs, and IDN used IDNA 2003 (`faß.de` → `fass.de`, which browsers do not do). | Fixed: WHATWG backslash handling for http(s), and UTS #46 non-transitional via the `idna` package that ships with httpx (falls back to the standard library) |
| 14 | Low (robots) | Misspellings that Google accepts (`dissallow`, `useragent`, `user agent`, …) and a missing colon were ignored. A `Crawl-delay` line between two user-agent lines split the group. | Fixed, matching Google's parser |
| 15 | Low (coverage) | The meta-refresh target was not followed. wget, Screaming Frog and search engines treat it like a redirect. | Fixed: parsed with the WHATWG declarative-refresh steps and followed as a link (`rel=refresh`) |
| 16 | Low (coverage) | Sitemaps: `xhtml:link` hreflang alternates were ignored, and RSS 2.0 and Atom 1.0 feeds were rejected as "unexpected root". | Fixed: alternates are parsed and validated (absolute URL, language code or `x-default`, self-reference), with advisory warnings that do not invalidate the entry. RSS and Atom are parsed (`kind` = `rss`/`atom`) |
| 17 | Low (change tracking) | Crawl diff flagged every content-hash change the same way: a changed date looked like a rewrite. | Improved: the diff now records `content_distance` (SimHash Hamming distance) and `minor`, and the summary records `minor_changes` |
| 18 | Low (perf) | The near-duplicate report computed each group's maximum distance by checking every pair against every group (O(pairs × groups × size)). | Fixed: one pass |

### Checked and found correct (no change)
- RFC 9309 status handling: 4xx → allow all, 5xx/unreachable → disallow all, 429 → disallow, 500 KiB parse cap, up to 5 redirects, `/robots.txt` always allowed, the longest match wins and Allow wins a tie.
- Sitemaps: XXE / entity expansion is refused, gzip decompression is bounded, and the 50,000-entry and 50 MB limits are enforced.
- Frontier memory: the seen set is capped (200 k), with a fallback to the database, and the heap is capped.
- Link checker: HEAD with a GET fallback for 4xx/5xx/405 (avoids false "broken" from servers that reject HEAD).

## Tests added
- `tests/crawler/test_crawler_improvements_units.py` (52 tests): robots token, typos, grouping, percent-encoding, longest match, wildcard semantics table, hostile-pattern timing; canonicalisation (`+`/`%2B`, query shape, session ids, backslashes, IDN); traps and templates; config validation; sitemaps (image, video, hreflang, gzip, RSS, Atom, foreign `loc`, DTD refused); charset detection order and windows-1252; HTML sniffing; meta refresh; `rate_limited` classification; Retry-After; AutoThrottle and back-off with a fake clock; SimHash sanity; a growth-based ReDoS check for every new regex.
- `tests/crawler/test_crawler_improvements_ssrf.py` (5 tests): the SSRF checks listed under finding 0.
- Existing tests that crawl the local 127.0.0.1 test site (`test_crawl_integration.py`, the benchmark in `test_crawl_ssrf_bench.py`) now pass `allow_private_seeds=True, authorized_owner=True`.
- `tests/crawler/test_crawler_improvements_integration.py` (3 tests, using its own local HTTP server): end-to-end checks of sniffing, charset, meta refresh, calendar trap budget, pathological path, 429 back-off and report issue, sitemap `image:loc`, versioned UA robots group, minor change diff; oversized robots.txt with and without Range support.

Results: `pytest tests/crawler tests/test_hardening.py tests/research/test_research_connectors.py -m "not live and not benchmark"` → 174 passed (the research connector tests use `RobotsRules` and the extractor). The GUI crawler page test passes, and the whole suite still collects (1135 tests). `bandit -ll -ii` on the crawler package → no issues.

## Follow-ups (not done)
- AutoThrottle observes latency including the platform client's own 429/503 retry sleep. This errs on the polite side.
- **JS endpoint extraction (katana-style).** Not done. Extracting URLs from inline or linked JavaScript with regexes produces many false positives and needs careful ReDoS-safe patterns. It deserves its own change with a corpus of real bundles.
- robots.txt is matched against the *canonical* URL that is actually requested. With `sort_query` on, a `Disallow: /search?q=` does not match `/search?a=1&q=x` after sorting. This is correct by the letter of the RFC, because we request the sorted URL, but `sort_query=False` is more faithful for sites that use query-order rules. Consider checking both forms.
- The sitemaps.org "same directory" rule is not enforced, because Google no longer applies it strictly. Only the cross-host rule is reported.
- `near_duplicate_pairs` skips buckets with more than 5000 members to bound the worst case, so near-duplicates in huge template-identical page sets can be missed.
- hreflang alternates from sitemaps are counted and validated but not persisted per entry, which would need a model column and migration.

## Dependencies
None added. `idna` is already installed as an httpx dependency. It is used if present, with the standard-library IDNA 2003 codec as the fallback.

## Suggested shared-doc updates
- ARCHITECTURE / README crawler section: mention the new options `auto_throttle`, `max_path_segments`, `max_segment_repeats`, `max_query_params` and `max_urls_per_template`; the new stats keys `trap_skipped`, `trap_samples`, `backoffs_per_host` and `throttle_per_host`; the `rate_limited` category; RSS/Atom sitemaps; and the `content_distance`/`minor` fields in crawl diffs.

## Issues outside my area
- `webcheck_pro/gui/pages/crawler.py` (~line 148): the GUI passes `authorized_owner` but has no control for the new `allow_private_seeds`. Desktop users who want to crawl their own intranet or localhost sites need a checkbox there, or the global `http.allow_private_hosts` setting.
- `webcheck_pro/platform/http.py` `parse_retry_after()` (line ~193): for an HTTP-date with a `-0000` zone, `email.utils.parsedate_to_datetime` returns a naive datetime, and `.timestamp()` then reads it as *local* time. The wait is off by the machine's UTC offset. Reproduce with `parse_retry_after("Wed, 21 Oct 2015 07:28:00 -0000", now=1445412480.0)` on a machine with a non-UTC timezone. The fix is to treat a naive result as UTC. The crawler has its own corrected copy in `crawler/fetcher.py`.

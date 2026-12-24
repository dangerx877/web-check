# 21 – Parser and regex robustness fixes

Follow-up to `20-fuzz.md`: fixes for the issues it pinned with `xfail(strict=True)` (O1, O2, O7–O11) plus three
security-module issues. The xfail markers are removed; the reproducers are now normal passing tests.
References: Mixed Content Level 2 (https://www.w3.org/TR/mixed-content/#category-upgradeable), HTML "parse a
srcset attribute" (https://html.spec.whatwg.org/multipage/images.html#parsing-a-srcset-attribute), RE2
"WhyRE2" (https://github.com/google/re2/wiki/WhyRE2).

| # | Sev | Where | Fix |
| --- | --- | --- | --- |
| 1 (O1) | High | `crawler/urls.py` `compile_safe_regex` | New overlap analysis (`_tokens` / `_check_runs`): a run of variable-width items not split by a mandatory character the earlier items cannot match may hold at most one unbounded quantifier, and a bounded width product of 4 (with one unbounded quantifier) or 1000 (without). Items after the last mandatory element are ignored (they never backtrack). Checked inside branches, lookarounds and quantified groups too; case-insensitive flags honoured. `.*.*x`, `\d*\d*\d*x`, `a*b?a*x`, `a*a*$`, `.*\d+x` are refused; `^/products/[^/]+/reviews/.*`, `.*/admin/.*`, `/\d{4}/\d{2}/` still work. The existing rules (nested quantifiers, quantified alternation, backreferences, 300-char limit) stay. New `safe_search()` caps the subject at `MAX_URL_LENGTH` (2048); `CrawlScope.filters_allow` uses it. |
| 2 (O10) | Low | `crawler/robots.py` `can_fetch` | unparsable URL → `False` |
| 3 (O7) | Low-Med | `crawler/sitemaps.py` | `LookupError` / `ValueError` (unknown or wrong `encoding=`) reported as a parse problem |
| 4 (O11) | Low | `crawler/urls.py` `canonicalize` | `urljoin` moved inside the `try`: only `InvalidUrl` is raised, as documented |
| 5 (O2) | Medium | `security/_email_parsers.py` `txt_join` | linear `_quoted_strings` scanner replaces the quadratic regex; an unterminated last string is ignored |
| 6 (O9) | Low | `recon/dns_records.py` | `_isnum` (ASCII digits) in `parse_mx`, `parse_soa`, `parse_caa` and `unquote_txt` (`\DDD` escapes; `"\²²²"` also crashed) |
| 7 (O8) | Low-Med | `modules/_util.py` `parse_x509` | `UnsupportedAlgorithm`/`ValueError` from `public_key()` → `key_type="unsupported (<SPKI OID>)"`, `key_size=None`; rest of the report kept. The 20-fuzz reproducer used an invalid DER OID (it failed in `load_der_x509_certificate`, so the xfail passed for the wrong reason); it now uses a well-formed unknown curve OID. |
| 8 | Medium | `security/_headers_util.py` | `_TWO_LEVEL` and the hand-written shared-hosting list removed; `registrable_domain` uses `core.psl` (PRIVATE section included, like browsers). Fallback when the PSL file is missing: last two labels. Fixes e.g. `example.com.au`, `example.co.jp`, `*.herokuapp.com`, PSL exception rules. |
| 9 | Medium | `security/_common.py` `page_resources` | adds `srcset` (img/source, `imagesrcset`), `<link rel=icon / apple-touch-icon / mask-icon>`, `manifest`, all `preload`s (as=image/audio/video passive, others blockable), `<input type=image>`, `<video poster>`; `rel` parsed as a token list. `mixed_content_sri.UPGRADEABLE_KINDS` updated per Mixed Content L2 (srcset = blockable). New `srcset_urls()` (linear, 4 KB / 32 URLs cap). |
| 10 | Low | `security/_common.py` `cors_probe` | memo key is `(url, origin)`; optional `url` argument (default target URL) |

## Tests
New `tests/improve/test_21_fixes_parsers.py` (52 tests: legit/unsafe regex lists, 400 random accepted patterns
timed on 2048-char adversarial subjects, canonicalize, robots, sitemap, txt_join semantics and speed, digits,
X.509, PSL same-site, resources/mixed-content classification, srcset, CORS memo). Removed xfails in
`tests/fuzz/test_fuzz_parsers.py` and `tests/fuzz/test_fuzz_scope_urls.py` (and the matching `allowed=`
exceptions in the fuzz loops). Run: tests/fuzz, test_hardening, test_security, test_recon, tests/crawler,
tests/improve (headers, PSL, email, DNS, TLS, exposure, engine), api/exports/core: all pass; remaining xfails are
the SBOM/feed items (O3–O6) owned elsewhere. bandit: no findings.

## Not done / outside scope
- O3–O6 (SBOM/feeds), O12/O13 (scope guard) not part of this task.
- `modules/security/subdomain_takeover.py:160` still has its own two-label `registrable_domain`; should use
  `core.psl` too.

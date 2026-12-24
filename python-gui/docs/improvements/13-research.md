# 13 – Organisation research sources

Scope: `webcheck_pro/research/` (connectors, records, service) and `tests/research/`.

## Sources studied
- ROR API v2: server source https://github.com/ror-community/ror-api (MIT): query params, list/matching
  serializers, `{"errors": [...]}` payloads, Client-Id rate limits (50 vs 2000 requests / 5 min), ID checksum
  (`generaterorid.py`).
- OpenSanctions / yente: https://github.com/opensanctions/yente (MIT): `/search/{dataset}`,
  `/entities/{id}?nested=true`, 308 redirects for merged ids, `Authorization: ApiKey`; data licence
  CC BY-NC 4.0 (opensanctions/opensanctions README).
- GLEIF API: pygleif (https://github.com/ggravlingen/pygleif, MIT) real record fixtures: `ocid`, `mic`,
  `spglobal`, `conformityFlag`, `relationships.*.links`, reporting exceptions.
- OpenAlex docs: https://github.com/ourresearch/openalex-docs (credit limits, polite pool, optional api_key,
  filter syntax, paging, ROR lookup).
- SEC EDGAR (companyfacts/submissions/frames), Companies House, OpenCorporates, Wikidata: reviewed against
  the documentation already cited in each connector (live docs hosts are blocked in this sandbox).

## Findings
| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High | Service merged organisations on **any** identifier, incl. `ticker` (reassigned after delistings) and `domain`; `STRONG_ID_SCHEMES` was defined but unused | Fixed: only strong schemes (+isin, ein, grid) resolve |
| 2 | High | Identifiers not normalised across sources (bare vs URL ROR ids, unpadded CIKs, OpenCorporates `jur/num` vs URL, `us_de` vs `US-DE`) → missed merges | Fixed: `records.normalize_identifier` / `normalize_jurisdiction` |
| 3 | High | SEC financial summary picked the latest value from 10-Q or 10-K, so quarterly / Q4-only values were shown as "annual" | Fixed: annual forms only, ~1-year durations, latest end then latest filing |
| 4 | Medium | Credential query parameters (OpenCorporates `api_token`, OpenAlex `api_key`) could appear in error messages shown to the UI | Fixed in research layer (`redact`); root cause outside area (below) |
| 5 | Medium | Wikidata identifier claims (LEI, CIK, ROR, OpenCorporates) used unvalidated → crowd-sourced typos could merge different organisations | Fixed: validated (LEI check digits etc.); added P2622 Companies House ID |
| 6 | Medium | OpenAlex `raw_affiliation_strings.search` filter took user text verbatim; `,` / `|` / `!` change the filter expression | Fixed (`filter_value`), institution id validated |
| 7 | Medium | Responses of an unexpected JSON shape raised `AttributeError` inside parsers | Fixed: `request_json(expect=dict)` gives a clear error |
| 8 | Medium | No ROR source (research organisations) | Added `ror` connector (search, fetch, affiliation matching, relationships, Client-Id aware pacing) |
| 9 | Medium | No sanctions/risk source | Added `opensanctions` connector: organisations only (`schema=Organization`, every Person/Directorship dropped, ownership only org↔org), key required for hosted API, self-hosted yente via `base_url` |
| 10 | Low | GLEIF: only LAPSED flagged; always probed parent endpoints (404s) at 60 req/min; ignored `ocid`; page size capped at 100 (API allows 200) | Fixed: all stale statuses, link-driven parent vs reporting-exception requests, `ocid`→`opencorporates_url`, successor/associated entity |
| 11 | Low | GLEIF sole proprietorships carry a person's name as legal name | Flagged `extra.natural_person_business` (follow-up: UI handling) |
| 12 | Low | Attribution not on records; Crossref/GitHub had no licence | `Provenance.note` defaults to attribution; `get_organisation()["attributions"]`; licences added |
| 13 | Low | SEC search by CIK used the CIK as the name | Fixed: name from company_tickers.json |
| — | Info | Companies House key: stays optional (connector reports `not_configured` until set); OpenCorporates key documented; pagination/backoff/caching come from platform HTTP client (429/5xx retry with Retry-After, ETag cache) | Reviewed, OK |
| — | Info | People policy: officers/PSCs/insiders/authors still gated by `*_people` approval; no person search added | Verified; new sources return no person data |

## Tests added
`tests/research/test_research_improve.py` (13 tests) with fixtures in `tests/research/fixtures_improve/`
(provenance and licences listed in the test module docstring). Results: `tests/research` 62 passed;
`tests/analysis` 75 passed; `tests/test_hardening.py` 46 passed; bandit clean; 1089/1098 collected.

## Issues outside my area
- `webcheck_pro/platform/http.py` `HttpClient.request`: `DeadlineExceeded(f"deadline exceeded for {method} {url}")`
  uses the raw URL (with query credentials) instead of `_safe_url(url)`.
- `webcheck_pro/analysis/scoring.py` `DEFAULT_GRADES` has no `opensanctions` entry (suggest ("B", 2)).
- `tests/research` and `tests/analysis` cannot run in one pytest invocation (both have a top-level
  `conftest` imported as `from conftest import …`).
- Platform `RateLimiters.get` never raises a host's rate, so ROR speeds up after a Client-Id is set only after restart.

## Suggested shared-doc updates
README / docs: list the `ror` and `opensanctions` sources; OpenSanctions needs `connectors.opensanctions` API key
(non-commercial free; CC BY-NC 4.0) or `base_url`; optional ROR client ID and OpenAlex premium key.

## Follow-ups
SEC XBRL frames (cross-company comparisons) not implemented (companyfacts covers per-company); Wikidata should
warn when `http.contact` is unset (Wikimedia UA policy); ORCID by-iD lookup is a person profile lookup behind
approval – review whether to keep it; UI display of attributions and OpenSanctions risk topics.

No new dependencies.

# Advanced search & data analysis (`webcheck_pro/analysis/`)

The analysis layer works over **any record type** – organisations from the research package, crawled
pages, vulnerabilities, findings – and adds: an advanced query language, fuzzy / phonetic /
alternative-spelling matching, geographic filters, duplicate detection and entity resolution with a
**human verification queue**, source reliability, per-value confidence, conflict detection, field-level
history ("as of" queries, change feeds), statistical anomaly helpers and saved searches.

All tables are prefixed `analysis_`. Everything works on SQLite and PostgreSQL.

---

## 1. Query syntax (for users)

| Syntax | Meaning |
|---|---|
| `acme widgets` | both words (implicit AND) |
| `acme AND widgets`, `acme && widgets` | AND |
| `acme OR widget`, `acme \|\| widget` | OR (lower precedence than AND) |
| `NOT acme`, `-acme`, `!acme` | exclude |
| `+acme` | required (same as a plain term) |
| `( … )` | grouping, e.g. `acme AND (energy OR solar)` |
| `"exact phrase"` | phrase |
| `"quick fox"~5` | proximity: all words within 5 positions of each other |
| `micro*` | prefix (at least 2 characters) |
| `smyth~`, `smyth~2` | fuzzy: edit distance 1/2 **plus** phonetic and alternative spellings (Smith, Müller/Mueller, Catherine/Kathryn) and user aliases |
| `field:value`, `field:"two words"`, `field:val*` | field match (case-insensitive) |
| `name:(acme OR widget)` | field applied to a group |
| `title:x`, `body:x` | full-text restricted to title / body |
| `published:[2024-01-01 TO 2024-12-31]` | inclusive range (`{ }` exclusive, mixable, `*` = open) |
| `cvss:{7 TO *]` | numbers work too |
| `epss:>0.5`, `cvss:>=7`, `updated:<now-30d`, `status:!=active` | comparisons; dates: `2024`, `2024-05`, `2024-05-01`, ISO datetimes, `today`, `now`, `now-30d` (s/m/h/d/w/y) |
| `near:"51.5,-0.12,10km"` | within a radius (km, m, mi, nm) of lat,lon |
| `bbox:"min_lat,min_lon,max_lat,max_lon"` | inside a bounding box (antimeridian-safe) |
| `country:DE`, `country:Germany`, `country:DEU` | ISO 3166-1 country (any code or English name) |
| `state:US-CA`, `state:California`, `state:Bavaria` | ISO 3166-2 subdivision (resolved against each record's country when no code is given) |
| `city:"New York"` | city (diacritic/case-insensitive) |
| `source:gleif` | asserted by a source |
| `verified:true` | records whose name or a decisive identifier is verified |
| `confidence:>0.7` | record confidence |
| `sort:-date`, `sort:confidence`, `sort:name:asc`, `sort:distance`, `sort:<field>` | ordering (top level only; several allowed) |

Precedence: `NOT` > `AND` (explicit or implicit) > `OR`. Lower-case `and`/`or` are ordinary words.
Limits: 2000 characters, 200 terms, nesting depth 32, proximity ≤ 100, fuzzy distance ≤ 2.

Errors carry a position, a caret display and a hint, e.g.:

```
epss:>abc
^  'epss:>' needs a number or a date (got 'abc') – e.g. epss:>0.5, published:>=2024-01-01
```

Queries are normalised (order-independent, de-duplicated) for history and saved searches:
`B a` and `a AND b` both normalise to `a AND b`.

### How a query is executed

1. Parsed into an AST (platform node classes `Term/Phrase/Fuzzy/And/Or/Not/MatchAll` + analysis nodes
   `Proximity/Range/Compare/GeoNear/GeoBox/GeoPlace/VerifiedFilter`).
2. Relaxed to a platform-compatible AST (only ever *widening* the match set) and sent to the full-text
   index (SQLite FTS5 / PostgreSQL tsvector). The analysis expander (registered with
   `platform.search.add_expander`) rewrites `Fuzzy` leaves into `OR` of vocabulary/phonetic/alias
   variants and adds user aliases to plain terms – so every package's searches benefit.
3. A candidate window (up to 2000 hits) is evaluated in Python for the predicates SQL cannot express
   (ranges, comparisons, geo, proximity, confidence, verification, and text leaves below `OR`/`NOT`).
   With such predicates `total` is the count within the window (`total_is_estimate` tells when the
   window was smaller than the full-text match count).
4. Re-ranking: `score = 0.6·relevance + 0.2·title_similarity + 0.2·confidence` (relevance = engine score
   / best score in the window; similarity = rapidfuzz `token_set_ratio` of the query text and the title).

Record types: records ingested into the analysis layer are indexed in namespace `records.<type>`
(`organisation`, `role`, `finding`…). `record_types=["crawl"]` (any other name) also searches that
full-text namespace directly; `service.register_namespace(type, namespace)` maps names explicitly.
Without `record_types` all namespaces are searched (so the research package's own `research_org`
documents may appear next to `records.organisation`).

---

## 2. Records and providers

```python
from webcheck_pro.analysis import Record, FieldValue, get_service
svc = get_service(platform)        # also platform.analysis
svc.ingest([Record("organisation", "gleif:5493…", "Acme Ltd",
                   {"name": "Acme Ltd",
                    "lei": FieldValue("5493…", source="gleif", url="https://…", verification="verified"),
                    "city": [FieldValue("London", source="gleif"), FieldValue("Leeds", source="wikidata")],
                    "lat": 51.5, "lon": -0.12},
                   source="gleif", observed_at=retrieved_at, personal_data=False, text="description …")],
           actor="alice")
```

* A field value is a plain value, a `FieldValue` (value + source, url, observed_at, valid_from,
  verification `verified|unconfirmed|disputed|retracted`, optional reliability override, method, note)
  or a list of them (multi-source / multi-valued).
* Re-ingesting is idempotent; a changed value closes the old row (`valid_to`) and opens a new one, so
  history is never lost. With `replace=True` (default) fields that a source no longer asserts are closed.
* Identifier fields (exact match = decisive): `lei, cik, company_number` (jurisdiction-scoped, e.g.
  `gb:01234567`), `uk_company_number, duns, ein, vat, isin, opencorporates_id/url, wikidata_id/qid,
  gleif_id, ror(_id), openalex_id, grid(_id)`.
* `personal_data=True` marks records about individuals (research `RoleRecord`s): they are searchable
  under their own type but **never** part of entity resolution, and `merge()` refuses to combine
  personal-data records from different sources (`PolicyError`).
* Providers: any object with `name`, `record_type`, `iter_records(platform, since)`;
  `svc.register_provider(p)`; pulled by job `analysis.sync`.

### Research integration (`research_adapter.py`)

* `ResearchDBProvider` (registered automatically when the research package is loaded) reads
  `research_organisations` + `research_org_facts` and yields one record per organisation
  (`research:<id>`); each fact keeps its own source, URL, retrieval time and verification.
* `org_to_record(OrgRecord)` / `role_to_record(RoleRecord)` convert research exchange records directly
  (roles → `personal_data=True`, key scoped to the source).

---

## 3. Fuzzy matching & alternative spellings (`text.py`)

* `fold()` – diacritic folding / transliteration (`Müller → muller`; `german=True → mueller`; ß, æ, ø,
  œ, ł, đ, þ, ı …); `spelling_variants()` adds the `ue/ae/oe → u/a/o` collapse.
* Phonetic codes implemented from the published algorithms: `soundex` (American Soundex),
  `metaphone` (Philips 1990), `nysiis`. `phonetic_match` = same Metaphone or NYSIIS code.
* `normalize_org_name()` – removes legal forms (Inc, Ltd, LLC, GmbH, AG, S.A., plc, Pty Ltd, BV, …),
  `&`/`+` → `and`, punctuation, leading "The"; expands abbreviations (Intl, Corp, Co, Mfg, Bros, Natl,
  Svcs, Assn, …). "Intl Business Machines Corp" = "International Business Machines Corporation".
* `name_similarity()` / `org_similarity()` – explainable scores combining `token_set_ratio`,
  `token_sort_ratio`, Jaro–Winkler and token-wise variant/phonetic alignment.
* Aliases: `svc.add_alias(["IBM", "International Business Machines"], kind="org_alias")` (DB table
  `analysis_aliases`, audit-logged); `list_aliases()`, `remove_alias()`.
* Vocabulary (`analysis_vocab`): words of ingested titles; `build_vocabulary()` / job
  `analysis.build_vocab` rebuilds it from the whole full-text index (crawled pages, vulnerabilities…).

## 4. Geographic data (`geo.py`)

`haversine_km`, `BBox` (`contains`, `around`), `parse_near/parse_bbox/parse_distance`,
`normalize_country` (alpha-2/alpha-3/numeric/name/common aliases), `normalize_subdivision` (ISO 3166-2,
all countries, English exonyms such as Bavaria/Scotland), `record_point/country/subdivision/city`.
ISO tables: Debian *iso-codes* (via pycountry 26.2.16) vendored in `analysis/data/iso3166.json`,
licence LGPL-2.1 in `analysis/data/ISO_CODES_LICENSE.txt`.

---

## 5. Entity resolution

1. **Blocking keys** per record: decisive identifiers, website domain, the two rarest normalised name
   tokens, Metaphone of the first name token + country, postcode + country. Blocks larger than 200
   (common tokens) are skipped, except identifier blocks.
2. **Pairwise features** with contributions (explanation stored on the candidate):
   name similarity (weight 0.50), same domain (0.20 / −0.05), address similarity (0.10), postcode
   (0.08 / −0.04), country (0.07 / −0.25), phonetic first token (0.05), decisive identifier clash (−0.5).
   `score = clamp(Σ contributions / Σ weights of observable features)` (missing data is not evidence).
3. **Decision**: a decisive identifier match without a decisive identifier clash → `auto_link`
   (merged automatically, candidate status `auto_linked`). Otherwise `score ≥ 0.62` → **pending** in the
   verification queue. Nothing else is ever merged automatically.
4. Review: `list_candidates(status)`, `get_candidate(id)`, `confirm_candidate(id, actor, note)` (merges),
   `reject_candidate(id, actor, note)` (never re-queued), `reopen_candidate`.
5. Clusters: `merge(record_ids, actor, reason)` combines records (and their clusters); every merge
   stores a before/after membership snapshot (`analysis_merge_events`); `unmerge(event_id)` restores it
   exactly (refused if later merges touched the same records – revert those first);
   `split(record_id)` removes one record. Source values are never modified; `entity("c:<id>")` shows all
   values with provenance. Entity keys: `c:<cluster id>` or `r:<record id>` for unclustered records.

## 6. Source reliability

Admiralty grading (reliability A–F, credibility 1–6):

```
R = {A: .95, B: .80, C: .60, D: .40, E: .20, F: .50}     C = {1: .95, 2: .80, 3: .60, 4: .40, 5: .20, 6: .50}
base      = override if set else 0.6·R + 0.4·C
effective = (k·base + A) / (k + A + D),   k = 10
```

`A`/`D` = recency-weighted (`0.5^(age_days/180)`) counts of a source's values agreeing / disagreeing
with the reliability-weighted majority value of the same entity field (job `analysis.reliability_update`,
daily). Monotone: more agreement ⇒ higher, more disagreement ⇒ lower. Defaults: official registries
(GLEIF, SEC EDGAR, Companies House, NVD, CISA KEV) A1–A2; OpenCorporates, ROR, OSV B2; Wikidata,
GitHub C3; AI-derived E4; unknown F6 (0.5). Change with `set_reliability(source, grade=, credibility=,
base=)`.

## 7. Confidence & accuracy indicators

For one value asserted by sources *i* (effective reliability `r_i`, age `a_i` days):

```
w_i       = max(0.25, 0.5^(a_i / 365))             recency
support   = 1 − Π (1 − r_i·w_i)                    noisy-OR over distinct sources (best assertion each)
competing = same for the other values (only while a conflict on the field is open)
conf      = support² / (support + competing)
verified → max(conf, 0.95); disputed → ×0.5; only retracted → 0
conflict resolved: picked value → max(conf, 0.95); other values → ×0.2; "all valid" → no penalty
record confidence = mean of the best value's confidence per field
```

Every surfaced value has `explanation` (support, sources with reliability/recency/observed_at,
competing support, adjustments) and `provenance` (source, url, method, observed_at, valid_from,
verification). Search results and entity views separate `facts.verified` from `facts.unconfirmed`.

## 8. Conflicts

Within an entity, a field is in conflict when two sources assert disjoint (normalised) value sets –
names are compared after organisation-name normalisation, countries as ISO codes, websites as hosts,
identifiers without punctuation. Free-text/derived fields (description, tags, lat/lon…) are skipped.
Severity: identifiers **high**; name/address/website/status/legal form/dates **medium**; others **low**.
`detect_conflicts()` (job `analysis.detect_conflicts`, daily, and after every merge/unmerge),
`list_conflicts(status, severity=, entity=)`, `resolve_conflict(id, action, value=, note=)` with
`pick` | `all_valid` (e.g. historical values) | `dismiss` | `annotate` | `reopen` – all audit-logged.

## 9. History

`history(entity, field=None, as_of=None)` – every value with `valid_from/valid_to/observed_at/source`;
with `as_of` only values valid at that instant. `changes(since, record_type=, field=)` – change feed of
added and superseded values.

## 10. Anomaly helpers (`anomaly.py`)

`robust_zscores` (`0.6745·(x−median)/MAD`, MeanAD fallback), `outliers(values, 3.5)`,
`change_points(series, window, threshold)` (median level shifts scaled by pooled MAD),
`frequent_changes(platform, "address", min_changes=3)` (records with unusually many value changes).

## 11. Saved searches & history

`create_saved_search(name, query, owner=, record_types=, filters=, sort=, schedule="cron", notify=True)`
creates a scheduler entry `analysis.saved_search.<id>` (job `analysis.run_saved_search`).
`run_saved_search(id)` compares result ids with earlier runs; the first run is the baseline, later new
results raise a notification (category `analysis.saved_search`). `update_/delete_/get_/list_saved_searches`.
`search(..., actor="alice")` records search history (`search_history()`, `clear_search_history()`;
retention data type `analysis_search_history`).

---

## 12. Service API summary (`AnalysisService`)

| method | returns |
|---|---|
| `parse(query)` | `{ok, ast, normalized, sort, warnings, errors:[{message, position, hint, context}]}` |
| `search(query, record_types=None, filters=None, sort=None, page=1, page_size=20, actor=None)` | `{total, total_is_estimate, page, page_size, query, normalized, expanded, sort, warnings, took_ms, results:[{namespace, id, record_id, entity, record_type, title, title_html, snippet_html, score, confidence, verified, distance_km, explanation, provenance, facts, fields, updated_at}]}` |
| `ingest(records, actor=, replace=True)` | counts |
| `get_record(id)`, `find_record(type, key)`, `entity(key)`, `entity_of(record_id)` | dicts |
| `resolve(entity_type)` → job id; `resolve_now(entity_type)` | `{records, excluded_personal, pairs, queued, updated, auto_linked}` |
| `list_candidates / get_candidate / confirm_candidate / reject_candidate / reopen_candidate / count_candidates` | |
| `merge(record_ids, actor=)` → `{cluster_id, entity, event_id, records}`; `unmerge(event_id)`; `split(record_id)`; `merge_events()` | |
| `detect_conflicts / list_conflicts / resolve_conflict` | |
| `get_reliability / list_reliability / set_reliability / update_reliability`, `source_reliability(src)` | |
| `history(entity, field, as_of)`, `changes(since)` | |
| `add_alias / remove_alias / list_aliases / fuzzy_variants / build_vocabulary` | |
| saved searches CRUD + `run_saved_search`, `search_history` | |
| `register_provider / sync / register_namespace` | |

Jobs: `analysis.resolve`, `analysis.detect_conflicts`, `analysis.reliability_update`,
`analysis.run_saved_search`, `analysis.build_vocab`, `analysis.sync`. Permission `analysis:review`
(analyst). CLI: `python -m webcheck_pro search "<query>" [-t type] [--json|--parse]`,
`er-review run|list|show|confirm|reject|unmerge`, `conflicts detect|list|resolve`.

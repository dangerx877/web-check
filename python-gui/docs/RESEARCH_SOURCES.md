# Research sources (`webcheck_pro/research`)

Business and professional research is **organisation-centric**. Every connector calls a real, official
API through the platform HTTP client (rate limits, retries with `Retry-After`, SSRF guard, size caps,
cache). When a source needs a key or setting that is missing, its status is **not configured** and it
returns nothing. It never returns invented results. Configure keys with
`python -m webcheck_pro connectors set-credential <name> <field>` (they are stored encrypted) and
options with `config set connectors.<name>.<option> <value>`.

## People data policy (enforced in code)

* Individuals appear only in a **published professional role** tied to an organisation or a work.
  That means company officers, directors and PSCs from official registries, SEC Form 3/4/5 reporting
  owners, authors of publications, GitHub organisation members or profiles (by exact login only),
  NPPES licensed providers (licence verification only), and entries in admin-approved directories.
* Every source that can return individuals has a companion connector `<source>_people` with
  `personal_data = True`. Until an administrator approves it
  (`connectors approve companies_house_people`), the source returns organisation data only. Role
  records, author names and officer events are dropped before anything is returned or stored. ORCID is
  itself a personal-data connector.
* There is **no** free-form person search by name or location across sources. Person lookups take
  exact identifiers: GitHub login, ORCID iD, NPI. The only exception is NPPES, which also accepts
  exact first name + last name + state, for licence verification only.
* Role records are **never merged across sources**. `person_ref` is scoped to its source. Only
  organisations are resolved, by strong identifiers: LEI, CIK, company number + jurisdiction, QID, ROR,
  NPI, GitHub login. Manual merges go through `merge_organisations`.
* Personal e-mails and phones, residential or mailing addresses, dates of birth, nationality and
  gender are dropped before storage. This covers Companies House officer and PSC details, SEC owner
  addresses, NPPES mailing addresses, GitHub user e-mail and location, ORCID e-mails and addresses,
  and e-mails on directory pages. The phone numbers that are kept are business numbers published for
  an organisation or a practice location.
* Role data falls under privacy handlers for data type `research_roles`:
  * **Erasure** deletes roles, their search-index entries, their personal raw source records,
    officer events that name the person, and publication author entries.
  * **Correction** updates role fields from `field=value` lines.
  * **Access** exports every role, authorship and event held about the subject.
  * **Retention** keeps role data 730 days by default (`privacy.retention_days.research_roles`).
    Raw payloads can be purged with `research_source_records`.
* LinkedIn and Facebook are deliberately **not** supported. Their terms prohibit scraping and they
  offer no API for this use.

## Reliability ratings

The default reliability (0–1) for facts from each source is stored on every fact. Facts from official
registries are stored as `verified`. Everything else is stored as `unconfirmed`.

| Connector | Data | Credentials / registration | Rate limit used | Terms | Reliability (why) |
|---|---|---|---|---|---|
| `sec_edgar` (+`_people`) | US filers: name, CIK, ticker, SIC, state of incorporation, business/mailing address, business phone, former names, filings (timeline), optional XBRL financials; Form 3/4/5 reporting owners | none; **required** option `connectors.sec_edgar.user_agent` = "Company contact@email" (SEC fair-access policy) – connector refuses to run without it | 5 req/s (SEC max 10) | public domain | 0.95 – regulator filings, authoritative |
| `gleif` | LEI records worldwide: legal name, other names, legal + HQ address, jurisdiction, legal form (ELF), status, creation date; Level 2 direct/ultimate parent and direct children | none | 1 req/s | CC0 | 0.90 – LOU-validated, corroboration level recorded |
| `companies_house` (+`_people`) | UK companies: profile, SIC, registered office, previous names, filings; corporate PSCs → owner relationships with % bands; officers + individual PSCs | **free API key** (developer.company-information.service.gov.uk), HTTP basic auth | 1.8 req/s (600/5 min) | OGL v3 | 0.95 – statutory register |
| `opencorporates` (+`_people`) | 140+ registers: status, incorporation/dissolution, registered address, industry codes (NACE/NAICS/SIC), officers | **API token required** (free for public-benefit use, otherwise paid) | 1 req/s | ODbL – attribution "from OpenCorporates" + share-alike | 0.80 – aggregator of official registers, may lag |
| `wikidata` | organisations (filtered to instance/subclass of Q43229), parent (P749), subsidiary (P355), owned by (P127 + proportion/start/end), HQ + coordinates (P159/P625), industry, website, inception/dissolution, LEI/ISIN/CIK/ROR/GitHub ids | none; set `http.contact` (Wikimedia UA policy) | 1 req/s | CC0 | 0.60 – crowd-sourced |
| `github` (+`_people`) | org profile, public repos (languages, stars, licences), public members; user profile by exact login | optional personal access token (60 → 5000 req/h) | 1 req/s | GitHub ToS / acceptable use | 0.60 – self-published |
| `openalex` (+`_people`) | institutions (ROR, geo coordinates, parent/child institutions), works by institution/affiliation, authorships | none; option `mailto` (polite pool) | 5 req/s | CC0 | 0.75 – algorithmic disambiguation |
| `crossref` (+`_people`) | works by title / affiliation: DOI, venue, date, author affiliations | none; option `mailto` | 5 req/s | metadata free to reuse | 0.85 – publisher-deposited |
| `orcid` (personal) | public employments (→ role records with ROR-linked employers) and works for an **exact ORCID iD** | none (optional /read-public token) | 8 req/s | public API terms; researcher-controlled visibility | 0.75 – partly self-asserted |
| `nppes` (+`_people`) | NPI-2 organisations by name/state/city/taxonomy (practice location + business phone, taxonomy); NPI-1 licence verification (exact NPI, or full name + state) – practice data only | none | 2 req/s | public domain (45 CFR 162) | 0.90 – federal registry |
| `company_website` | schema.org Organization/LocalBusiness JSON-LD from the **user-supplied URL**: name, legal name, address, geo, business phone/e-mail, sameAs, founding date, parent/sub organisations | none; robots.txt honoured | 1 req/s | site's own terms | 0.65 – self-published |
| `approved_directory` (+`_people`) | admin-registered directories (see below) | admin registration + terms acknowledgement | 0.5 req/s | per directory | admin-assigned per directory |
| `nominatim` | geocoding of **organisation** addresses only | requires `http.contact` (OSMF policy); option `base_url` for a self-hosted instance | 1 req/s, cached 30 days | ODbL, no bulk geocoding | 0.70 |
| `ror` | research organisations worldwide: name, aliases, acronyms, types, country/geo, links, external ids (GRID, ISNI, Wikidata, FundRef), parent/child/related relationships; affiliation-string matching | none; optional `client_id` (higher limit) | throttled to ROR's 50 req / 5 min without a client id | CC0 | 0.80 – curated registry |
| `opensanctions` | **organisations only**: sanctions, debarment, PEP-free company records, registration ids, ownership links between two organisations; people and directorships are dropped | hosted API (api.opensanctions.org) **requires an API key**: free for non-commercial use, paid licence for commercial use; or set `base_url` to a self-hosted yente (MIT), which needs no key | 1 req/s | data **CC BY-NC 4.0**: attribute OpenSanctions; commercial use needs a data licence (opensanctions.org/licensing) | 0.80 – aggregator of official lists |

## Approved directories

Professional associations, licensing boards, university faculty pages and business registers in other
jurisdictions have no common API. An administrator (permission `settings:manage`) registers each one:

```
python -m webcheck_pro research-directory add engineers --label "Engineers Association" \
  --base-url https://assoc.example --paths "/members/*" --acknowledge-terms \
  --extraction '{"mode":"css","entry":"li.member","entity":"person",
                 "fields":{"name":".name","role":".title","organisation":".org","url":"a.profile@href"}}'
python -m webcheck_pro connectors approve approved_directory_people     # needed when entries are people
python -m webcheck_pro research-directory fetch engineers https://assoc.example/members/list
```

* Only explicitly requested pages are fetched. The host must match the base URL (https only), and the
  path must match one of the glob patterns. Redirects outside those paths are rejected. robots.txt is
  honoured (4xx means allowed; 5xx or unreachable means refused). Requests are rate-limited.
* Extraction modes:
  * `css` uses a safe selector subset: tag, `.class`, `#id`, `[attr]`, `[attr=v]` / `~=` / `^=` /
    `$=` / `*=`, descendant and `>` combinators, and groups. Field specs are `selector` (text) or
    `selector@attr`.
  * `jsonld` uses `types`, e.g. `["Person"]` or `["Organization"]`. Person items must have `jobTitle`
    and `worksFor` / `affiliation`, otherwise they are ignored.
* E-mail and phone fields are never stored for person entries. The terms acknowledgement (who and
  when) is recorded and audit-logged.

## Record model and service API

See `webcheck_pro/research/records.py` (exchange dataclasses) and `models.py` (tables
`research_*`). Raw payloads (`research_source_records`, sanitised, SHA-256) are kept separately from
normalised facts (`research_org_facts`). Each fact carries its own provenance and verification status,
and conflicting values from different sources are kept side by side. `ResearchService` is exposed as
`platform.research` and is documented in `service.py`.

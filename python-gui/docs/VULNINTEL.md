# Vulnerability intelligence (`webcheck_pro/vulnintel/`)

Defensive vulnerability management for **owned or authorised assets**: an offline, searchable vulnerability
database built from the official sources, software inventory (manual / SBOM / scanner), CPE and purl matching,
risk prioritisation, remediation advice taken from the source data, history, trends and notifications.
Nothing is pre-loaded or invented: the database is empty until you sync, and matches only exist for components
you inventoried.

## Sources (platform connectors, category `vulnerability`)

| connector | data | URL(s) | credentials / limits |
|---|---|---|---|
| `nvd` | CVE API 2.0: descriptions, CVSS v2/v3.x/v4, CWE, CPE configurations, references (tags), CISA fields | `services.nvd.nist.gov/rest/json/cves/2.0` (+ optional `cpes/2.0` search) | optional **API key** (`connectors set-credential nvd api_key`, free at nvd.nist.gov/developers/request-an-api-key): 5 req/30 s without, 50 req/30 s with. Back-off on 403/429/503. |
| `cvelist` | CVE JSON 5 records (CNA + ADP containers, CISA-ADP CVSS/KEV) | `raw.githubusercontent.com/CVEProject/cvelistV5/main/…`, `cves/deltaLog.json`, bulk release asset `*_all_CVEs_at_midnight.zip.zip` (GitHub API) | optional GitHub token (API rate limit only); option `bulk_url` overrides the release lookup |
| `cwe` | MITRE CWE catalogue (weaknesses, categories, parents/children, mitigations, likelihood) | `cwe.mitre.org/data/xml/cwec_latest.xml.zip` (option `url`) | none |
| `epss` | FIRST EPSS score + percentile + date | daily CSV `epss.cyentia.com/epss_scores-current.csv.gz`; API `api.first.org/data/v1/epss` (fallback + per-CVE queries) | none |
| `kev` | CISA KEV: dateAdded, dueDate, requiredAction, knownRansomwareCampaignUse | `www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, fallback mirror `raw.githubusercontent.com/cisagov/kev-data/develop/…` | none |
| `osv` | OSV advisories per ecosystem (package ranges, fixed versions) | bucket `storage.googleapis.com/osv-vulnerabilities/<Ecosystem>/all.zip`, `modified_id.csv` (incremental), `<id>.json`; API `api.osv.dev/v1/querybatch` | none. Ecosystems: payload/option `ecosystems`, default = ecosystems present in the inventory |
| `ghsa` | GitHub Security Advisories | REST `api.github.com/advisories` (Link paging, `updated>=cursor`); raw files of `github/advisory-database` | optional token (60 → 5,000 req/h) |

Connector options live in `config.toml` under `[connectors.<name>]` (e.g. `[connectors.osv] ecosystems = ["PyPI","npm"]`,
`[connectors.vulnintel.schedules] nvd = "13 3 * * *"`). All sources are non-personal → auto-approved unless
`privacy.auto_approve_non_personal` is off; disable any with `connectors disable <name>`.

## Sync

Jobs `vulnintel.sync_<source>` (kev, epss, nvd, cvelist, osv, ghsa, cwe) are scheduled daily (CWE weekly) on first
start (`schedules list` to edit). Each sync: bounded streaming downloads to a private temp file (conditional GET
with ETag), zip members read in memory with member-count/size/ratio caps and path validation (zip-slip / zip-bomb
safe; archives are never extracted to disk), idempotent upserts keyed by content hash, cursor saved after each
committed batch (resumable: NVD page index + 120-day `lastModStartDate/EndDate` windows, CVE delta-log fetch time,
OSV modified timestamp, GHSA updated date), progress events, and re-matching + notification rules afterwards.

## Data model (tables `vulnintel_*`)

`vulns` (merged record: aliases, CVSS metrics with recomputed v2/v3 scores and mismatch flag, best score/severity,
EPSS, KEV fields, NVD configurations, OSV/GHSA affected ranges, CNA affected entries, fixed versions, per-source
provenance), `vuln_sources` (each source's normalised payload), `aliases`, `affected_index` (lookup rows),
`history` (versioned diffs: field, old, new, source, time), `cwe`, `epss`, `sync_state`, `assets` (owner,
criticality, environment, exposure, tags, **required authorization note**), `components` (vendor, product,
version, CPE 2.3, purl, detection manual|sbom|scan), `matches` (reason, method, confidence, status
open|accepted_risk|false_positive|remediated, priority + explanation, notes, assignee, due date),
`snapshots` (daily per-asset counts), `notification_rules`, `notification_log` (dedupe).

## Matching & prioritisation

* purl/ecosystem package → OSV/GHSA ranges (SEMVER/ECOSYSTEM/GIT-versions, `limit`, `last_affected`) and GHSA
  `vulnerable_version_range`; version schemes semver, PEP 440, Maven, npm ranges, Debian, RPM, RubyGems, generic.
* CPE 2.3 (component CPE, or product-name aliases incl. every scanner technology, or fuzzy product match with
  reduced confidence) → NVD `cpeMatch` with versionStart/End Including/Excluding; AND-configurations noted.
* CVE JSON 5 CNA `versions` (lessThan/changes) as a low-confidence fallback. Unversioned components are not matched.
* Priority 0-100 = (4·CVSS + 25·EPSS + 20·KEV + 5·ransomware + 10·exposure) × criticality (0.6/0.8/1.0/1.2) ×
  confidence; P1 ≥ 70, P2 ≥ 50, P3 ≥ 30. Every factor is listed in `risk_explanation`.
* Remediation only from data: fixed versions, references tagged Patch / Vendor Advisory / Mitigation, KEV required
  action + due date; otherwise "No fix or patch information is known".

## Service API (`VulnIntelService(platform)`)

`sync(source="all", payload=None, background=False)`, `sync_status()`, `search(query, severity=, kev=, epss_min=,
cvss_min=, cwe=, published_from=, published_to=, vendor=, product=, ecosystem=, sort=, limit=, offset=)` →
`{total, items, query}`, `get_vuln(id_or_alias)`, `history(id)`, `get_cwe(id)`, assets `add_asset / update_asset /
delete_asset / list_assets / get_asset`, components `add_component / update_component / delete_component /
list_components`, `import_sbom(asset, path|bytes)`, `export_sbom(asset)` (CycloneDX 1.5 + VEX analysis),
`import_scan_report(report, asset)`, `run_matching(asset=None)`, `list_matches(...)`, `update_match(id, status=,
notes=, assignee=, due_date=)`, `remediation(match_id)`, `risk_summary(asset=None)`, `snapshot()`, `trends(days)`
(`series` for line charts, `heatmap` records, `timeline` events for `webcheck_pro.viz`), notification rules
`add_rule / list_rules / delete_rule / evaluate_rules`. Mutations need `vuln:manage`, reads `vuln:read` when a
`principal` is passed; all mutations are audit-logged.

## CLI

`vuln-sync [source|all] [--full] [--ecosystem X] [--cve ID] [--background]`, `vuln-status`, `vuln-search QUERY
[--kev --severity critical --epss-min 0.5 --cvss-min 9 --cwe 79 --vendor apache --product http_server --ecosystem
PyPI --since 2024-01-01]`, `vuln-show ID [--history]`, `vuln-match [--asset A] [--list]`, `asset add NAME
--authorization TEXT [--criticality --exposure --environment --owner --tag]`, `asset list|show|delete`,
`component add ASSET --purl/--cpe/--product --version`, `sbom import ASSET FILE`, `sbom export ASSET -o bom.json`,
`scan-import ASSET report.json`.

## Privacy & retention

Retention data type `vulnintel_history` (history + snapshots); erasure handler `vulnintel_people` clears a person's
name from asset owner / match assignee fields. No personal data is collected from the sources.

## Limits / notes

CVSS v4.0 vectors are validated but the published score is kept (not recomputed). Search uses the platform FTS
(no stemming on SQLite: use `log4j*`). Ingest ≈ 280 records/s on SQLite (benchmark in `tests/vulnintel`).

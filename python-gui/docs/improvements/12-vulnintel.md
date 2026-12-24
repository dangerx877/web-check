# 12 – Vulnerability intelligence (matching, CVSS, SBOM, VEX, prioritisation)

Area: `webcheck_pro/vulnintel/`, tests in `tests/vulnintel/` (new: `test_vi_improve12.py`, 45 tests).

## Tools and specifications studied

| Tool / spec | What we used it for | Licence |
|---|---|---|
| OSV-Scanner / OSV schema (https://ossf.github.io/osv-schema/, google/osv-scanner) | range evaluation (`introduced`/`fixed`/`last_affected`/`limit`), enumerated `versions`, withdrawn records, aliases | Apache-2.0 |
| Grype (anchore/grype) | CPE `target_sw` filtering per package type, source/binary package mapping for distro packages, OpenVEX processing | Apache-2.0 |
| Trivy (aquasecurity/trivy) | Debian/RPM source-package (`upstream`) matching and per-release advisories | Apache-2.0 |
| Apache Maven `ComparableVersion` 3.9.x (apache/maven) | ported parse/normalise rules; compiled locally as the reference for differential tests | Apache-2.0 |
| apk-tools `version.c` + `test/unit/version.data` (alpinelinux/apk-tools) | Alpine ordering rules (own implementation, not a code copy; checked against all 738 test-data cases) | GPL-2.0 (only used as behaviour reference) |
| dpkg `--compare-versions`, `packaging` (PEP 440), node-semver 7 | differential fuzzing references (3 000 random pairs each, 0 mismatches) | – |
| FIRST CVSS v4.0 spec + FIRST/Red Hat reference calculator `cvss40.js` (RedHatProductSecurity/cvss-v4-calculator) | lookup table, max-severity vectors and depths ported into `cvss.py` | BSD-2-Clause, attributed in code |
| `cvss` (RedHatProductSecurity/cvss, PyPI) | differential reference for v2/v3.0/v3.1 only (not a dependency) | LGPL (test-time only, not shipped) |
| package-url/purl-spec test suites (`test-suite-data.json`, `tests/spec/specification-test.json`) | parser/canonicalisation check | MIT |
| OpenVEX spec v0.2.0, CycloneDX 1.6 `vulnerabilities[].analysis`, CISA "Minimum Requirements for VEX" | VEX import and justification mapping | – |
| SPDX 3.0.1 JSON-LD model | SPDX 3 import | – |
| CISA KEV / BOD 22-01, FIRST EPSS, CISA SSVC | "KEV first, then EPSS" priority floors | – |

## Findings

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | High (false negatives) | Generic scheme (used for every NVD CPE range) treated a single trailing letter as *alpha*: `1.1.1c < 1.1.1`, so OpenSSL 1.1.1a…1.1.1k missed every `versionStartIncluding 1.1.1` range | fixed |
| 2 | High (FN/FP) | Generic scheme put `v5.4.1` (composer.lock style) below every plain version | fixed |
| 3 | High (FN/FP) | Alpine/Wolfi/Chainguard used the generic scheme (`_rc`, `_p`, `-r`, letter suffixes, leading-zero rule wrong) | fixed: new `alpine` scheme, passes all 738 apk-tools test cases |
| 4 | Medium | Maven comparison differed from `ComparableVersion` 3.9 (e.g. `2.10.0-0.1`, `1.v20200101`, `3.0.CR2`); list-vs-null comparison only looked at the first item | fixed: faithful port, 0 mismatches over 8 000 random pairs |
| 5 | High (FN) | OSV enumerated `versions` matched only by exact string (`1.0` vs `1.0.0`, `v1.2.3` vs `1.2.3`) | fixed |
| 6 | High (FN) | Distro binary packages (`libssl3`, `openssl-libs`) never matched advisories filed against the source package | fixed: purl `upstream` qualifier (Syft/Trivy, incl. `.src.rpm` and `name@version`) is looked up too |
| 7 | Medium (FP) | Debian:11 advisories matched Debian:12 packages (no release filter) | fixed: purl `distro` qualifier vs `Debian:N` / `Ubuntu:X.Y[:LTS]` / `Alpine:vX.Y` |
| 8 | High (FN) | One withdrawn GHSA marked the whole merged record withdrawn, hiding still-valid PYSEC/OSV ranges | fixed: withdrawn only if every OSV/GHSA record is |
| 9 | Medium (FP) | Ranges of a withdrawn OSV record kept matching when NVD kept the CVE alive | fixed: withdrawn payloads contribute no `affected` |
| 10 | High | CVSS v4.0 never scored: OSV/GHSA `CVSS_V4` entries (vector only) produced no score/severity | fixed: full v4.0 scorer, 0 mismatches vs `cvss40.js` on 40 000 random vectors (base, threat, environmental, MSI/MSA:S) |
| 11 | Medium | CVSS v3.0 roundup `ceil(x*10)` float noise (60 of 20 000 random v3.0 vectors off by 0.1) | fixed |
| 12 | Medium (FP) | CPE `target_sw` ignored: WordPress-plugin / Node.js CPEs matched PyPI packages | fixed for components with a known ecosystem (Grype-style) |
| 13 | Medium (FP) | CycloneDX XML import treated `metadata/tools` components (syft, …) and the SBOM subject as installed software | fixed |
| 14 | Medium | No SPDX 3.0 support | added (JSON-LD `software_Package`, purl/cpe23 identifiers, hashes, supplier, licence relationships) |
| 15 | Medium | No VEX support | added: OpenVEX 0.x and CycloneDX VEX import (`VulnIntelService.import_vex`), stored per component, applied on every matching run, kept across SBOM re-imports, exported as CycloneDX `not_affected` + justification; analyst decisions never overridden |
| 16 | Medium | Priority was purely additive; a KEV entry on an exposed asset could rank below a non-exploited CVSS 9.8 | improved: KEV ≥ P1 (exposed/high-criticality) or ≥ P2, EPSS ≥ 0.1 ≥ P2, only for match confidence ≥ 0.75, shown as a `floor` explanation factor |
| 17 | Low | purl: `pkg:maven/@1.3.4` accepted; canonical form percent-encoded `:` in versions/qualifiers; huggingface version case | fixed (purl-spec suites pass except deliberately lenient type rules, see follow-ups) |
| 18 | Low | CycloneDX export crashed (IndexError) on CWE ids without a dash (`"79"`) | fixed: accepts `CWE-79`, `79`, ints; ignores junk |

Checked and correct already: PEP 440 (0 mismatches vs `packaging`), node-semver ordering (0 vs `semver`), dpkg (0 vs `dpkg`), RPM `~`/`^`, OSV `last_affected`/`limit`, Go pseudo-versions as semver pre-releases, CVSS v2 and v3.1 base/temporal/environmental scores.

## Changes
- `versions.py`: Maven port, `alpine` scheme, generic letter-suffix and `v` prefix, normalised `versions` lookup, `distro_release()`, `release_matches()`, more apk/rpm ecosystems (Photon OS, Alpaquita, MinimOS…).
- `engine.py`: source-package lookups, release filter, `target_sw_compatible()`, VEX application (`vex_statement`, `apply_vex`), KEV/EPSS priority floors.
- `cvss.py`: `score_v4()` / `v4_macrovector()`; v3.0 roundup.
- `store.py`: withdrawn handling in `merge()`.
- `purl.py`: empty-name check, canonical encoding.
- `sbom.py`: CycloneDX XML scoping + hashes, SPDX 3.0, VEX-aware export, robust CWE ids.
- `vex.py` (new): OpenVEX / CycloneDX VEX parsing and product matching.
- `service.py`: `import_vex()`, VEX statements preserved on component upsert.

## Tests
`tests/vulnintel/test_vi_improve12.py` (45 tests: reference vectors for Maven/apk/generic, OSV, distro and source-package matching, v4.0 scores from the reference calculator, merge/withdrawn, purl, CycloneDX XML, SPDX 3, VEX parse + end-to-end service flow, priority floors, CWE export). Two existing assertions changed deliberately (`test_vi_pure.py`: v4.0 is now computed; docker purl canonical form keeps `:`).
Result: `tests/vulnintel` + `tests/test_hardening.py` 225 passed; `tests/api/test_api_rbac.py` + `tests/gui/test_gui3_pages.py` 62 passed; full suite collects (1119 tests). bandit: no findings.

## Follow-ups (not done)
- Expose `import_vex` in CLI, REST API and GUI (only the service method exists); CSAF VEX format.
- Red Hat ecosystem release filtering (`Red Hat:enterprise_linux:9::appstream`) and RPM modularity.
- Full CISA SSVC decision tree (needs automatable/technical-impact inputs per asset); currently only KEV/EPSS floors.
- Strict purl type rules (conan/cran/swift required fields) deliberately not enforced, so SBOM components are not dropped.
- NVD `AND` configurations: the platform requirement is only informational (confidence ×0.9), as in Grype.
- CycloneDX 1.6 `evidence.identity`, OmniBOR ids; CycloneDX export still 1.5.

## Dependencies
None added.

## Suggested shared-doc updates
- docs/VULNINTEL.md / README: mention CVSS v4.0 scoring, SPDX 3.0 import, OpenVEX/CycloneDX VEX import and the KEV/EPSS priority floors.

## Issues outside my area
None found.

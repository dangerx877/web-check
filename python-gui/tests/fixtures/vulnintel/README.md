Test fixtures for tests/vulnintel – never loaded by the application.

* Real records (trimmed: reference lists shortened) downloaded 2026-12-20:
  `kev_catalog.json` (cisagov/kev-data mirror, 2 entries), `cve5_CVE-2021-44228.json` (CVEProject/cvelistV5),
  `osv_GHSA-jfh8-c2jp-5v3q.json` (OSV bucket, Maven), `ghsa_GHSA-jfh8-c2jp-5v3q.json` (github/advisory-database).
* Format samples written from the official schemas/docs (NVD CVE API 2.0 JSON schema, FIRST EPSS CSV/API docs,
  MITRE CWE XML schema cwe_schema_v7, CycloneDX 1.4/1.5, SPDX 2.2/2.3, GitHub REST global advisories,
  WebCheck ScanReport.to_dict()): nvd_page*.json, epss_*, cwec_sample.xml, cyclonedx_*, spdx_*, ghsa_rest_page.json,
  scan_report.json. Values mirror the public records for CVE-2021-44228 / CVE-2021-41773.

Vendored JSON schemas, used only by `tests/improve/test_reports_exports.py`:

* `stix/` - STIX 2.1 JSON schemas, https://github.com/oasis-open/cti-stix2-json-schemas (BSD-3-Clause, `stix/LICENSE`).
* `cyclonedx/` - CycloneDX 1.6 schema + SPDX and JSF schemas, https://github.com/CycloneDX/specification
  (Apache-2.0, `cyclonedx/LICENSE`).

The SARIF 2.1.0 schema (OASIS IPR policy licence) is not vendored; the `live` test downloads it.

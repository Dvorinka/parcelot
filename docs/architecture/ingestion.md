# Generic security document ingestion

Date: 2026-12-31. Status: implemented (migration [`migrations/0073_ingested_findings.sql`](../../migrations/0073_ingested_findings.sql)).

Parcelot imports external security documents into normalized, deduplicated
project findings with immutable raw artifact preservation and engine provenance.
No imported engine executes in `parcelot-api`.

## Formats

- **SARIF 2.1.0** (`POST /api/v1/projects/{id}/imports/sarif`): strict decode,
  1-32 runs, tool driver name/version, rule short descriptions and properties,
  results with ruleId/ruleIndex, message, CIDR-free relative artifact URI,
  line/column range, `security-severity`/severity mapping and partial
  fingerprints. `pass`/`notApplicable` results are skipped.
- **Generic finding JSON** (`POST /api/v1/projects/{id}/imports/findings`):
  schema `parcelot.findings.v1` with `engine.name`, optional `engine.version`,
  and `findings[]` (`rule_id`, `title`, `severity`, `message`, `source_path`,
  `start_line`, `end_line`, `start_column`, `end_column`, optional
  `fingerprint`/`evidence`/`properties`).
- **CSAF 2.0** (`POST /api/v1/projects/{id}/imports/csaf`): walks the product
  tree for PURL products, maps `known_affected`/score products and
  vulnerabilities to advisory findings keyed by CVE id.
- **OpenVEX 0.2.0 assessments** (`POST /api/v1/projects/{id}/imports/vex`):
  maps statements to governed finding assessments after validating status,
  justification, text bounds and resolving the package PURL to recorded project
  finding evidence. `source_path` can be supplied via
  `subcomponents[].identifiers.source_path`; otherwise it must resolve uniquely.

## Dedupe keys and provenance

Every normalized finding has a deterministic 64-hex `dedupe_key` over source
format, engine slug/name, rule id, relative source path, line range and
fingerprint. SARIF keys also distinguish driver version, image digest,
package URL and advisory properties. When several fallback fingerprints are
available, the first nonempty value in key order wins. Duplicates within one
document collapse with a warning. A repeated
import of identical bytes is a `409 document_already_imported` conflict.

Each import creates a succeeded workerless scan request/run
(`sarif-analysis`, `generic-findings`, or `csaf-advisory`) with immutable raw
and normalized artifacts in the configured artifact store, and rows in
`ingested_findings` linked to `scan_request_id`/`scan_run_id` with engine
name/version/config digest and location/evidence/properties JSON. Invalid
documents fail explicitly with `400` (`invalid_sarif`, `invalid_findings`,
`invalid_csaf`, `invalid_vex`).

## API and CLI

- `GET /api/v1/projects/{id}/ingested-findings?scan_request_id&source_format&limit&offset`
  lists normalized findings (scan-link filter supported).
- CLI: `parcelot project sarif-import|findings-import|csaf-import|vex-import|ingested-finding-list`.
- Import endpoints are admin + write (CLI parity); OpenVEX import requires
  write scope and project triage permission. Raw uploads are bounded at
  16 MiB. OpenAPI/client/generated CLI/MCP docs stay in sync through the
  coverage generator; import endpoints are deliberately excluded from MCP as
  ingest endpoints, while reads remain available through API/CLI.

## Tests

- `internal/ingest` unit fixtures: Semgrep-style SARIF duplicate collapse,
  severity/location/rule/evidence extraction, invalid SARIF/generic/CSAF/VEX
  rejection, normalized JSON round-trip.
- `internal/api/ingest_findings_db_test.go`: SARIF raw+normalized artifacts,
  finding fields/scan link, duplicate conflict, explicit invalid input errors,
  list filter, generic + CSAF import, OpenVEX assessment import and unresolved
  target refusal.

## Import a multi-engine report

The [six-driver fixture](../../internal/ingest/testdata/multi-engine.sarif)
contains synthetic, precomputed SARIF results for Semgrep OSS, Gitleaks,
Checkov, ZAP, Trivy and Grype. Import it into a disposable project with an
admin account and a write-scoped token. Use the returned scan request ID
to see only that import.

```sh
parcelot project sarif-import "$PROJECT_ID" \
  --body-file internal/ingest/testdata/multi-engine.sarif --json
parcelot project ingested-finding-list "$PROJECT_ID" \
  --scan-request-id "$SCAN_REQUEST_ID" --json
```

The example imports six rows. Two identify the same image, package and
advisory. The other four remain separate, including two unrelated rules
on the same line. The scan request identifies a mixed report as
`multi-engine-sarif` with the SARIF schema version. Each normalized row
retains its own driver and version. If `version` is absent, the parser
uses `semanticVersion` when available. Existing imports are unchanged.

Redact secrets, URLs containing credentials and request or response bodies
before import. The raw artifact retains the submitted bytes. The sample
uses a relative report path for the web finding. Parcelot does not contact
the target. This fixture exercises import and correlation only. It includes
no third-party executables, rules, signatures or scanner images. Operators
supply their own reports and check the terms for their engines and rule
sets. [ScanCode and ORT](license-evidence.md) use separate license adapters.

## Cross-engine correlation

`GET /api/v1/projects/{id}/ingested-findings` returns `correlations` and
`correlation_summary` for the requested page. Filter by scan request when
comparing a single upload. Results split across pages are evaluated separately.

- A group uses the advisory ID, package URL, image digest, path and start
  line. Without an advisory, the rule ID must match. A path alone cannot
  establish agreement. Treat `correlation_key` as opaque.
- Provide `image_digest`, `package_purl` and `vulnerability_id` as result
  properties when available. These are assertions from the reporting engine.
  Parcelot does not verify an image signature during import.
- Every contribution includes the originating `scan_request_id`. Use the
  request to retrieve its raw and normalized artifacts. Repeated reports from
  one engine count as a single source. At least two distinct engine names
  are required for unanimous agreement.
- Differences in severity or line range appear in `conflicts`. The group
  reports the highest severity and keeps every row's original evidence.

Run `go test ./internal/ingest ./internal/licenseevidence` for parser tests,
`just backend-dbtest` for storage and API checks, and
`./scripts/verify --runtime` for the connected CLI import.

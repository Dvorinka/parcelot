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
fingerprint. Duplicates within one document collapse with a warning; a repeated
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

## Cross-engine correlation and conflict-safe merge

`GET /api/v1/projects/{id}/ingested-findings` also returns `correlations` and
`correlation_summary`. `internal/ingest.Correlate` groups findings by root
cause using vulnerability id (CVE/GHSA/MAL), package PURL, source path and
location, preserving one `EngineEvidence` entry per engine (rule id, severity,
message, evidence map, raw artifact reference). When engines disagree on
severity or location the group is marked `conflicting` with explicit
`conflicts` reasons and the highest severity; agreeing engines are `unanimous`.
Raw imported artifacts and individual ingested rows are never overwritten or
dropped. Unit tests cover conflicting and agreeing multi-engine fixtures and
distinct packages with the same advisory identifier.

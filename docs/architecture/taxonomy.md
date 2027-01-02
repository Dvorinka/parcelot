# Embedded reference taxonomy

Date: 2026-12-29. Status: implemented offline CWE reference pack with provenance and API/CLI/MCP/UI lookup.

## Why

Recognition and triage need stable weakness names, not just advisory identifiers. Parcelot embeds MITRE's CWE catalog as a versioned data pack so classification labels and descriptions work in air-gapped installations without a runtime network dependency.

## Embedded CWE pack

- Location: `internal/taxonomy/data/` ([`internal/taxonomy/data/cwe.json`](../../internal/taxonomy/data/cwe.json), [`internal/taxonomy/data/sources.json`](../../internal/taxonomy/data/sources.json), [`internal/taxonomy/data/LICENSE-CWE.txt`](../../internal/taxonomy/data/LICENSE-CWE.txt)) embedded into the Go binary.
- Source: MITRE CWE `1000.csv` export, retrieved 2026-12-29 (the official download is a ZIP containing `1000.csv`).
- Contents: 957 CWE entries with canonical `CWE-<n>` ID, name, abstraction, status, bounded description, and canonical MITRE definition URL.
- Provenance: [`internal/taxonomy/data/sources.json`](../../internal/taxonomy/data/sources.json) records source URL, license (`MITRE CWE Terms of Use`), license URL, retrieval date, ZIP SHA-256 (`db5b68aec2cb8a574a417c3a4240b2e608432a2229e764c25c103cf8cc760c03`), CSV SHA-256 (`3af095f515255f394406047e4c4c6622787839bb08e9c34eee1505664f905673`), entry count, and data file.
- License: [`internal/taxonomy/data/LICENSE-CWE.txt`](../../internal/taxonomy/data/LICENSE-CWE.txt) reproduces MITRE's copyright designation and license notice as required by the CWE Terms of Use. See [docs/research/licensing.md](../research/licensing.md).
- Regeneration: `scripts/taxonomy/build-cwe.py /path/to/cwe1000.zip`; review the diff and update [`internal/taxonomy/data/sources.json`](../../internal/taxonomy/data/sources.json) when intentionally refreshing.

## Ingestion of weakness IDs

Migration [`migrations/0067_intelligence_item_cwes.sql`](../../migrations/0067_intelligence_item_cwes.sql) adds `intelligence_items.cwes` (`text[]`, GIN-indexed). Parsers canonicalize and sort IDs from:

- CISA KEV `cwes`
- NVD CVE 2.0 `weaknesses[].description[].value` (only valid `CWE-<n>` values; placeholders such as `NVD-CWE-Other` are dropped)
- GitHub Advisory `cwes`
- OSV `database_specific.cwe_ids` / `cwes` (root and affected entries)

CWE IDs flow into intelligence item records, match signals, and portfolio findings. Findings show clickable CWE tags that open the embedded reference drawer with name, abstraction, status, definition, MITRE link, license, retrieval date, and pack digest.

## Lookup surfaces

- API: `GET /api/v1/taxonomy/cwe?q=<id|prefix|text>&limit=1..200` returns bounded `entries`, `count`, `total`, and `sources`. It is authenticated, read-only, and org-independent (static reference data).
- CLI: `parcelot taxonomy cwe --q CWE-79`
- MCP: `parcelot_search_intelligence` action `taxonomy`
- UI: clickable CWE chips in Intelligence feed/match inspectors and Vulnerabilities findings; the drawer shows provenance and offline definitions.

## Scope

Only CWE is embedded now because it is directly relevant to dependency/advisory security. Pentest-specific taxonomies (OWASP WSTG, MITRE ATT&CK) are intentionally not bundled. A future pack must include source URL, license, retrieval date, SHA-256, entry count, and license notice in the same [`internal/taxonomy/data/sources.json`](../../internal/taxonomy/data/sources.json) shape.

## Verification

- `internal/taxonomy/taxonomy_test.go`: entry count, provenance completeness, exact/prefix lookup, canonicalization, dedupe, invalid IDs.
- `internal/intel/cwes_test.go`: KEV, NVD, GHSA, and OSV extraction.
- `internal/store/intelligence_cwes_db_test.go`: migration, persistence, CWE search, match signal, portfolio finding aggregation.
- `internal/api/handlers_taxonomy_test.go`: response shape, provenance, limit validation.

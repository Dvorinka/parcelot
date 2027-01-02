# License evidence and review states

Parcelot normalizes declared SPDX licenses into technical evidence with explicit
obligations and conservative review states. This is not legal advice.

## What is recorded

`internal/licenseevidence` (schema `parcelot.license.evidence.v1`) returns:

- `declared` and normalized SPDX expression (`valid` flag when recognizable)
- `category`: `permissive`, `weak_copyleft`, `strong_copyleft`,
  `network_copyleft`, `public_domain`, `proprietary`, or `unknown`
- `risk`: `low`, `medium`, `high`, or `unknown`
- `obligations`: technical obligations to verify (copyright/NOTICE, source
  disclosure, relinking/source offer, attribution, network-source, etc.)
- `legal_review`: `not_required`, `recommended`, `needs_legal_review`, or
  `unknown`, with `needs_legal_review=true` for unknown, proprietary, strong
  copyleft, and network copyleft licenses
- `rationale` explaining the classification and obligations, always stating
  that it is technical metadata, not legal advice

Expressions are evaluated operand-by-operand: the highest-risk category,
review state, and the union of obligations apply (for example
`MIT AND GPL-3.0-only` is high risk / needs legal review).

## Policy and exports

- Policy evaluation attaches `license_evidence` to `denied_license`,
  `license_not_allowed`, `unknown_license`, and
  `license_needs_legal_review` violations/warnings, and the human-readable
  `detail` includes the rationale. A recognized license that is allowed but
  needs review (for example AGPL) emits a `license_needs_legal_review` warning.
- `GET /api/v1/projects/{id}/dependency-graph` includes `license_evidence`
  alongside `license_counts`; the console renders category/risk/review state
  and rationale next to the license breakdown.
- Project reports include `license_counts` and `license_evidence` in JSON and
  a License evidence table (license, packages, category, risk, legal review,
  rationale) in Markdown exports.

## Optional external adapters

ScanCode and ORT JSON outputs are normalized without running either tool in the
control plane (`ParseScanCode`, `ParseORT`) with bounded size, relative path
checks, and recorded fixtures in `internal/licenseevidence/testdata/`. Unknown
identifiers and `LicenseRef-*` entries are never guessed; they stay unknown or
proprietary and default to review required.

## Verification

`internal/licenseevidence` tests cover permissive, weak/strong/network
copyleft, proprietary, unknown, empty, expression combinations, and the
ScanCode/ORT recorded fixtures. `internal/policy` tests verify structured
evidence and rationale in violations/warnings; `internal/reports` verifies
Markdown export includes license evidence.

# Risk signals and finding metadata

Date: 2026-12-31. Status: implemented and tested (migration [`migrations/0070_risk_signals.sql`](../../migrations/0070_risk_signals.sql)).

Parcelot stores typed, explainable risk judgments as data instead of opaque
scores. The same schema will hold package risk signals, malware-feed matches,
guardrail verdicts and future module outputs; every row must say what it means,
how confident it is, what license applies, and which recorded evidence supports
it.

## `risk_signals`

One row per `(org_id, subject_type, subject_key, signal_id, signal_version)`.
Upserting the same key updates the explanation and replaces its evidence links.

| Column | Meaning |
| --- | --- |
| `signal_id`, `signal_version` | Stable definition id (lowercase, dot/underscore/colon/dash) and version. |
| `subject_type`, `subject_key` | `package` (PURL), `finding` (fingerprint or id), `project` (UUID), `artifact` (digest/URI), or `asset`. |
| `severity` | `critical`, `high`, `medium`, `low`, or `info`. |
| `confidence` | `unknown`, `low`, `medium`, `high`, or `confirmed`. |
| `title`, `explanation` | Single-line title (<=200 chars) and plain-language rationale (<=4000 chars). |
| `license` | Required license or provenance of the signal definition/data. |
| `detail` | Bounded JSON metadata (<=8192 bytes) for structured evidence such as a hook name or matched range. |
| `observed_at`, `expires_at` | When the signal was observed and optional expiry; expiry must be after `observed_at`. |

## `risk_signal_evidence`

Every signal requires at least one evidence link (up to 32). Each link has an
`evidence_type` (`finding`, `scan_run`, `artifact`, `advisory`, `package`,
`project`, `url`, `document`), a bounded `evidence_ref`, an optional
description, and an optional lowercase SHA-256 digest. Duplicate
`(signal_id, evidence_type, evidence_ref)` links are rejected/deduplicated.
Deleting a signal cascades to its links; there is no fake evidence source.

## Finding metadata

Migration `0070` also adds three columns to `scan_findings` (and returns them on
`ScanFinding` and `PortfolioFinding`):

- `finding_kind` — legacy rows default to `dependency_vulnerability`; new scan
  classes can use `artifact_malware`, `threat_indicator`, `sast`, `secret`,
  `misconfiguration`, `iac`, `license`, `package_risk`, or `ai_component`.
- `reachability_tier` — which evidence tier established reachability:
  `dependency` (legacy default), `symbol`, `runtime`, or `unknown`.
- `source_provenance` — bounded JSON metadata naming the engine, artifact or
  source that produced the row (for example `{"engine":"yara","rule":"fixture"}`).

Existing findings keep their exact legacy semantics: empty values normalize to
`dependency_vulnerability` / `dependency` / `{}` on read, and the derived
evidence-quality rationale and gap wording for dependency vulnerabilities is
unchanged. New finding kinds report their kind and tier explicitly in
`evidence_quality` (`finding_kind`, `reachability_tier`) and in the rationale.

## API, CLI and MCP

- `GET /api/v1/risk-signals?subject_type&subject_key&signal_id&limit&offset`
  lists org-scoped signals newest-observed first with evidence links.
- `GET /api/v1/risk-signals/legend` returns the static vocabulary and defaults.
- `POST /api/v1/risk-signals` upserts one signal with evidence links; admin
  role and write scope are required. Writes emit a `risk_signal.upserted` audit
  event.
- CLI: `parcelot risk-signal list`, `parcelot risk-signal legend`, and
  `parcelot risk-signal create --body '<json>'` (or top-level flags).
- MCP: read tools `parcelot_search_risk:risk_signals` and
  `parcelot_search_risk:risk_signal_legend`, plus opt-in write action
  `parcelot_remediation_actions:record_risk_signal` (preview first,
  `confirm=true` required).

Signals are org-scoped; another organization cannot list or fetch them. Old
dependency findings stay unchanged and new signals remain explainable through
their evidence links, confidence, license and bounded detail.

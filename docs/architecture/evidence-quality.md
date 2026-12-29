# Evidence quality and claim safeguards

Date: 2026-12-29. Status: implemented across portfolio findings, scan findings, project reports, CSV/Markdown exports, and the console.

## Purpose

Parcelot already keeps immutable scan evidence, independent OSV affected-range verdicts, reachability, customer-local intelligence mirrors, deployment exposure, KEV/EPSS signals, and VEX assessments. Evidence quality turns those recorded facts into one deterministic, explainable summary per finding **without adding or inventing evidence**:

- **Grade (1–4)** measures proof strength, not risk: 1 is a scanner report; +1 for an independent range confirmation, +1 for intelligence-mirror corroboration, +1 for reachable-code evidence.
- **Verification** is `verified` (range evaluator confirmed the installed version affected), `corroborated` (mirror matched, no range confirmation), `unverified` (scanner-only), or `contested` (range evaluator says the installed version is outside the advisory range).
- **Rationale** states the exact recorded facts in plain language.
- **Counterevidence** lists disconfirming context: contested range verdict, unreachable code, VEX `not_affected`/`fixed` assessment, or development-only dependency exposure.
- **Gaps** records what is missing: unaudited/absent range, unknown reachability, no mirror corroboration, no reported fixed version.

The derivation is deterministic and has no model-generated or manually typed component. It is recomputed on every query from current recorded facts so stale evidence cannot silently keep an old grade.

## API and exports

- `PortfolioFinding.evidence_quality` (`GET /api/v1/findings`, CSV export, MCP search) includes the derived object.
- `ScanFinding.evidence_quality` (`GET /api/v1/scan-requests/:id/findings`, `GET /api/v1/projects/:id/findings`) includes the same shape; an attached VEX assessment contributes its state.
- `ReportFinding.evidence_quality` (`GET /api/v1/projects/:id/report`) combines scan, range, reachability, intelligence, and assessment facts.
- Project report CSV adds `evidence_grade`, `evidence_verification`, `evidence_rationale`, and `counterevidence` columns.
- The console shows a compact evidence badge in findings tables, a detailed panel in the advisory inspector, and a scale legend in the Findings view.

## Markdown report export and claim guard

`GET /api/v1/projects/:id/report?format=markdown` (also available from the console **Report Markdown** export and generated CLI/MCP surfaces) renders a human-readable companion to the JSON evidence bundle:

- Fixed generated narrative is checked by `reports.GuardNarrative` / `reports.UnsupportedClaims`: absolute claims such as `100% secure`, `fully compliant`, `unhackable`, `zero risk`, or `no vulnerabilities` are rejected unless qualified/negated/quoted.
- Untrusted project, package, summary, and assessment values pass through `SafeMarkdownInline` / `NeutralizeMarkdownHeadingInjection`: newlines collapse, Markdown table pipes/backticks/HTML/emphasis brackets are escaped, and heading/setext-heading injection is neutralized.
- The report always states that recorded evidence is not proof of absence of vulnerabilities and that evidence grade is not risk.
- Markdown content is deterministic for a given evidence bundle; no network or model call is required.

## Verification

- `internal/store/evidence_quality_test.go` covers scanner-only, corroborated, range+reachability+mirror, contested, and counterevidence/gap derivation.
- `internal/reports/claims_test.go` covers absolute-claim detection, qualifiers/quotes, heading-injection neutralization, inline escaping, unsafe URL rejection, and Markdown export.
- `internal/store/intelligence_cwes_db_test.go` confirms portfolio findings derive quality with DB-backed evidence.
- `internal/api` OpenAPI parity and report tests confirm the new fields and Markdown format.

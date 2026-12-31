# Package risk signal registry

Date: 2026-12-31. Status: implemented (P22-01, P22-07).

Deterministic, explainable package risk signals share the `risk_signals` schema
from migration `0070`. Every signal has an id, version, explanation, confidence,
evidence links, license and docs URL. The built-in registry is in
`internal/risk/registry.go` and exposed at `GET /api/v1/risk-signals/registry`.

| Signal ID | Risk | Deterministic rule | Default severity |
| --- | --- | --- | --- |
| `pkg.advisory.match` | Vulnerability advisory match | Recorded advisory/alias ID for installed version; KEV raises severity/confidence | HIGH / CRITICAL when KEV |
| `pkg.malware.feed` | Malicious package feed match | Recorded OSV MAL-*/OpenSSF/PyPA/vendor malicious entry | CRITICAL |
| `pkg.install-script.present` | Install script/lifecycle hook | Lifecycle hooks or suspicious install-script red flags | MEDIUM / HIGH with red flags |
| `pkg.age.version-burst` | New package or version burst | Package age < 30 days with >= 5 versions in the burst window | MEDIUM |
| `pkg.maintainer.ownership-change` | Maintainer/ownership change | Maintainer ownership changed around release | MEDIUM |
| `pkg.typosquat.distance` | Typosquat candidate | Name within small edit distance of a popular package | HIGH |
| `pkg.dependency-confusion.indicator` | Dependency confusion | Internal/private name resolves from a public registry or mismatched scope | HIGH |
| `pkg.provenance.repository` | Missing repository/provenance | No repository URL and no provenance attestation recorded | MEDIUM |
| `pkg.payload.obfuscated-or-binary` | Obfuscated/binary payload | Static inspection found obfuscated code or embedded binaries | HIGH / MEDIUM |
| `pkg.license.policy` | License policy concern | License outside org allowlist or flagged for legal review | HIGH / MEDIUM |

## Evaluation and surfaces

- `risk.EvaluatePackageSignals(facts)` is pure/deterministic: absent facts emit
  no signal, recorded facts emit signals with evidence links, registry version,
  license and docs URL. Nothing is inferred from news or fuzzy text.
- `GET /api/v1/risk-signals/registry` lists definitions.
- `GET /api/v1/packages/risk?subject_key=<purl>` returns the package's stored
  signals (enriched with registry docs links), complete registry definitions,
  and any registry IDs not yet recorded for that package (`missing`). A fixture
  package page seeded with all ten signals shows each signal with evidence,
  confidence, license and docs link.
- CLI: `parcelot risk-signal registry`, `parcelot package risk --subject-key ...`.
- Future signal producers write through `risk_signals` or call the registry.
  Package archive static analysis P22-02 supplies payload/install-script facts.

## Risk surface (P22-07)

- **Package risk page** at `/packages/risk?subject_key=<purl>`. It shows the
  package identity, recorded signals with confidence, license, explanation,
  evidence links and docs, inventory versions and repositories (from the same
  dependency index as Dependencies), registry coverage (`missing` signal ids),
  and a link to shield decisions for that package. A lookup form accepts any
  canonical PURL; unknown packages show an honest empty state plus registry
  coverage instead of invented signals.
- **Risky-packages board lens.** The Board lens selector includes `Risky
  packages`; it loads `GET /api/v1/packages/risky` (active, non-expired package
  signals grouped by PURL, ordered by worst severity then signal count) and
  renders a treemap shaded by worst severity. The inspector lists each signal
  and links to the package risk page and shield decisions.
- **Shield events page** at `/shield`. It lists `shield.decision` audit rows
  with server-side search, subject and decision filters, org-wide decision
  summary counts, pagination and links to package risk pages. Package flags
  (override, offline, fail-open) and signal ids are shown per decision.
- **CLI.** `parcelot risk package --subject_key <purl>` aliases `parcelot
  package risk`; `parcelot risk packages` aliases `parcelot package risky`;
  `parcelot risk registry` aliases `parcelot risk-signal registry`; `parcelot
  shield events [--decision allow|warn|block] [--subject PURL] [--json]` reads
  the same `/shield/events` data as the UI. `parcelot shield-policy` and
  `parcelot shield-exception` commands are generated for the P22-06 endpoints.
- **MCP.** `parcelot_search_risk` read actions include `package_risk`,
  `risky_packages`, `shield_policy`, `shield_events`, `shield_exceptions` and
  `shield_exception`; all call the same API endpoints as the UI and CLI.
- **API.** `GET /api/v1/packages/risk` now also returns `package`, `versions`
  and `repositories`; `GET /api/v1/packages/risky` returns grouped risky
  packages plus severity summary; `GET /api/v1/shield/events` accepts
  `decision=allow|warn|block` and returns `summary` counts. No schema change was
  required; all data comes from existing `risk_signals`, inventory and
  `audit_events` tables.

# Package risk signal registry

Date: 2026-12-31. Status: implemented (P22-01).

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
- Future signal producers write through `risk_signals` or call the registry;
  P22-07 adds the dedicated risk UI, and package archive static analysis P22-02
  supplies payload/install-script facts.

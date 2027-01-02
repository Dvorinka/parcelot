# Parser coverage

The [CI parser matrix](../integrations/ci-cd.md#parser-matrix-parcelot-dependency-parser5)
lists recognized files. [Parser selection](../../internal/deps/deps.go),
[CI discovery](../../internal/ciscan/ecosystems.go) and
[OSV eligibility](../../internal/ciscan/ecosystems.go) answer separate questions.
A file can contribute to inventory even if the CLI has no advisory lookup for
its ecosystem.

## Reproduce the pinned checks

Run `just backend-build`, then `python3 scripts/verify-parser-corpus --offline`.
The harness verifies file hashes, package counts, coverage and incremental
workspace parity. Offline mode disables OSV queries. A cold cache still
downloads the pinned inputs. Use `just parser-corpus` for live OSV checks.

The [corpus manifest](../../scripts/parser-corpus.json) pins 46 files from
36 cases across 16 ecosystems. Each case records its repository, revision,
file hashes and expected package count. The following counts are cases, not
numbers of supported formats.

| Cases | Ecosystems | CLI advisory lookup |
| ---: | --- | --- |
| 3 each | RubyGems, Maven, NuGet, Pub | Enabled when online |
| 2 each | Cargo, Composer, CRAN, Go, Hackage, Hex, Julia, npm, PyPI, Swift | Enabled when online |
| 2 each | Conan, Helm | Inventory only |

See [lockfile parity](lockfile-parity.md) for the separate comparison with
OSV-Scanner. An offline parsing pass says nothing about advisory freshness.

## Gaps and ownership

| Area | Evidence and remaining work | Roadmap owner |
| --- | --- | --- |
| CocoaPods and Carthage | [Parser fixtures](../../internal/deps/ecosystems_wave1_test.go) cover both. Add pinned repository cases and full versus incremental parity. Both currently contribute inventory only. | P30-07 |
| Binary Bun lockfiles | CI records an unsupported lockfile and blocks by default. Text Bun lockfiles have a parser. A binary parser still needs format and parity fixtures. | Parser maintainers |
| sbt, Conda, CPAN, Bazel and Nix | No dedicated parser in the selection switch. Add discovery, parser fixtures and pinned cases together. | P27-01 |
| Hackage | Pinned cases cover Cabal freeze files. Stack has a fixture but no pinned case. | P27-01 |
| Gradle and Maven | Expand the corpus for Gradle variants and Maven wrappers and BOMs. | Parser maintainers |

The inventory and CLI have different discovery lists. A format absent from
both can go unreported. A recognized but unsupported lockfile must appear
in `coverage.skipped` with its path and reason. Setting `allow_incomplete: true`
changes the gate decision and preserves that evidence.

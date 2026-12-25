# Lockfile parity vs osv-scanner

Reproduce with `scripts/verify-lockfile-parity` after `just backend-build` and
`scripts/ensure-osv-scanner`. It uses the same pinned repository revisions and
SHA-256 checks as `scripts/parser-corpus.json` and writes
`.cache/lockfile-parity/summary.json`.

Five real ecosystems were checked in 2026-12:

| Case | Ecosystem | Parcelot findings | Parcelot vulnerable packages | osv-scanner vulnerable packages | Advisory groups matched | Notes |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `npm-nodegoat` `c5cb68a` package-lock.json | npm | 364 | 133 | 133 | 364 / 364 | exact match |
| `pypi-pipenv` `b9406c4` Pipfile.lock | PyPI | 32 | 2 | 2 | 32 / 32 | exact match |
| `cargo-ripgrep` `3e85c6c` Cargo.lock | cargo | 3 | 1 | 1 | 3 / 3 | exact match |
| `go-kit` `cc938d5` go.mod + go.sum | Go | 55 | 8 | 21 | 55 / 319 | stdlib version source and go.sum scanning differ; every Parcelot advisory matched osv-scanner |
| `maven-jsoup` `c596417` pom.xml | Maven | 5 | 1 | 3 | 5 / 10 | osv-scanner resolved two transitive Jetty packages; Parcelot parses direct Maven declarations only |

## Differences explained

- **npm, PyPI, Cargo:** Parcelot and osv-scanner agree on every vulnerable
  package and every advisory group. Parcelot normalizes one finding per advisory
  with aliases attached; osv-scanner reports the same groups with multiple IDs.
- **Go, standard library:** Parcelot derives `stdlib` from the Go toolchain
  selected for the module (local `go1.27.5` here); osv-scanner uses the `go
  1.13` minimum from `go.mod` as `1.13.99`. Both approaches are conservative
  in different directions: OSV-Scanner finds 151 historic stdlib advisories for
  the old minimum; Parcelot finds none for the installed toolchain. The
  existing `internal/ciscan/gostdlib_test.go` pins Parcelot's deliberate
  toolchain-as-evidence behavior and warning when no toolchain is available.
- **Go, `go.sum` sibling:** when `go.mod` exists, Parcelot skips `go.sum` (pinned
  by `TestScanDirectorySkipsSiblingGoSumAndParsesPyProject`) because `go.sum`
  retains historical/unselected graph versions. osv-scanner scans both files,
  adding 12 extra vulnerable modules (113 advisory groups) from `go.sum` only.
  All 55 Parcelot findings and all 8 vulnerable packages in Parcelot's scope
  matched osv-scanner advisory groups.
- **Maven transitive graph:** osv-scanner resolves Maven transitive dependencies
  through registry metadata and reports `jetty-http` (4 advisories) and
  `jetty-security` (1 advisory) in addition to direct `jetty-server` (5
  advisories). Parcelot's static `pom.xml` parser inventories the five directly
  declared packages and reports all five `jetty-server` advisories. Maven
  transitive resolution (or a resolved dependency lockfile) remains an
  intentional limitation tracked in the roadmap; using a Maven lockfile such as
  `maven-dependency-tree` output avoids the gap.
- **Alias deduplication:** Parcelot emits one finding per advisory and keeps
  GHSA/CVE/GO IDs in `aliases`; osv-scanner's JSON lists grouping IDs and
  individual `vulnerabilities`. Comparing by advisory-group intersection gives
  100% agreement on the three ecosystems without resolution differences.

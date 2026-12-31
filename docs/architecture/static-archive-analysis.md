# Static package archive and install-script analysis

Date: 2026-12-31. Status: implemented (P22-02).

`internal/archiveinspect` is a pure static analyzer for package archives
(`.zip`, `.tgz`/`.tar.gz`) covering npm, PyPI, Cargo, Go, RubyGems, Composer,
NuGet and Pub. It never extracts to disk, never executes package code, rejects
unsafe paths/duplicates/oversized archives, redacts all script content and
returns only rule IDs, file paths/lines and bounded metadata. It inspects
archives/lockfile package metadata only; no network calls are made.

## Rule catalog

| Rule ID | Category | Severity | Detection |
| --- | --- | --- | --- |
| `PARCELOT-ARCHIVE-001` | `network_call` | HIGH | `curl`/`wget`/`iwr`, URLs, Python/Node HTTP helpers, netcat in scripts/code |
| `PARCELOT-ARCHIVE-002` | `shell_chaining` | MEDIUM | `&&`, `||`, `sh -c`, `os.system`/`subprocess`, `child_process`, `execSync` |
| `PARCELOT-ARCHIVE-003` | `credential_access` | HIGH | token env vars, `.npmrc`, `.netrc`, `.ssh`, `.git-credentials`, `id_rsa`, `process.env`/`os.environ` |
| `PARCELOT-ARCHIVE-004` | `obfuscation` | HIGH | `base64`, `atob`, `fromCharCode`, `eval(`, `Function(`, `codecs.decode`, `marshal.loads` |
| `PARCELOT-ARCHIVE-005` | `unexpected_lifecycle_hook` | MEDIUM | npm `preinstall`/`install`/`postinstall`/`prepare`, Python `setup.py` hooks, Cargo `build.rs`, Composer install hooks, NuGet `.targets`/`.props` `Exec` targets |
| `PARCELOT-ARCHIVE-006` | `embedded_binary` | HIGH | executable/embedded payload extensions (`.exe/.dll/.so/.dylib/.node/.wasm/.jar` etc.) or ELF/PE/Mach-O/Java-class magic bytes |

## False-positive review

- **Benign build hooks:** `package.json` `build`/`test` scripts are not
  lifecycle hooks and produce no signal. `node scripts/check.js` (no network,
  shell, credential, or obfuscation pattern) is clean; only lifecycle hooks
  themselves raise a MEDIUM finding.
- **Docs/comments containing URLs or words like `eval`:** `README.md`, `LICENSE`
  and other non-code text are not scanned for behavior patterns, so documentation
  examples do not trigger findings.
- **Normal compiled binaries shipped by design:** any embedded binary/executable
  payload is flagged HIGH for human review (never auto-blocked by this analyzer);
  package owners can waive via policy/overrides (P22-06).
- **Binary magic vs extension:** detection uses both explicit executable
  extensions and magic bytes (`ELF`, `MZ`, Mach-O, `CAFEBABE`) to avoid relying
  on filenames alone, while JSON/TOML manifests are excluded from magic checks.
- **Secret safety:** findings never echo raw script text, URLs from scripts, or
  credentials; titles contain only path, hook and category. Tests assert the
  fixture secret URL/token does not leak.

## Fixture corpus and tests

`internal/archiveinspect/archiveinspect_test.go` exercises:
- malicious npm zip fixture with all six rule IDs (postinstall network+shell,
  preinstall credential+obfuscation, embedded ELF payload) and asserts no raw
  script URL leaks;
- benign tar.gz fixture (ordinary build/test scripts, README URL mention, clean
  JS) yields zero findings;
- cross-ecosystem fixtures for PyPI (`setup.py` cmdclass), Cargo (`build.rs`),
  Composer (`post-install-cmd`), NuGet (MSBuild `Exec`), RubyGems (`extconf.rb`
  network), plus clean Go and Pub fixtures;
- unsafe traversal, empty/invalid archive and rule-catalog uniqueness checks.

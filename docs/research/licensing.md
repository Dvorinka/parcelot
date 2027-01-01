# Licensing and data-governance constraints

Access date: 2026-12-03. This is engineering research, not legal advice.

## Tool licenses

- Renovate: AGPL-3.0-only. Process orchestration is materially different from copying/linking, but the exact boundary needs legal review before commercial distribution.
- Dependabot Core: MIT.
- OSV-Scanner, Syft, Grype, Trivy, Dependency-Track, Dependency-Check, Scorecard, OpenVEX tooling: Apache-2.0.
- FOSSA CLI: current repository license CPAL-1.0; verify before bundling because stale MPL references exist.
- Semgrep CE: LGPL-2.1; Semgrep-maintained rules use the non-OSI Semgrep Rules License and must not be bundled in Parcelot.
- Opengrep: LGPL-2.1; operate externally or via operator-supplied sandbox modules and review any imported rule pack license independently.
- Gitleaks: MIT; optional external secret scanner supplementing Parcelot's built-in secret walker. Redact secrets before SARIF import.
- Checkov and Tfsec: Apache-2.0; optional external IaC scanners importing SARIF 2.1.0 without executing in `parcelot-api`.
- OWASP ZAP: Apache-2.0; optional DAST engine for verified, authorized targets only.
- ProjectDiscovery Nuclei: MIT; opt-in template scanner for authorized targets only. Review third-party template licenses before redistribution.
- ScanCode Toolkit and OSS Review Toolkit (ORT): Apache-2.0 (some ScanCode data files carry CC-BY-4.0 attribution terms); imported via bounded JSON adapters as evidence, never legal advice.
- ClamAV: GPL-2.0-only; never bundled in Parcelot. Operators may run pinned `clamscan --no-summary` externally in isolated scan workers and import normalized output.
- YARA: BSD-3-Clause; external `yara -s` output supported alongside Parcelot's pure-Go portable YARA-subset matcher. Verify third-party rule set licenses individually.
- GitLab analyzer/PMDB: GitLab EE license, not permissive open source.
- Commercial platforms: integrate only through customer-authorized APIs.

## Data licenses

OSV.dev is mixed-source. Every record needs source and license metadata.

- GitHub Advisory Database: CC-BY-4.0; attribution required.
- PyPI/Go OSV sources: CC-BY-4.0.
- RustSec: CC0.
- Ubuntu/Alpine: CC-BY-SA-4.0; share-alike redistribution requires review.
- Chainguard/Wolfi: CC-BY-NC-ND-4.0 or separate commercial scanner license; do not bundle in Parcelot without explicit clearance.
- CISA KEV: CC0.
- EPSS: free access with attribution requested; formal bulk redistribution rights unclear, review before packaging.
- NVD: public data under NVD use terms; preserve attribution, avoid implied endorsement, distinguish modified normalized data.
- MITRE CWE: MITRE CWE Terms of Use; free use for research, development, and commercial purposes on condition that copies reproduce MITRE's copyright designation and license. Parcelot embeds the CWE 1000 CSV export as `internal/taxonomy/data/` with `sources.json` provenance and [`internal/taxonomy/data/LICENSE-CWE.txt`](../../internal/taxonomy/data/LICENSE-CWE.txt); see [docs/architecture/taxonomy.md](../architecture/taxonomy.md).

## Required Parcelot model

Every intelligence record stores upstream source, identifier, raw hash, retrieval/modified timestamps, license URL/identifier, attribution, redistribution class, transformer and normalization version. Distribution classes:

| Class | Examples | Posture |
|---|---|---|
| Green | KEV, RustSec | Can mirror and bundle broadly. |
| Attribution | GHSA/OSV CC-BY, NVD | Bundle only with attribution and source preservation. |
| Restricted/review | Chainguard/Wolfi, Ubuntu/Alpine adaptations, EPSS bulk, commercial feeds | Customer-local sync or separate legal-approved packs; never silently redistribute. |

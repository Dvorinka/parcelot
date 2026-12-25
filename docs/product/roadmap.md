# Parcelot roadmap

Status: build `2.0.1`, schema `0001`..`0061`, 7 binaries, 53 MCP tools.
Machine-readable execution history lives in
[execution-state.json](../development/execution-state.json). Release notes live
in [CHANGELOG.md](../../CHANGELOG.md).

## Shipped in v2.0.x

All planned platform, trust, UI, remediation, enterprise, and identity phases
are complete and verified on `main`:

- **Trust and evidence:** Playwright browser suite + axe accessibility checks
  in CI; structured incomplete-scan gating for unreadable lockfiles; 22-case
  commit-pinned real-world parser corpus with weekly CI; CI-scan fallback in
  `/dependencies`; clear off-default-branch posture notices; nightly and tag
  `runtime-verify` workflow with zero skipped sandbox probes.
- **Distribution and setup:** Multi-arch (`amd64`/`arm64`) GHCR images for
  API and all three workers; signed Linux/macOS binary releases with
  `SHA256SUMS`, `install.sh`, and keyless Sigstore bundles; guided first-run
  setup; `scripts/check-version` parity enforcement across binaries, web,
  Docker, Helm, Compose, README, and Node.
- **Parcel console redesign:** Unified parcel design system across Board,
  Projects, Project detail, Vulnerabilities (with One at a time triage),
  Dependencies (grouped version sprawl), Scan detail (four-step story),
  Intelligence, Updates, Agents, Settings, Integrations, Notifications, and
  Jobs, plus single consolidated stylesheet and Ink/Paper themes at 1440px and
  390px.
- **Remediation and multi-forge writes:** MIT `lockfile-regen` covering npm,
  pnpm, Yarn, Bun, Go, Cargo, uv, Poetry, PDM, Pipenv, Bundler, Composer,
  NuGet, and Pub (draft PRs, scripts disabled, fixture git/forge proof);
  Bitbucket Cloud/DC and Azure DevOps writes; UI controls for policy gate
  publishing, worker disable, posture snapshots, and scan schedules.
- **Context and performance:** `CODEOWNERS` ownership and owner-based
  notification routing; Docker Compose and Kubernetes deployment discovery with
  production-first queue sorting and filtering; incremental monorepo rescans
  (`--incremental`); factual upgrade confidence (semver distance, cached
  registry release age across 9 registries, cross-repo PR outcomes).
- **Enterprise and identity:** OIDC PKCE SSO, SAML 2.0 SP, SCIM 2.0
  provisioning, HA leader-fenced SIEM streaming (`PARCELOT_SIEM_FLUSH_INTERVAL`),
  Ed25519-signed air-gap bundles, compliance profiles, and complete Parcelot
  identity across repository paths, binaries, env vars, tokens, headers,
  containers, Helm, systemd, docs, and migration `0060`.
- **Public site and docs:** Interactive `/welcome` landing page with live
  seeded screenshot gallery and offline-searchable `/docs` reader with inline
  showcase figures.

## Open future directions

These items are intentional follow-ups or deliberate scope boundaries, not
unfinished bugs:

1. **Cluster workload discovery:** Extend deployment parsing (Compose and
   Kubernetes manifests in git) with optional live Kubernetes admission/cluster
   inventory sync for automatic running-digest correlation.
2. **Malicious-package behavioral signals:** Deepen install-script,
   publish-time, and policy gate checks alongside OpenSSF malicious-package
   intelligence without attempting to replicate proprietary malware corpora.
3. **License compliance profiles:** Expand normalized SPDX license evidence and
   explicit "needs legal review" policy states without promising legal
   determinations.
4. **Live tenant write validation:** Exercise Bitbucket Cloud/DC and Azure
   DevOps write clients against real hosted tenants in addition to recorded
   fixture suites.
5. **Non-semver range ordering & GHSA delta cursors:** Broader cross-ecosystem
   range comparators and incremental GHSA cursors beyond the newest-1,000 slice.

## Needs the owner

### R-02 Agent apply in production
Requires an agent CLI and its credentials provisioned in the production agent
worker. Until then, agents remain propose-first and the UI explicitly reflects
that state.

### R-03 Name clearance
No formal trademark clearance has been completed for "Parcelot". Run a web,
domain, registry, and trademark search before commercial use.

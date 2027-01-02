# Parcelot architecture overview

Status: build `2.5.0`, schema `0001`..`0098`.
Parcelot is a modular monolith control plane with isolated execution at every
untrusted boundary - no premature microservices, no scanner/updater/agent
code inside `parcelot-api`.

## Processes (8 binaries)

| Binary | Role | Trust boundary |
| --- | --- | --- |
| `parcelot-api` (`cmd/parcelot-api`) | HTTP API + embedded SPA, auth/OIDC SSO, provider connections, webhook ingestion, PostgreSQL job queue, orchestration, reports/SBOM rendering | Holds DB credentials and `PARCELOT_SECRET_KEY`. Executes trusted control-plane jobs only. |
| `parcelot` (`cmd/parcelot`) | Dual-mode CLI: standalone `ci scan` or connected `--upload` | Client-side only; uploads redacted evidence. |
| `parcelot-scan-worker` (`cmd/parcelot-scan-worker`) | Leased pinned-scanner runs (OSV-Scanner, Syft, Grype, Trivy) | No DB/provider credentials; per-pool `parcelot_scanworker_...` token. |
| `parcelot-sandbox` (`cmd/parcelot-sandbox`) | Isolation supervisor for the `bubblewrap` backend | Runs scanner processes under seccomp/cgroups. |
| `parcelot-update-worker` (`cmd/parcelot-update-worker`) | Renovate `parcelot.update.v1` plan/apply (ADR 0002) | MIT worker code; `AllowApply=false` default; brokered PR credentials post-approval only. |
| `parcelot-agent-worker` (`cmd/parcelot-agent-worker`) | Isolated remediation agents (`parcelot.agent.v1`) | Propose-first, zero credentials in propose phase. |
| `parcelot-sensor` (`cmd/parcelot-sensor`) | Optional strictly passive network metadata analyzer (ARP/DHCP/DNS/IPv6-RA) and read-only Linux `dpkg`/`apk` inventory collector | No PostgreSQL credentials, zero packet injection; scoped sensor token only. |
| `parcelot-mcp` (`cmd/parcelot-mcp`) + `POST /api/v1/mcp` | MCP server over stdio and streamable HTTP (27 task-shaped tools + 54 legacy aliases) | Authenticated HTTP client only; never touches PostgreSQL or artifact bytes; approvals excluded. |

PostgreSQL 16 is the system of record and the job queue
(`FOR UPDATE SKIP LOCKED` + `LISTEN`/`NOTIFY` wakeup, lease fencing,
HA scheduler leadership via `control_plane_leases`).

## Core domains

- identity: orgs, users, memberships, Argon2id passwords, hashed sessions,
  scoped API tokens, OIDC PKCE SSO providers/JIT/group mapping (`0046`),
  SAML 2.0 SP and SCIM 2.0 provisioning (`0051`), teams and repository ACLs
  (`read`/`triage`/`maintain`);
- connections: multi-forge provider state (`internal/provider`:
  `RepoClient` read surface + `WriteClient` change-request/issue/status
  writers), GitHub App manifests/installations, OCI registry connections;
- projects & inventory: content-addressed commit/tree snapshots, classified
  manifest/lockfile/config blobs, exact pushed-commit targeting;
- dependency inventory: pure static parsers (`parcelot-dependency-parser/5`,
  `internal/deps`) into canonical Package URL rows with scope/exposure,
  parent-child graphs, bulk-`COPY` ingestion;
- scans: `parcelot.scan.v1` contract, capability/table-stakes worker registry,
  leased attempts/heartbeats/cancellation, immutable artifacts (local
  control-plane or S3 object-store), normalized findings/observations;
- intelligence: customer-local mirrors (KEV, EPSS, OSV, GHSA, NVD,
  RustSec, Go vuln DB, OpenSSF malicious, PyPA, opt-in research) plus the
  streaming local OSV mirror (`0043`, `internal/osvmirror`), one-shot mirror
  bootstrap API, Ed25519-signed OSV air-gap export/import APIs,
  deterministic bidirectional matching, severity policy, org policy engine
  (`0046`), and hard `PARCELOT_OFFLINE_MODE` egress enforcement;
- updates & automation: `parcelot.update.v1` approval-gated plans, MIT
  `lockfile-regen` engine, factual upgrade confidence (`0059`), schedules,
  portfolio campaigns, portfolio sprawl consolidation sweeps, per-user
  server-persisted Board plans (`0062`), confidential-disclosure fix
  PRs/issues, CODEOWNERS ownership (`0057`), and Compose/Kubernetes
  deployment linking (`0058`) plus live cluster workload digest sync and
  runtime KEV correlation (`0063`), with namespace-scoped workload identity
  (`0064`);
- generic ingestion: SARIF 2.1.0, generic finding JSON, CSAF 2.0 and OpenVEX 0.2.0 import with immutable raw/normalized artifacts, dedupe keys, engine provenance and scan-link findings (`0073`);
- license evidence: SPDX obligations/review states (`internal/licenseevidence`); cross-engine ingested-finding correlation (`internal/ingest.Correlate`); signed modules: `parcelot.module.v1` signed archive install/list/remove (`0071`/`0072`), digest-pinned archive + manifest, capability-derived worker sandbox policy, reference module in `modules/example`, worker-only execution;
- [reachability evidence](reachability.md) from repository analysis, captured govulncheck output and optional expiring CI observations. Findings revert to their static assessment at expiry.
- risk signals and finding metadata: typed org-scoped `risk_signals` with evidence links, license/confidence/provenance and per-finding `finding_kind`/`reachability_tier`/`source_provenance` (`0070`);
- remediation: OpenVEX assessments, remediation plans + verification scans,
  bulk risk acceptances (dual-control), agent tasks;
- runtime settings registry, persisted overrides and managed ENV sync (`0081`, `internal/settings`); signed intelligence snapshots (`0078`); approval-gated mitigation rules (`0079`); BYO-key tenant connectors (`0080`); Phase 24 security platform (`0082`..`0086`: attestations, security taxonomy/quarantine, malware scanning, threat indicators, attack-surface modules, offline security bundles, unified `/security` console); post-quantum readiness (`0087`, `internal/pqc`, `/crypto`); GitHub & CI/CD hardening (`0088`, `internal/repoposture`); AI-BOM & MCP/skill scanner (`0089`, `internal/aibom`); CISA SSVC + CVSS v4.0 (`internal/intel/ssvc.go`) and portfolio performance indexes (`0090`); portfolio perf covering index and Ecosystem Wave 2 vocab (`0091`); AARTS v0.1 runtime safety and agent PR guardrails (`0092`, `internal/aarts`); staged remediation campaigns (`0093`); compliance evidence packs, legal holds, retention and IAM depth (`0094`); live monitoring, verified assets and passive `parcelot-sensor` (`0095`, `internal/livemon`, `internal/sensor`); policy-as-code admission gate, MCP gateway, model artifact scanning, security cases, MFA/step-up foundations, and tamper-evident audit hash chain (`0096`, `internal/pac`, `internal/store/cases.go`, `internal/store/audit_chain.go`); PQC hybrid signatures, live TLS probing, structured crypto parsers, compliance scorecards, standards watch, key custody, AI model discovery, per-user AI opt-out, and invoice reconciliation (`0097`, `internal/pqc`, `internal/ai`);
- notifications, SIEM audit streaming (`0051`), reports (incl. compliance
  profiles, posture trends, and executive summaries), audit events API/CSV,
  SBOM catalog/diff.

Canonical packages/advisories are normalized across repositories; raw
payloads remain immutable evidence with source/ingestion timestamps,
transformer versions, license metadata, and deduplicated cross-references.

## Provider abstraction

A provider owns authentication, installation management, repository
discovery/metadata, branch/file access, webhook verification, and (where
supported) pull/merge requests, issues, comments, and commit statuses.
`internal/provider.RepoClient` covers sync, recursive tree inventory,
blob ingestion, and full-repo archive scans for GitHub App, GitHub PAT,
GitLab, Gitea, Forgejo, Bitbucket, Azure DevOps, and generic git.
`WriteClient` surfaces (`ChangeRequestWriter`, `IssueWriter`,
`CommitStatusWriter`, `FileContentReader`) are implemented by GitHub,
GitLab, Gitea/Forgejo, Bitbucket, and Azure DevOps clients; generic git
returns typed `409 provider_write_unsupported`. Bitbucket Data Center and
Azure DevOps have no in-repo issue tracker, so their issue writes return
the same typed error. OCI v2 registries use
the dedicated `OCIClient` (`GET /v2/` ping, Bearer challenge, digest
resolution). Manual/sync inventory resolves the default-branch head;
push-driven inventory resolves the immutable pushed `after` commit.

## Scanner abstraction

Engines are independent worker-side adapters behind `parcelot.scan.v1`
(`internal/scancontract`): immutable targets, canonical input digests,
artifact references, mandatory isolation/resource limits, credential
modes, leases/heartbeats, cancellation, engine provenance, terminal
envelopes. Pinned adapters: OSV-Scanner 2.3.1, Grype 0.122.1, Trivy
0.76.2, Syft 1.57.2. Results preserve raw output plus normalized findings;
secret/misconfiguration observations use the separate
`parcelot.scan.observations.v1` schema. Unimplemented scan types are planned
capabilities, never pretend support. See
[scanner-adapters.md](scanner-adapters.md) and
[scan-worker.md](scan-worker.md).

## Intelligence abstraction

Structured syncers mirror OSV/GHSA/NVD/KEV/EPSS and per-ecosystem OSV
exports with license/provenance metadata and bounded streaming imports.
The local OSV mirror streams `all.zip` archives via HTTP range requests
and applies incremental `modified_id.csv` deltas. Matching is exact and
bidirectional (direct ID or alias intersection) - no fuzzy or ML
confidence. Facts, speculation, and AI interpretation stay in separate
fields; original evidence is never replaced by generated summaries.

## Background execution

PostgreSQL queue with `FOR UPDATE SKIP LOCKED`, priority, bounded retries,
`LISTEN`/`NOTIFY` wakeup with poll fallback, and lease fencing for
singleton scheduler work across HA replicas. Inventory dedupe is scoped by
project + normalized commit target. Scanner/updater/agent execution uses
the leased-worker boundary: capability-registered workers, heartbeats,
cancellation, artifact references, terminal envelopes, brokered
short-lived credentials with automatic revocation.

## Security boundaries

- untrusted repository/package code never executes in `parcelot-api`;
  dependency parsing is static file-format parsing only;
- sessions/API tokens are opaque and stored hashed; OIDC uses PKCE with
  single-use state;
- provider/SSO/registry/notification secrets are AES-256-GCM encrypted
  (`PARCELOT_SECRET_KEY`, exactly 32 bytes);
- webhooks are HMAC-verified (GitHub/GitLab/Gitea/Forgejo/Bitbucket/Azure)
  before processing; replay is atomic and idempotent;
- org isolation and project ACLs are enforced at every query;
- state-changing cookie requests require allowed origins; security
  headers are defaults;
- audit records cover authentication, token, provider, policy, and
  synchronization actions; suppressions require reason, scope, expiry,
  actor, and (for risk acceptances) a second approver.

## Trade-offs

- PostgreSQL queue over a message broker: fewer moving parts and
  transactional consistency; `LISTEN`/`NOTIFY` removes poll latency
  without a broker dependency.
- Direct pgx/sql scanning rather than sqlc: keeps the dynamic schema explicit
  and inspectable without a code-generation step; revisit once the schema
  stabilizes.
- React 19/Tailwind 4 in `apps/web`; TypeScript pinned by
  `openapi-typescript` peer ranges.
- MIT license for Parcelot itself: maximum self-hosting/adoption
  compatibility. Integrated tools and data retain separate licenses
  (ADR 0002 for Renovate; `docs/research/licensing.md`).
- `internal/buildinfo` stamps version/commit/build-time via ldflags with
  VCS fallback, so SBOM creators and `/api/v1/meta` never hardcode a
  release string.
